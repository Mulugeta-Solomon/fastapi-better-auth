"""Hold a live leg to its backend line: the Postgres and Redis it runs are the ones it names.

The live job runs once per backend line. A line is a Postgres major and a Redis major.minor:
the default line lives in `harness/docker-compose.yml`, every other line in an override file
`harness/backends/<line>/docker-compose.yml` that sets only the two images. A held line's
directory is named for it (`postgres-17-redis-7.4`); `newest` carries no version, because
Dependabot moves it.

After the harness starts, this asks the running servers for their versions through `docker
compose exec`, prints them, and fails before any test unless (a) they are what the image tags
in the leg's compose files pin and (b) those files are the line the leg declares (`--line`).
The leg's files are read from `COMPOSE_FILE`, the variable Compose itself reads, so the files
checked here are the files Compose started. A server that cannot be asked, or an answer that
cannot be read, fails the leg too: a check that passes quietly is a leg nobody checked.

The default line is a constant here, never read from a file Dependabot edits: a bump that moved
the base file onto another line must turn red, not redefine the line.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import NoReturn


@dataclass(frozen=True)
class Line:
    """A backend line: a Postgres major and a Redis major.minor (Redis minors add features)."""

    postgres: int
    redis: tuple[int, int]

    @property
    def name(self) -> str:
        return f"postgres-{self.postgres}-redis-{self.redis[0]}.{self.redis[1]}"

    def no_older_than(self, other: Line) -> bool:
        return self.postgres >= other.postgres and self.redis >= other.redis


DEFAULT_LINE = Line(postgres=18, redis=(8, 10))
"""The line `harness/docker-compose.yml` must hold: what a production deployment runs."""
NEWEST = "newest"
"""The line Dependabot moves: no older than the default, otherwise whatever it brought."""
BASE_FILE = "harness/docker-compose.yml"
BACKENDS = "harness/backends"
OVERRIDE_FILE = "docker-compose.yml"
COMPOSE_FILE = "COMPOSE_FILE"
COMPOSE_PATH_SEPARATOR = ":"
"""What Compose splits `COMPOSE_FILE` on by default on Linux, where the live job runs."""
SERVICES = ("postgres", "redis")

LINE_NAME = re.compile(
    r"postgres-(?P<postgres>[1-9][0-9]{0,5})-redis-(?P<major>[1-9][0-9]{0,5})\.(?P<minor>[0-9]{1,6})"
)
TAG = {
    service: re.compile(
        rf"{service}:(?P<major>[0-9]{{1,6}})\.(?P<minor>[0-9]{{1,6}})-alpine@sha256:[0-9a-f]{{64}}"
    )
    for service in SERVICES
}
"""`postgres:18.7-alpine@sha256:<digest>`: the tag a reader and Dependabot read, and the digest
Docker pulls."""
SERVICE = re.compile(r"^  (?P<name>[a-z][a-z0-9-]*):\s*$")
IMAGE = re.compile(r"^    image:\s*(?P<image>\S+)\s*$")
SERVER_VERSION = re.compile(r"(?P<major>[0-9]{1,6})\.(?P<minor>[0-9]{1,6})(?: \([^()\n]+\))?")
"""`server_version` as Postgres reports it: `18.7`, or with a packager's note in parentheses."""
REDIS_VERSION = re.compile(
    r"redis_version:(?P<major>[0-9]{1,6})\.(?P<minor>[0-9]{1,6})\.(?P<patch>[0-9]{1,6})"
)

COMPOSE = ("docker", "compose")
PSQL = ("psql", "-U", "harness", "-d", "harness", "-tA", "-c", "SHOW server_version")
REDIS_INFO = ("redis-cli", "INFO", "server")
TIMEOUT_SECONDS = 60.0
SHOWN = 120


class LineError(Exception):
    """A leg, a file or a server that is not what its line says. The message says all three:
    what was expected, what was found, and where."""


def fail(message: str) -> NoReturn:
    print(f"::error::{message}", file=sys.stderr)
    raise SystemExit(1)


def shown(text: str) -> str:
    """A bounded, quoted rendering: what a container printed must not flood the log."""
    return repr(text[:SHOWN]) + ("..." if len(text) > SHOWN else "")


def report(line: str) -> None:
    print(line)
    destination = os.environ.get("GITHUB_STEP_SUMMARY")
    if not destination:
        return
    with open(destination, "a", encoding="utf-8") as handle:
        handle.write(f"{line}\n")


# --- lines and the files that hold them ---------------------------------------------------------


def line_from_name(name: str) -> Line | None:
    match = LINE_NAME.fullmatch(name)
    if match is None:
        return None
    return Line(int(match["postgres"]), (int(match["major"]), int(match["minor"])))


def override_path(name: str) -> str:
    return f"{BACKENDS}/{name}/{OVERRIDE_FILE}"


def expected_files(name: str) -> tuple[str, ...]:
    """The compose files a leg of line `name` hands Compose, base first."""
    if name == DEFAULT_LINE.name:
        return (BASE_FILE,)
    if name == NEWEST or line_from_name(name) is not None:
        return (BASE_FILE, override_path(name))
    raise LineError(
        f"--line {name!r} names no backend line: expected {DEFAULT_LINE.name}, {NEWEST}, or "
        "postgres-<major>-redis-<major>.<minor>"
    )


def images(text: str) -> dict[str, str]:
    """Each service's `image:` in a compose file, read as text (no YAML parser is locked).

    A blank line or a comment is skipped wherever it starts, as YAML does; only a key at column
    zero ends the `services:` block.
    """
    found: dict[str, str] = {}
    inside, service = False, ""
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            inside, service = line.rstrip() == "services:", ""
            continue
        if not inside:
            continue
        if match := SERVICE.match(line):
            service = match["name"]
        elif (match := IMAGE.match(line)) and service:
            found[service] = match["image"]
    return found


@dataclass(frozen=True)
class Tag:
    """One image's tag, and the file it was read from."""

    service: str
    major: int
    minor: int
    source: str

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}"


def parse_tag(service: str, image: str, source: str) -> Tag:
    match = TAG[service].fullmatch(image)
    if match is None:
        raise LineError(
            f"{source}: {service} image {image!r} is not "
            f"{service}:<major>.<minor>-alpine@sha256:<digest>"
        )
    return Tag(service, int(match["major"]), int(match["minor"]), source)


def effective_tags(root: pathlib.Path, files: Sequence[str]) -> dict[str, Tag]:
    """The image each service runs: a later file's `image` replaces an earlier one's."""
    chosen: dict[str, tuple[str, str]] = {}
    for name in files:
        path = root / name
        if not path.is_file():
            raise LineError(f"{name} does not exist")
        for service, image in images(path.read_text(encoding="utf-8")).items():
            if service in SERVICES:
                chosen[service] = (image, name)
    missing = [service for service in SERVICES if service not in chosen]
    if missing:
        raise LineError(f"no image for {', '.join(missing)} in {', '.join(files)}")
    return {service: parse_tag(service, *chosen[service]) for service in SERVICES}


def line_of(tags: Mapping[str, Tag]) -> Line:
    postgres, redis = tags["postgres"], tags["redis"]
    return Line(postgres.major, (redis.major, redis.minor))


def check_declared(name: str, tags: Mapping[str, Tag]) -> None:
    """(b): the files' tags are the line the leg declares."""
    found = line_of(tags)
    where = " and ".join(sorted({tag.source for tag in tags.values()}))
    if name == NEWEST:
        if not found.no_older_than(DEFAULT_LINE):
            raise LineError(
                f"the {NEWEST} line is {found.name}, older than the default line "
                f"{DEFAULT_LINE.name} ({where})"
            )
        return
    expected = DEFAULT_LINE if name == DEFAULT_LINE.name else line_from_name(name)
    if found != expected:
        raise LineError(
            f"the leg declares {name} but its images are postgres {found.postgres} and "
            f"redis {found.redis[0]}.{found.redis[1]} ({where})"
        )


# --- the leg's files ----------------------------------------------------------------------------


def leg_files(name: str, environ: Mapping[str, str]) -> tuple[str, ...]:
    """The files the leg hands Compose, which must be exactly its line's."""
    expected = expected_files(name)
    value = environ.get(COMPOSE_FILE, "").strip()
    if not value:
        raise LineError(
            f"{COMPOSE_FILE} is not set: expected {COMPOSE_PATH_SEPARATOR.join(expected)}"
        )
    files = tuple(value.split(COMPOSE_PATH_SEPARATOR))
    if files != expected:
        raise LineError(
            f"{COMPOSE_FILE}={value} is not line {name}'s files: expected "
            f"{COMPOSE_PATH_SEPARATOR.join(expected)}"
        )
    return files


# --- the running servers ------------------------------------------------------------------------


def postgres_argv(command: Sequence[str] = COMPOSE) -> list[str]:
    return [*command, "exec", "-T", "postgres", *PSQL]


def redis_argv(command: Sequence[str] = COMPOSE) -> list[str]:
    return [*command, "exec", "-T", "redis", *REDIS_INFO]


def ask(argv: Sequence[str], *, timeout: float = TIMEOUT_SECONDS) -> str:
    """What a command run through Compose printed; one that cannot answer fails the leg."""
    try:
        finished = subprocess.run(
            list(argv),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"cannot ask {' '.join(argv[:5])}: {type(exc).__name__}: {exc}")
    if finished.returncode != 0:
        fail(
            f"cannot ask {' '.join(argv[:5])}: exited {finished.returncode}: "
            f"{shown(finished.stderr.strip()[-SHOWN:])}"
        )
    return finished.stdout


def parse_postgres(output: str) -> tuple[int, int]:
    match = SERVER_VERSION.fullmatch(output.strip())
    if match is None:
        raise LineError(f"cannot read postgres's server_version from {shown(output)}")
    return int(match["major"]), int(match["minor"])


def parse_redis(output: str) -> tuple[int, int, int]:
    lines = [line.strip() for line in output.splitlines()]
    named = [line for line in lines if line.startswith("redis_version:")]
    match = REDIS_VERSION.fullmatch(named[0]) if len(named) == 1 else None
    if match is None:
        raise LineError(f"cannot read redis's redis_version from {shown(output)}")
    return int(match["major"]), int(match["minor"]), int(match["patch"])


def check_running(
    tags: Mapping[str, Tag], postgres: tuple[int, int], redis: tuple[int, ...]
) -> None:
    """(a): each server runs what its tag pins, to the tag's own precision."""
    for tag, running in ((tags["postgres"], postgres), (tags["redis"], redis)):
        if running[:2] != (tag.major, tag.minor):
            found = ".".join(str(part) for part in running)
            raise LineError(
                f"{tag.service} runs {found}, but its tag pins {tag.version} ({tag.source})"
            )


# --- the static shape of the lines, for the unit-lane guard -------------------------------------


OVERRIDE_LINE = re.compile(r"services:|  (?:postgres|redis):|    image: \S+")


def override_problems(text: str, source: str) -> list[str]:
    """An override sets the two images and nothing else, so a line differs only in its images."""
    problems = [
        f"{source}: {line!r} is not one of services:/postgres:/redis:/image:"
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#") and not OVERRIDE_LINE.fullmatch(line)
    ]
    found = images(text)
    if set(found) != set(SERVICES):
        problems.append(f"{source}: sets images for {sorted(found)}, expected {list(SERVICES)}")
    return problems


def backend_entries(root: pathlib.Path) -> list[str]:
    """The name of everything in `harness/backends/`, each meant to be one line's directory."""
    backends = root / BACKENDS
    return sorted(entry.name for entry in backends.iterdir()) if backends.is_dir() else []


def discover_lines(root: pathlib.Path) -> dict[str, tuple[str, ...]]:
    """Every backend line in the tree, by name, with the files its leg hands Compose. The
    default line is always the base file; a directory that repeats its name is a problem
    `static_problems` reports, never a second definition of it."""
    lines = {DEFAULT_LINE.name: (BASE_FILE,)}
    for name in backend_entries(root):
        lines.setdefault(name, (BASE_FILE, override_path(name)))
    return lines


def line_problems(root: pathlib.Path, name: str, files: Sequence[str]) -> list[str]:
    try:
        if name != DEFAULT_LINE.name and name != NEWEST and line_from_name(name) is None:
            return [f"{BACKENDS}/{name} is neither {NEWEST} nor postgres-<n>-redis-<n>.<n>"]
        check_declared(name, effective_tags(root, files))
    except LineError as exc:
        return [str(exc)]
    if len(files) > 1:
        return override_problems((root / files[-1]).read_text(encoding="utf-8"), files[-1])
    return []


def static_problems(root: pathlib.Path) -> list[str]:
    """Every way the tree's lines break the rules above; empty means every line holds."""
    lines = discover_lines(root)
    problems = [p for name, files in lines.items() for p in line_problems(root, name, files)]
    if DEFAULT_LINE.name in backend_entries(root):
        problems.append(f"{BACKENDS}/{DEFAULT_LINE.name} repeats the default line ({BASE_FILE})")
    if NEWEST not in lines:
        problems.append(f"{override_path(NEWEST)} is missing: the newest line has no file")
    return problems


# --- the leg ------------------------------------------------------------------------------------


def parse_line(argv: Sequence[str] | None) -> str:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--line", required=True, help="the leg's backend line, from its matrix")
    line: str = parser.parse_args(argv).line
    return line


def main(
    argv: Sequence[str] | None = None,
    *,
    root: pathlib.Path = pathlib.Path("."),
    environ: Mapping[str, str] | None = None,
    ask_postgres: Callable[[], str] | None = None,
    ask_redis: Callable[[], str] | None = None,
) -> int:
    name = parse_line(argv)
    try:
        files = leg_files(name, os.environ if environ is None else environ)
        tags = effective_tags(root, files)
        postgres_out = ask(postgres_argv()) if ask_postgres is None else ask_postgres()
        redis_out = ask(redis_argv()) if ask_redis is None else ask_redis()
        postgres, redis = parse_postgres(postgres_out), parse_redis(redis_out)
        print(f"postgres: server_version {postgres[0]}.{postgres[1]}")
        print(f"redis: redis_version {'.'.join(str(part) for part in redis)}")
        check_running(tags, postgres, redis)
        check_declared(name, tags)
    except LineError as exc:
        fail(str(exc))
    report(
        f"backend line {name}: postgres {postgres[0]}.{postgres[1]} and redis "
        f"{'.'.join(str(part) for part in redis)}, as {' + '.join(files)} pin"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
