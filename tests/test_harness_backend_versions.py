"""The live job's backend check: a leg runs on the Postgres and Redis its line names, or fails.

`.github/scripts/harness_backend_versions.py` runs in every e2e leg right after the harness
starts. It reads the compose files the leg hands Compose (`COMPOSE_FILE`), asks the running
Postgres for `server_version` and the running Redis for `redis_version`, prints both, and fails
before any test unless the servers match the image tags in those files and the files match the
line the leg declares (`--line`). A leg that ran green on the wrong images would claim a backend
line nothing tested.

Docker is never run here: the servers are injected callables, and the subprocess edge is driven
through stand-in commands. That the real read works is each live leg's own job.
"""

from __future__ import annotations

import pathlib
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import NamedTuple, Protocol, cast

import pytest

from tests.script_loader import load_script_module

DIGEST = "0" * 64
BASE = "harness/docker-compose.yml"
HELD = "postgres-17-redis-7.4"
HELD_FILES = f"{BASE}:harness/backends/{HELD}/docker-compose.yml"
NEWEST_FILES = f"{BASE}:harness/backends/newest/docker-compose.yml"


class LineLike(Protocol):
    postgres: int
    redis: tuple[int, int]

    @property
    def name(self) -> str: ...


class Script(Protocol):
    DEFAULT_LINE: LineLike
    NEWEST: str

    def main(
        self,
        argv: Sequence[str] | None = None,
        *,
        root: pathlib.Path = ...,
        environ: Mapping[str, str] | None = None,
        ask_postgres: Callable[[], str] | None = None,
        ask_redis: Callable[[], str] | None = None,
    ) -> int: ...

    def ask(self, argv: Sequence[str], *, timeout: float = ...) -> str: ...

    def postgres_argv(self, command: Sequence[str] = ...) -> list[str]: ...

    def redis_argv(self, command: Sequence[str] = ...) -> list[str]: ...

    def parse_postgres(self, output: str) -> tuple[int, int]: ...

    def parse_redis(self, output: str) -> tuple[int, int, int]: ...


class Servers(NamedTuple):
    postgres: str
    redis: str


class Asked:
    """Stands in for `docker compose exec`: a fixed answer, and a count of who was asked."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return self.answer


@pytest.fixture(scope="module")
def script() -> Script:
    return cast(Script, load_script_module("harness_backend_versions"))


@pytest.fixture
def summary(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """The step summary file, empty, so every line the check writes there can be asserted."""
    path = tmp_path / "summary.md"
    path.touch()
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(path))
    return path


def compose_text(postgres: str, redis: str, *, base: bool) -> str:
    """A compose file holding the two images; a base file also carries a service of its own."""
    extra = "  auth:\n    build:\n      context: ./auth-server\n" if base else ""
    return (
        "services:\n"
        f"  postgres:\n    image: postgres:{postgres}-alpine@sha256:{DIGEST}\n"
        f"  redis:\n    image: redis:{redis}-alpine@sha256:{DIGEST}\n"
        f"{extra}"
    )


def tree(
    root: pathlib.Path, base: tuple[str, str], backends: Mapping[str, tuple[str, str]]
) -> pathlib.Path:
    """A repository root holding a base compose file and one override per backend line."""
    harness = root / "harness"
    harness.mkdir(parents=True)
    (harness / "docker-compose.yml").write_text(compose_text(*base, base=True), encoding="utf-8")
    for name, (postgres, redis) in backends.items():
        directory = harness / "backends" / name
        directory.mkdir(parents=True)
        (directory / "docker-compose.yml").write_text(
            compose_text(postgres, redis, base=False), encoding="utf-8"
        )
    return root


def run(
    script: Script,
    root: pathlib.Path,
    line: str,
    compose_file: str | None,
    servers: Servers,
) -> tuple[int, Asked, Asked]:
    postgres, redis = Asked(servers.postgres), Asked(servers.redis)
    environ = {} if compose_file is None else {"COMPOSE_FILE": compose_file}
    code = script.main(
        ["--line", line], root=root, environ=environ, ask_postgres=postgres, ask_redis=redis
    )
    return code, postgres, redis


def info(version: str) -> str:
    """What `redis-cli INFO server` prints: a section header and `field:value` lines, CRLF."""
    return f"# Server\r\nredis_version:{version}\r\nredis_mode:standalone\r\n"


def fails(
    script: Script,
    capsys: pytest.CaptureFixture[str],
    root: pathlib.Path,
    line: str,
    compose_file: str | None,
    servers: Servers,
) -> str:
    """The check exits 1; returns its error text."""
    with pytest.raises(SystemExit) as exited:
        run(script, root, line, compose_file, servers)
    assert exited.value.code == 1
    return capsys.readouterr().err


# --- the default line ---------------------------------------------------------------------------


def test_the_default_line_is_postgres_18_and_redis_8_10(script: Script) -> None:
    """What a production deployment runs; the base compose file is held to this in code."""
    assert (script.DEFAULT_LINE.postgres, script.DEFAULT_LINE.redis) == (18, (8, 10))
    assert script.DEFAULT_LINE.name == "postgres-18-redis-8.10"


def test_a_default_leg_on_its_own_servers_passes_and_prints_both_versions(
    script: Script,
    tmp_path: pathlib.Path,
    summary: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {HELD: ("17.12", "7.4"), "newest": ("19.0", "8.12")})

    code, postgres, redis = run(
        script, root, "postgres-18-redis-8.10", BASE, Servers("18.7", info("8.10.2"))
    )

    assert code == 0
    assert (postgres.calls, redis.calls) == (1, 1)
    out = capsys.readouterr().out
    assert "postgres: server_version 18.7" in out
    assert "redis: redis_version 8.10.2" in out
    assert "postgres-18-redis-8.10" in summary.read_text(encoding="utf-8")


# --- the held and newest lines ------------------------------------------------------------------


def test_a_held_leg_on_its_own_servers_passes(script: Script, tmp_path: pathlib.Path) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {HELD: ("17.12", "7.4")})

    assert run(script, root, HELD, HELD_FILES, Servers("17.12", info("7.4.7")))[0] == 0


def test_a_newest_leg_a_bot_moved_up_still_passes(script: Script, tmp_path: pathlib.Path) -> None:
    """Dependabot moves `newest` across majors and minors; the leg must stay green."""
    root = tree(tmp_path, ("18.7", "8.10"), {"newest": ("20.1", "8.14")})

    assert run(script, root, "newest", NEWEST_FILES, Servers("20.1", info("8.14.0")))[0] == 0


@pytest.mark.parametrize(
    ("postgres", "redis"),
    [("17.12", "8.12"), ("19.0", "7.4"), ("19.0", "8.8")],
    ids=["postgres-older", "redis-major-older", "redis-minor-older"],
)
def test_a_newest_line_older_than_the_default_fails(
    script: Script,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    postgres: str,
    redis: str,
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {"newest": (postgres, redis)})

    error = fails(
        script, capsys, root, "newest", NEWEST_FILES, Servers(postgres, info(f"{redis}.0"))
    )

    assert "older than the default line postgres-18-redis-8.10" in error
    assert "harness/backends/newest/docker-compose.yml" in error


def test_a_held_file_whose_tags_left_its_line_fails_naming_the_file(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A bump that moved the held line onto 18 would collapse two lines into one."""
    root = tree(tmp_path, ("18.7", "8.10"), {HELD: ("18.7", "7.4")})

    error = fails(script, capsys, root, HELD, HELD_FILES, Servers("18.7", info("7.4.7")))

    assert f"declares {HELD}" in error
    assert "postgres 18" in error
    assert f"harness/backends/{HELD}/docker-compose.yml" in error


def test_a_base_file_moved_off_the_default_line_fails(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tree(tmp_path, ("19.0", "8.10"), {})

    error = fails(
        script, capsys, root, "postgres-18-redis-8.10", BASE, Servers("19.0", info("8.10.2"))
    )

    assert "declares postgres-18-redis-8.10" in error
    assert BASE in error


# --- the servers against the files --------------------------------------------------------------


@pytest.mark.parametrize(
    ("servers", "named"),
    [
        (Servers("17.12", info("8.10.2")), ("postgres", "18.7", "17.12")),
        (Servers("18.6", info("8.10.2")), ("postgres", "18.7", "18.6")),
        (Servers("18.7", info("7.4.7")), ("redis", "8.10", "7.4.7")),
        (Servers("18.7", info("8.12.0")), ("redis", "8.10", "8.12.0")),
    ],
    ids=["postgres-major", "postgres-minor", "redis-major", "redis-minor"],
)
def test_a_server_that_is_not_what_its_tag_names_fails_saying_what_and_where(
    script: Script,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    servers: Servers,
    named: tuple[str, str, str],
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {})

    error = fails(script, capsys, root, "postgres-18-redis-8.10", BASE, servers)

    service, expected, found = named
    assert f"{service} runs {found}" in error
    assert f"tag pins {expected}" in error
    assert BASE in error


def test_the_versions_are_printed_before_a_mismatch_fails(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The job log shows what ran even when the leg is refused."""
    root = tree(tmp_path, ("18.7", "8.10"), {})

    with pytest.raises(SystemExit):
        run(script, root, "postgres-18-redis-8.10", BASE, Servers("17.12", info("7.4.7")))

    out = capsys.readouterr().out
    assert "server_version 17.12" in out
    assert "redis_version 7.4.7" in out


def test_the_override_wins_over_the_base_file(script: Script, tmp_path: pathlib.Path) -> None:
    """Compose: for `image`, the later file's value replaces the earlier one's."""
    root = tree(tmp_path, ("18.7", "8.10"), {HELD: ("17.12", "7.4")})

    assert run(script, root, HELD, HELD_FILES, Servers("17.12", info("7.4.7")))[0] == 0
    with pytest.raises(SystemExit):
        run(script, root, HELD, HELD_FILES, Servers("18.7", info("8.10.2")))


def test_a_comment_at_column_zero_does_not_end_the_services_block(
    script: Script, tmp_path: pathlib.Path
) -> None:
    """YAML reads a `#` line as a comment wherever it starts: the image after it still counts."""
    root = tree(tmp_path, ("18.7", "8.10"), {HELD: ("17.12", "7.4")})
    held = root / "harness" / "backends" / HELD / "docker-compose.yml"
    text = held.read_text(encoding="utf-8")
    assert "  redis:\n" in text
    held.write_text(text.replace("  redis:\n", "# the held Redis\n\n  redis:\n"), encoding="utf-8")

    assert run(script, root, HELD, HELD_FILES, Servers("17.12", info("7.4.12")))[0] == 0


def test_a_key_at_column_zero_ends_the_services_block(
    script: Script, tmp_path: pathlib.Path
) -> None:
    """What sits under another top-level key is no service, whatever it is named."""
    root = tree(tmp_path, ("18.7", "8.10"), {})
    base = root / BASE
    spare = f"x-spare: # not a service\n  redis:\n    image: redis:7.4-alpine@sha256:{DIGEST}\n"
    base.write_text(base.read_text(encoding="utf-8") + spare, encoding="utf-8")

    line = "postgres-18-redis-8.10"
    assert run(script, root, line, BASE, Servers("18.7", info("8.10.3")))[0] == 0


# --- what the leg was told to use ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "compose_file"),
    [
        (HELD, BASE),
        ("postgres-18-redis-8.10", HELD_FILES),
        ("newest", HELD_FILES),
        (HELD, f"{HELD_FILES}:{BASE}"),
        (HELD, f"harness/backends/{HELD}/docker-compose.yml"),
    ],
    ids=["held-on-base", "default-with-override", "newest-on-held", "extra-file", "no-base"],
)
def test_files_that_are_not_the_declared_lines_fail_before_any_server_is_asked(
    script: Script,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    line: str,
    compose_file: str,
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {HELD: ("17.12", "7.4"), "newest": ("19.0", "8.12")})
    postgres, redis = Asked("18.7"), Asked(info("8.10.2"))

    with pytest.raises(SystemExit) as exited:
        script.main(
            ["--line", line],
            root=root,
            environ={"COMPOSE_FILE": compose_file},
            ask_postgres=postgres,
            ask_redis=redis,
        )

    assert exited.value.code == 1
    assert (postgres.calls, redis.calls) == (0, 0)
    error = capsys.readouterr().err
    assert "COMPOSE_FILE" in error
    assert compose_file in error


@pytest.mark.parametrize("value", [None, "", "  "], ids=["unset", "empty", "blank"])
def test_a_leg_that_hands_compose_no_files_fails(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], value: str | None
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {})

    error = fails(
        script, capsys, root, "postgres-18-redis-8.10", value, Servers("18.7", info("8.10.2"))
    )

    assert "COMPOSE_FILE" in error


@pytest.mark.parametrize(
    "line",
    ["", "default", "postgres-18", "postgres-18-redis-8", "Newest", "postgres-18-redis-8.10\n"],
)
def test_a_line_that_names_no_backend_line_is_refused(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], line: str
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {})

    error = fails(script, capsys, root, line, BASE, Servers("18.7", info("8.10.2")))

    assert "--line" in error


def test_a_declared_line_with_no_file_fails(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {})

    error = fails(script, capsys, root, HELD, HELD_FILES, Servers("17.12", info("7.4.7")))

    assert f"harness/backends/{HELD}/docker-compose.yml" in error


@pytest.mark.parametrize(
    "image",
    [
        "postgres:18-alpine@sha256:" + DIGEST,
        "postgres:18.7@sha256:" + DIGEST,
        "postgres:18.7-alpine",
        "mysql:18.7-alpine@sha256:" + DIGEST,
        "postgres:18.7-alpine@sha256:" + DIGEST + "-patched",
    ],
    ids=["no-minor", "no-variant", "no-digest", "another-image", "text-after-the-digest"],
)
def test_a_tag_that_cannot_be_read_fails_naming_the_file(
    script: Script,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    image: str,
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {})
    base = root / BASE
    text = base.read_text(encoding="utf-8")
    base.write_text(text.replace(f"postgres:18.7-alpine@sha256:{DIGEST}", image), encoding="utf-8")

    error = fails(
        script, capsys, root, "postgres-18-redis-8.10", BASE, Servers("18.7", info("8.10.2"))
    )

    assert BASE in error
    assert "postgres" in error


# --- reading the servers ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "expected"),
    [("18.7", (18, 7)), ("19.0\n", (19, 0)), ("17.12 (Debian 17.12-1.pgdg13+1)", (17, 12))],
)
def test_server_version_is_read_as_major_and_minor(
    script: Script, output: str, expected: tuple[int, int]
) -> None:
    assert script.parse_postgres(output) == expected


@pytest.mark.parametrize(
    "output", ["", "18", "19beta1", "18.7.1", "v18.7", "server_version\n18.7", "18.7 junk"]
)
def test_a_server_version_that_cannot_be_read_fails_the_leg(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], output: str
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {})

    error = fails(
        script, capsys, root, "postgres-18-redis-8.10", BASE, Servers(output, info("8.10.2"))
    )

    assert "cannot read postgres's server_version" in error


@pytest.mark.parametrize(
    ("output", "expected"),
    [(info("8.10.2"), (8, 10, 2)), ("redis_version:7.4.7\n", (7, 4, 7))],
)
def test_redis_version_is_read_from_info_server(
    script: Script, output: str, expected: tuple[int, int, int]
) -> None:
    assert script.parse_redis(output) == expected


@pytest.mark.parametrize(
    "output",
    [
        "",
        "# Server\r\nredis_mode:standalone\r\n",
        "redis_version:8.10\r\n",
        "redis_version:8.10.2-rc1\r\n",
        "redis_version:8.10.2\r\nredis_version:7.4.7\r\n",
        "Error: Connection refused",
    ],
    ids=["empty", "missing", "partial", "suffixed", "twice", "error"],
)
def test_a_redis_version_that_cannot_be_read_fails_the_leg(
    script: Script, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], output: str
) -> None:
    root = tree(tmp_path, ("18.7", "8.10"), {})

    error = fails(script, capsys, root, "postgres-18-redis-8.10", BASE, Servers("18.7", output))

    assert "cannot read redis's redis_version" in error


def test_postgres_is_asked_through_compose_for_its_server_version(script: Script) -> None:
    argv = script.postgres_argv(("docker", "compose"))

    assert argv[:5] == ["docker", "compose", "exec", "-T", "postgres"]
    assert argv[5] == "psql"
    assert argv[-2:] == ["-c", "SHOW server_version"]
    assert "-tA" in argv
    assert "-f" not in argv[:3], "COMPOSE_FILE, not -f, names the leg's files"


def test_redis_is_asked_through_compose_for_info_server(script: Script) -> None:
    assert script.redis_argv(("docker", "compose")) == [
        "docker",
        "compose",
        "exec",
        "-T",
        "redis",
        "redis-cli",
        "INFO",
        "server",
    ]


def test_the_ask_returns_what_the_command_printed(script: Script) -> None:
    assert script.ask([sys.executable, "-c", "print('18.7')"], timeout=30) == "18.7\n"


@pytest.mark.parametrize(
    ("argv", "timeout"),
    [
        ([sys.executable, "-c", "import sys; sys.exit('service \"postgres\" is not running')"], 30),
        ([sys.executable, "-c", "import time; time.sleep(30)"], 1.0),
        (["a-docker-binary-that-is-not-installed"], 30),
    ],
    ids=["exits-non-zero", "hangs", "not-installed"],
)
def test_a_server_that_cannot_be_asked_fails_the_leg(
    script: Script, capsys: pytest.CaptureFixture[str], argv: list[str], timeout: float
) -> None:
    with pytest.raises(SystemExit) as exited:
        script.ask(argv, timeout=timeout)

    assert exited.value.code == 1
    assert "cannot ask" in capsys.readouterr().err
