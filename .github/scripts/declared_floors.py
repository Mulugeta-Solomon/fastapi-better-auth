"""Hold a floors lane to its floors: every direct dependency is installed at the `>=` it declares.

The two floors jobs (`floors` and `e2e-floors`) run `uv lock --resolution lowest-direct`, then
sync, and their names say that the declared floors are what the tests ran on. Nothing else reads
what was installed: a constraint, a `[tool.uv]` setting or a development-group bound raised alone
would resolve a dependency above its floor and leave both lanes green under a name no longer true.

This reads `pyproject.toml`'s `[project] dependencies` and `[project.optional-dependencies]`
(Python 3.10 has no `tomllib`, so a small reader of the one shape those lists take), and for each
requirement compares the installed version with its `>=` bound; `0.133` and `0.133.0` are one
version. It prints one line per requirement, so the job's log carries the proof, then the count.

It fails closed. A requirement it cannot read, one with no `>=` bound (or two), a distribution that
is not installed, a version that is not the floor, and a `pyproject.toml` it cannot read whole each
fail with a message of their own, never a skip. An environment marker is ignored on purpose: a
requirement that does not apply to a lane's Python and is not installed there fails, and the fix
is then a decision for a person, not an allowlist here.

Run it from the repository root, in the environment the tests run in:
`uv run --frozen python .github/scripts/declared_floors.py`.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import pathlib
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass

PYPROJECT = "pyproject.toml"
EXTRAS = "project.optional-dependencies"
VERSION = r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,5}"
"""ASCII digits, bounded: a bound or an installed version in any other shape is not a floor."""
RELEASE = re.compile(VERSION)
REQUIREMENT = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)[ \t]*(?:\[[A-Za-z0-9._, \t-]*\])?"
    r"[ \t]*(?P<spec>[^;]*?)[ \t]*(?:;.*)?"
)
CLAUSE = re.compile(rf"(?P<operator>>=|<)[ \t]*(?P<version>{VERSION})")
HEADER = re.compile(r"^\[(?P<name>[^\[\]\n]+)\][ \t]*(?:#.*)?$", re.MULTILINE)
KEY_PART = r"""[A-Za-z0-9_-]+|"[^"\n]*"|'[^'\n]*'"""
PART = re.compile(KEY_PART)
PROJECT_KEY = re.compile(
    rf"^(?P<indent>[ \t]*)(?P<key>(?:{KEY_PART})(?:[ \t]*\.[ \t]*(?:{KEY_PART}))*)[ \t]*=[ \t]*"
    r"(?P<list>\[)?",
    re.MULTILINE,
)
BARE_ASSIGNMENT = re.compile(r"(?P<key>[A-Za-z0-9_-]+)[ \t]*=[ \t]*(?P<list>\[)?")
BLANK_LINES = re.compile(r"(?:[ \t\r]*(?:#[^\n]*)?\n)*")
LINE_END = re.compile(r"[ \t\r]*(?:#[^\n]*)?\n")
HEADER_NOISE = re.compile(r"[\s\"']")
PLAIN = re.compile(r"[A-Za-z0-9.+!_-]{1,64}")
"""A version string that is safe to print as it is; anything else is quoted."""
SEPARATORS = " \t\r\n,"


class FloorError(Exception):
    """A `pyproject.toml` or a requirement that cannot be read; the message says which."""


@dataclass(frozen=True)
class Requirement:
    """One declared requirement: its distribution and the `>=` bound as written."""

    name: str
    floor_text: str


# --- reading pyproject.toml ---------------------------------------------------------------------


def line_at(text: str, start: int) -> str:
    """The line that begins at `start`, bounded, for a message."""
    return text[start:].split("\n", 1)[0][:64]


def check_headers(names: Sequence[str]) -> None:
    """Refuse a header for `[project]` or the extras that is written any way but the plain one."""
    seen: set[str] = set()
    for raw in names:
        plain = HEADER_NOISE.sub("", raw)
        if plain not in ("project", EXTRAS) and not plain.startswith(f"{EXTRAS}."):
            continue
        if plain != raw or plain not in ("project", EXTRAS):
            raise FloorError(
                f"table header {raw[:64]!r} cannot be read: write [project] and [{EXTRAS}] plainly"
            )
        if plain in seen:
            raise FloorError(f"table header {raw!r} is written twice")
        seen.add(plain)


def sections(text: str) -> dict[str, str]:
    """Each table's body, by its header's name."""
    headers = list(HEADER.finditer(text))
    check_headers([header["name"].strip() for header in headers])
    return {
        header["name"].strip(): text[
            header.end() : headers[index + 1].start() if index + 1 < len(headers) else len(text)
        ]
        for index, header in enumerate(headers)
    }


def strings(text: str, start: int, where: str) -> tuple[list[str], int]:
    """The double-quoted strings of the TOML list that opened just before `start`, and where it ends."""
    found: list[str] = []
    index = start
    while index < len(text):
        char = text[index]
        if char == "]":
            return found, index + 1
        if char == '"':
            end = text.find('"', index + 1)
            if end < 0 or "\n" in text[index:end] or "\\" in text[index:end]:
                raise FloorError(f"{where}: a string this cannot read")
            found.append(text[index + 1 : end])
            index = end + 1
        elif char == "#":
            newline = text.find("\n", index)
            index = len(text) if newline < 0 else newline
        elif char in SEPARATORS:
            index += 1
        else:
            raise FloorError(f"{where}: unexpected {char!r} in a requirement list")
    raise FloorError(f"{where}: the list is never closed")


def requirement_texts(text: str) -> list[str]:
    """Every requirement `[project] dependencies` and the optional extras declare, as written."""
    tables = sections(text)
    if "project" not in tables:
        raise FloorError(f"{PYPROJECT} has no [project] table")
    if EXTRAS not in tables:
        raise FloorError(f"{PYPROJECT} has no [{EXTRAS}] table")
    project = tables["project"]
    dependencies = project_dependencies(project)
    if len(dependencies) != 1 or dependencies[0]["list"] is None:
        raise FloorError("[project] has no dependencies list")
    listed, _ = strings(project, dependencies[0].end(), "[project] dependencies")
    return listed + extra_requirements(tables[EXTRAS])


def project_dependencies(project: str) -> list[re.Match[str]]:
    """The `dependencies = ` assignments of `[project]`; any other way to declare requirements there
    is refused. A quoted key is refused whatever it names: `"depend\\u0065ncies"` is that key."""
    found: list[re.Match[str]] = []
    for match in PROJECT_KEY.finditer(project):
        parts = PART.findall(match["key"])
        quoted = any(part[0] in "\"'" for part in parts)
        extras = parts[0] == "optional-dependencies"
        misplaced = parts[0] == "dependencies" and (match["indent"] or len(parts) > 1)
        if quoted or extras or misplaced:
            raise FloorError(
                f"[project] {match['key'][:64]!r} declares requirements in a way this cannot read:"
                f" write `dependencies = [...]` and the [{EXTRAS}] table"
            )
        if parts[0] == "dependencies":
            found.append(match)
    return found


def extra_requirements(body: str) -> list[str]:
    """Every requirement of the extras table, read front to back: after the declarations it read,
    only blank lines and comments may remain, so no declaration is passed over."""
    body += "\n"
    listed: list[str] = []
    position = 0
    while True:
        blank = BLANK_LINES.match(body, position)
        position = blank.end() if blank else position
        if position >= len(body):
            return listed
        found = BARE_ASSIGNMENT.match(body, position)
        if found is None:
            raise FloorError(f"[{EXTRAS}] cannot read {line_at(body, position)!r}")
        if found["list"] is None:
            raise FloorError(f"[{EXTRAS}] {found['key']} is not a list of strings")
        items, end = strings(body, found.end(), f"[{EXTRAS}] {found['key']}")
        tail = LINE_END.match(body, end)
        if tail is None:
            raise FloorError(
                f"[{EXTRAS}] {found['key']}: cannot read {line_at(body, end)!r} after the list"
            )
        listed += items
        position = tail.end()


def parse_requirement(text: str) -> Requirement:
    """The distribution and `>=` bound of one requirement; anything else is a `FloorError`."""
    match = REQUIREMENT.fullmatch(text.strip())
    if match is None:
        raise FloorError(f"{text}: cannot read this requirement")
    spec = match["spec"]
    clauses = [CLAUSE.fullmatch(clause.strip()) for clause in spec.split(",")] if spec else []
    if any(clause is None for clause in clauses):
        raise FloorError(f"{text}: cannot read this requirement")
    floors = [clause["version"] for clause in clauses if clause and clause["operator"] == ">="]
    if len(floors) != 1:
        raise FloorError(f"{text}: declares {'no' if not floors else 'more than one'} >= floor")
    return Requirement(match["name"], floors[0])


def declared_requirements(text: str) -> list[Requirement]:
    """Every declared requirement, parsed; the first one that cannot be read raises."""
    return [parse_requirement(item) for item in requirement_texts(text)]


# --- comparing with what is installed -----------------------------------------------------------


def release(version: str) -> tuple[int, ...] | None:
    """A plain release as numbers, or `None` for anything else (a pre-release, a local build)."""
    if RELEASE.fullmatch(version) is None:
        return None
    return tuple(int(part) for part in version.split("."))


def at_floor(floor: str, version: str) -> bool:
    """Equal after padding with zeros: `0.133` is `0.133.0`."""
    wanted, found = release(floor), release(version)
    if wanted is None or found is None:
        return False
    width = max(len(wanted), len(found))
    return wanted + (0,) * (width - len(wanted)) == found + (0,) * (width - len(found))


def shown(version: str) -> str:
    return version if PLAIN.fullmatch(version) else repr(version[:64])


def installed_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def check(text: str, installed: Callable[[str], str | None]) -> tuple[list[str], list[str]]:
    """One proof line per requirement at its floor, and one problem per requirement that is not."""
    proof: list[str] = []
    problems: list[str] = []
    for item in requirement_texts(text):
        try:
            requirement = parse_requirement(item)
        except FloorError as exc:
            problems.append(str(exc))
            continue
        name, floor = requirement.name, requirement.floor_text
        version = installed(name)
        if version is None:
            problems.append(f"{name}: declared >={floor} but it is not installed")
        elif at_floor(floor, version):
            proof.append(f"{name} {version} == declared floor {floor}")
        else:
            problems.append(f"{name}: declared floor {floor}, installed {shown(version)}")
    return proof, problems


def error(message: str) -> int:
    print(f"::error::{message}", file=sys.stderr)
    return 1


def main(
    argv: Sequence[str] | None = None,
    *,
    root: pathlib.Path = pathlib.Path("."),
    installed: Callable[[str], str | None] = installed_version,
) -> int:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        text = (root / PYPROJECT).read_text(encoding="utf-8")
        proof, problems = check(text, installed)
    except (OSError, FloorError) as exc:
        return error(f"cannot read the declared floors from {PYPROJECT}: {exc}")
    for line in proof:
        print(line)
    for problem in problems:
        error(problem)
    if problems:
        return 1
    print(f"{len(proof)} direct dependencies installed at their declared floors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
