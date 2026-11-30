"""COMPATIBILITY.md's backend-lines table is the lines under `harness/`, or a claim nobody re-checks.

The table names each line the live job runs, its Postgres major and Redis major.minor, the
compose files its leg hands Compose and the job that runs it. It is compared at line
granularity: a patch or digest bump changes no cell, so Dependabot's pull requests stay green,
while a line added, dropped or moved without the table turns this red. The newest line's
versions are whatever Dependabot last brought, so its row states only its floor, the default line.
"""

from __future__ import annotations

import pathlib
from collections.abc import Callable
from typing import Protocol, cast

import pytest

from tests.script_loader import load_script_module

Edit = Callable[[str], str]
"""A planted edit of a file's text."""
ROOT = pathlib.Path(__file__).resolve().parents[1]
COMPATIBILITY = ROOT / "COMPATIBILITY.md"
HEADING = "## Backend lines"
HEADER = ("Line", "Postgres", "Redis", "Compose files", "Job", "When")
DEFAULT_MARK = " (default)"
WHEN = "every pull request, and every push to `main`"
FEWEST_ROWS = 3


class LineLike(Protocol):
    postgres: int
    redis: tuple[int, int]

    @property
    def name(self) -> str: ...


class Script(Protocol):
    DEFAULT_LINE: LineLike
    NEWEST: str

    def discover_lines(self, root: pathlib.Path) -> dict[str, tuple[str, ...]]: ...

    def line_from_name(self, name: str) -> LineLike | None: ...


@pytest.fixture(scope="module")
def script() -> Script:
    return cast(Script, load_script_module("harness_backend_versions"))


def table(text: str) -> list[tuple[str, ...]]:
    """The rows under the backend-lines heading, split into cells, up to the first non-row."""
    rows: list[tuple[str, ...]] = []
    inside = False
    for line in text.splitlines():
        if line.startswith("## "):
            if rows:
                break
            inside = line.strip() == HEADING
            continue
        if not inside:
            continue
        if not line.startswith("|"):
            if rows:
                break
            continue
        rows.append(tuple(cell.strip() for cell in line.strip().strip("|").split("|")))
    return rows


def expected_row(script: Script, name: str, files: tuple[str, ...]) -> tuple[str, ...]:
    default = script.DEFAULT_LINE
    if name == script.NEWEST:
        postgres = f"newest major, no older than {default.postgres}"
        redis = f"newest minor, no older than {default.redis[0]}.{default.redis[1]}"
    else:
        line = script.line_from_name(name)
        assert line is not None, name
        postgres, redis = str(line.postgres), f"{line.redis[0]}.{line.redis[1]}"
    mark = DEFAULT_MARK if name == default.name else ""
    return (
        f"`{name}`{mark}",
        postgres,
        redis,
        " + ".join(f"`{path}`" for path in files),
        f"`e2e ({name})`, gating",
        WHEN,
    )


def table_problems(script: Script, text: str, root: pathlib.Path) -> list[str]:
    rows = table(text)
    if not rows:
        return [f"no table under {HEADING!r}"]
    header, _rule, *body = rows
    if header != HEADER:
        return [f"the table's header is {header}, expected {HEADER}"]
    expected = [expected_row(script, n, f) for n, f in script.discover_lines(root).items()]
    problems = [f"no row says {row}" for row in expected if row not in body]
    problems += [f"the row {row} is no line under harness/" for row in body if row not in expected]
    return problems


def test_the_table_is_the_lines_under_harness(script: Script) -> None:
    text = COMPATIBILITY.read_text(encoding="utf-8")

    assert len(table(text)) >= FEWEST_ROWS + 2
    assert table_problems(script, text, ROOT) == []


TABLE_EDITS: list[Edit] = [
    lambda text: "\n".join(line for line in text.splitlines() if not line.startswith("| `newest`")),
    lambda text: text.replace(
        "| `postgres-17-redis-7.4` | 17 | 7.4 |", "| `postgres-17-redis-7.4` | 18 | 7.4 |"
    ),
    lambda text: text.replace("`postgres-18-redis-8.10` (default)", "`postgres-18-redis-8.10`"),
    lambda text: text.replace("no older than 8.10", "no older than 8.8"),
    lambda text: text.replace("`e2e (newest)`, gating", "`e2e (newest)`, advisory"),
]


@pytest.mark.parametrize(
    "edit",
    TABLE_EDITS,
    ids=["row-dropped", "held-version", "default-unmarked", "newest-floor", "job"],
)
def test_a_planted_table_that_drifted_is_named(script: Script, edit: Callable[[str], str]) -> None:
    text = COMPATIBILITY.read_text(encoding="utf-8")
    edited = edit(text)
    assert edited != text, "the planted edit did not apply"

    assert table_problems(script, edited, ROOT) != []


def test_a_line_added_without_a_row_is_named(script: Script, tmp_path: pathlib.Path) -> None:
    directory = tmp_path / "harness" / "backends" / "postgres-16-redis-7.2"
    directory.mkdir(parents=True)
    for name in ("postgres-17-redis-7.4", "newest"):
        (tmp_path / "harness" / "backends" / name).mkdir()

    problems = table_problems(script, COMPATIBILITY.read_text(encoding="utf-8"), tmp_path)

    assert len(problems) == 1
    assert "postgres-16-redis-7.2" in problems[0]


def test_the_canary_is_said_to_run_on_the_default_line(script: Script) -> None:
    text = COMPATIBILITY.read_text(encoding="utf-8")
    section = text.split(HEADING, 1)[1].split("\n## ", 1)[0]

    assert f"The canary runs on the default line, `{script.DEFAULT_LINE.name}`." in section
