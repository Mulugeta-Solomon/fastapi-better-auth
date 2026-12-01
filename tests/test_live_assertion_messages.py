"""No assertion message under `tests/e2e/` reads a response body, a header or a cookie.

`assert resp.status_code == 200, resp.text` prints the body into the CI log of a public repository
when it fails: an error body, or, on a 2xx a sign-in answers, a body with a session token. A live
assertion's message names the response with `response_note(resp)` (the status, and upstream's error
code), or says something fixed. This reads every `*.py` under `tests/e2e/` as a syntax tree and
fails, with `file:line`, on each `assert` whose message expression reads `.text`, `.content`,
`.headers` or `.cookies`, or calls `.json()` or `json.loads`.

It reads the message only. An operand (`assert x.json() == {...}`) is the test's own, and a message
that names a variable it bound earlier is not followed.
"""

from __future__ import annotations

import ast
import pathlib
from typing import NamedTuple

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
E2E = ROOT / "tests" / "e2e"
BODY_ATTRIBUTES = frozenset({"text", "content", "headers", "cookies"})
FEWEST_FILES = 30
"""Fewer Python files than this under tests/e2e/ means the walk is broken, not that the lane shrank."""


class Site(NamedTuple):
    line: int
    reads: tuple[str, ...]


def reads_in(message: ast.expr) -> tuple[str, ...]:
    """What `message` reads of a response, as the spelling that would print it."""
    found: set[str] = set()
    for node in ast.walk(message):
        if isinstance(node, ast.Attribute) and node.attr in BODY_ATTRIBUTES:
            found.add(f".{node.attr}")
        if isinstance(node, ast.Call) and is_a_json_read(node.func):
            found.add("json")
    return tuple(sorted(found))


def is_a_json_read(func: ast.expr) -> bool:
    """`x.json()`, `json.loads(...)` or a bare `loads(...)`."""
    if isinstance(func, ast.Attribute):
        loads_from_json = (
            func.attr == "loads" and isinstance(func.value, ast.Name) and func.value.id == "json"
        )
        return func.attr == "json" or loads_from_json
    return isinstance(func, ast.Name) and func.id == "loads"


def message_sites(source: str) -> list[Site]:
    """Each `assert` in `source` whose message reads a response, by the line the assert starts on."""
    tree = ast.parse(source)
    return sorted(
        Site(node.lineno, reads)
        for node in ast.walk(tree)
        if isinstance(node, ast.Assert) and node.msg is not None and (reads := reads_in(node.msg))
    )


def e2e_files() -> list[pathlib.Path]:
    return sorted(path for path in E2E.rglob("*.py") if "__pycache__" not in path.parts)


def test_no_live_assertion_message_reads_a_response() -> None:
    found = [
        f"{path.relative_to(ROOT).as_posix()}:{site.line} reads {', '.join(site.reads)}"
        for path in e2e_files()
        for site in message_sites(path.read_text(encoding="utf-8"))
    ]

    assert not found, (
        "describe the response with response_note(resp) from tests/e2e/response_note.py, "
        "never its body, headers or cookies:\n" + "\n".join(found)
    )


def test_the_walk_covers_the_whole_lane() -> None:
    files = e2e_files()

    assert len(files) >= FEWEST_FILES
    assert E2E / "conftest.py" in files
    assert E2E / "test_remote_live.py" in files


class TestTheFinderItself:
    """Proven against planted sources, so a clean tree means clean and not blind."""

    @pytest.mark.parametrize(
        ("message", "reads"),
        [
            ("resp.text", (".text",)),
            ("resp.content", (".content",)),
            ("resp.headers", (".headers",)),
            ("resp.headers['set-cookie']", (".headers",)),
            ("resp.cookies", (".cookies",)),
            ("resp.json()", ("json",)),
            ("json.loads(resp.content)", (".content", "json")),
            ("loads(text)", ("json",)),
            ("f'answered {resp.text}'", (".text",)),
            ("f'answered {resp.text!r}'", (".text",)),
            ("'a' + resp.text", (".text",)),
            ("(resp.status_code, resp.json())", ("json",)),
        ],
    )
    def test_each_way_a_message_reads_a_response_is_found(
        self, message: str, reads: tuple[str, ...]
    ) -> None:
        source = f"assert resp.status_code == 200, {message}\n"

        assert message_sites(source) == [Site(1, reads)]

    @pytest.mark.parametrize(
        "message",
        [
            "'a fixed message'",
            "f'answered {resp.status_code}'",
            "response_note(resp)",
            "f'no {SESSION_COOKIE} cookie on sign-in'",
            "reason",
        ],
    )
    def test_a_message_that_reads_no_response_is_clean(self, message: str) -> None:
        assert message_sites(f"assert resp.status_code == 200, {message}\n") == []

    def test_an_assert_with_no_message_is_clean(self) -> None:
        assert message_sites("assert resp.json() == {'id': 1}\nassert resp.text\n") == []

    def test_the_operand_is_not_the_message(self) -> None:
        source = "assert resp.json()['id'], 'no id'\n"

        assert message_sites(source) == []

    def test_a_nested_and_a_multi_line_assert_are_found_at_their_first_line(self) -> None:
        source = (
            "async def check(resp):\n"
            "    async with lock:\n"
            "        assert (\n"
            "            resp.status_code == 200\n"
            "        ), resp.text\n"
            "assert ok, 'fine'\n"
            "assert a, b.headers\n"
        )

        assert message_sites(source) == [Site(3, (".text",)), Site(7, (".headers",))]
