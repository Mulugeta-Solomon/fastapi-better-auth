"""No line in `src/` is written while an error is handled, but for the ones named here.

What a log handler finds with `sys.exc_info()` while it runs is not chosen by the line: it is the
error in flight, with every frame it passed. `log_writers.py` says how the calls are followed.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping

import pytest

from tests.log_calls import parsed_files
from tests.log_writers import Writers

ACCIDENT = "the line is about the error in flight, and `logger.exception` writes its traceback"
VERDICT = (
    ACCIDENT + "; the other line there names an application's own refusal, whose frames are the"
    " application's"
)
DELIBERATE: Mapping[tuple[str, str, str], str] = {
    ("authz", "granted", "_resolved"): VERDICT,
    ("authz", "permitted", "_resolved"): VERDICT,
    ("core", "_extracted", "_resolved"): ACCIDENT,
    ("core", "_verified", "_resolved"): ACCIDENT,
}
"""Module, function and call of each line that is written inside an `except`, and why."""

GUIDE = (
    "a line is written inside an `except`, where a log handler that reads `sys.exc_info()` gets the"
    " error in flight and the frames it passed. Note in the `except` what the line needs, write the"
    " line after it, and drop what was noted in the function's `finally`"
)


def test_no_line_is_written_while_an_error_is_handled_but_the_named_ones() -> None:
    writers = Writers([(tree, path.stem) for tree, path in parsed_files()])

    assert set(writers.in_handlers()) - DELIBERATE.keys() == set(), GUIDE
    assert DELIBERATE.keys() - set(writers.in_handlers()) == set(), "no longer there: remove it"


# ---------------------------------------------------------------- the reader itself

LINE = "def say():\n logger.warning('x')\n"
INSIDE = "def f():\n try:\n  g()\n except E:\n  {}\n"

CAUGHT: dict[str, tuple[dict[str, str], str]] = {
    "the line itself": ({"a": INSIDE.format("logger.error('x')")}, "logger.error"),
    "one that is guarded": (
        {"a": INSIDE.format("with best_effort:\n   logger.info('x')")},
        "logger.info",
    ),
    "a function of the module": ({"a": LINE + INSIDE.format("say()")}, "say"),
    "one that is imported": (
        {"a": "from .b import say\n" + INSIDE.format("say()"), "b": LINE},
        "say",
    ),
    "one that is imported under another name": (
        {"a": "from .b import say as tell\n" + INSIDE.format("tell()"), "b": LINE},
        "tell",
    ),
    "one of a module": ({"a": INSIDE.format("b.say()"), "b": LINE}, "b.say"),
    "a method": (
        {
            "a": INSIDE.format("self.told.say()"),
            "b": "class B:\n def say(self):\n  logger.info('x')\n",
        },
        "self.told.say",
    ),
    "one that writes through others": (
        {
            "a": "from .b import two\n" + INSIDE.format("x = two()"),
            "b": "from .c import say as one\ndef two():\n return one()\n",
            "c": LINE,
        },
        "two",
    ),
    "one whose answer is raised": ({"a": LINE + INSIDE.format("raise say() from None")}, "say"),
    "a coroutine": (
        {
            "a": LINE.replace("def", "async def")
            + INSIDE.replace("def", "async def").format("await say()")
        },
        "say",
    ),
    "in a branch of the handler": ({"a": LINE + INSIDE.format("if late:\n   say()")}, "say"),
}


@pytest.mark.parametrize(("sources", "call"), CAUGHT.values(), ids=list(CAUGHT))
def test_a_line_written_in_a_handler_is_found(sources: Mapping[str, str], call: str) -> None:
    writers = Writers([(ast.parse(source), name) for name, source in sources.items()])

    assert writers.in_handlers() == [("a", "f", call)]


LEFT = {
    "a line after the handler": LINE + INSIDE.format("late = True") + " say()\n",
    "a line in the try": LINE + INSIDE.replace("g()", "say()").format("pass"),
    "a line in the else": LINE + INSIDE.format("pass") + " else:\n  say()\n",
    "another function in the handler": LINE + INSIDE.format("frameless(e)"),
    "a function made in the handler": LINE + INSIDE.format("def later():\n   say()"),
    "another object's method of a level's name": INSIDE.format("audit.warning('x')"),
    "another module's function of that name": "from .c import say\n" + INSIDE.format("say()"),
}


@pytest.mark.parametrize("source", LEFT.values(), ids=list(LEFT))
def test_anything_else_is_left_alone(source: str) -> None:
    quiet = "def say():\n pass\n"

    writers = Writers([(ast.parse(source), "a"), (ast.parse(quiet), "c")])

    assert writers.in_handlers() == []
