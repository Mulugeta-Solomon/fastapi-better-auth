"""No line in `src/` is written while an error is handled, but for the ones named here.

What a log handler finds with `sys.exc_info()` while it runs is not chosen by the line: it is the
error in flight, with every frame it passed. `log_writers.py` says how the calls are followed.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Mapping

import pytest

from tests.log_calls import parsed_files
from tests.log_writers import Writers

ACCIDENT = "the line is about the error in flight, and `logger.exception` writes its traceback"
VERDICT = (
    ACCIDENT + "; the other line there names an application's own refusal, whose frames are the"
    " application's"
)
DELIBERATE: Mapping[tuple[str, str, str], tuple[int, str]] = {
    ("authz", "granted", "_resolved"): (2, VERDICT),
    ("authz", "permitted", "_resolved"): (2, VERDICT),
    ("core", "_extracted", "_resolved"): (1, ACCIDENT),
    ("core", "_verified", "_resolved"): (1, ACCIDENT),
}
"""Module, function and call of each line that is written with an error in flight: how many times it
stands there, and why."""

GUIDE = (
    "a line is written where an error can be in flight: in an `except`, a `finally`, an `__exit__`, or"
    " after the `yield` of a context manager. A log handler that reads `sys.exc_info()` there gets"
    " that error and the frames it passed. Note there what the line needs, write the line after it,"
    " and drop what was noted in the function's `finally`. If the line has to stand there, name it in"
    " DELIBERATE with the reason and the count"
)


def miscounted(
    found: Counter[tuple[str, str, str]], named: Mapping[tuple[str, str, str], tuple[int, str]]
) -> dict[tuple[str, str, str], tuple[int, int]]:
    """Each call that stands there another number of times than is named: both numbers."""
    counts = {place: count for place, (count, _) in named.items()}
    return {
        place: (found[place], counts.get(place, 0))
        for place in found.keys() | counts.keys()
        if found[place] != counts.get(place, 0)
    }


def test_no_line_is_written_with_an_error_in_flight_but_the_named_ones() -> None:
    writers = Writers([(tree, path.stem) for tree, path in parsed_files()])

    assert miscounted(writers.in_flight(), DELIBERATE) == {}, GUIDE


def test_one_more_call_beside_a_named_one_is_found_and_one_that_went() -> None:
    place = ("a", "f", "say")
    source = LINE + INSIDE.format("say()\n  say()")
    found = Writers([(ast.parse(source), "a")]).in_flight()

    assert miscounted(found, {place: (2, "")}) == {}
    assert miscounted(found, {place: (1, "")}) == {place: (2, 1)}
    assert miscounted(found, {place: (3, "")}) == {place: (2, 3)}
    assert miscounted(found, {}) == {place: (2, 0)}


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
    "in a finally": ({"a": LINE + "def f():\n try:\n  g()\n finally:\n  say()\n"}, "say"),
    "after the yield of a context manager": (
        {"a": LINE + "@contextmanager\ndef f():\n try:\n  yield\n except E:\n  pass\n say()\n"},
        "say",
    ),
    "after the yield of one that is named through its module": (
        {"a": LINE + "@contextlib.contextmanager\ndef f():\n yield\n say()\n"},
        "say",
    ),
    "after the yield of an async one": (
        {"a": LINE + "@asynccontextmanager\nasync def f():\n with a:\n  yield 1\n say()\n"},
        "say",
    ),
}


@pytest.mark.parametrize(("sources", "call"), CAUGHT.values(), ids=list(CAUGHT))
def test_a_line_written_in_a_handler_is_found(sources: Mapping[str, str], call: str) -> None:
    writers = Writers([(ast.parse(source), name) for name, source in sources.items()])

    assert writers.in_flight() == {("a", "f", call): 1}


@pytest.mark.parametrize(
    "method", ["def __exit__(self, *error)", "async def __aexit__(self, *error)"]
)
def test_a_line_written_by_an_exit_method_is_found(method: str) -> None:
    source = f"{LINE}class C:\n {method}:\n  say()\n"

    (((_, name, call), count),) = Writers([(ast.parse(source), "a")]).in_flight().items()

    assert name in method
    assert (call, count) == ("say", 1)


def test_a_call_that_stands_in_two_such_places_is_one_call() -> None:
    source = (
        f"{LINE}@contextmanager\ndef f():\n try:\n  yield\n except E:\n  try:\n   g()\n"
        "  finally:\n   say()\n"
    )

    assert Writers([(ast.parse(source), "a")]).in_flight() == {("a", "f", "say"): 1}


LEFT = {
    "a line after the handler": LINE + INSIDE.format("late = True") + " say()\n",
    "a line in the try": LINE + INSIDE.replace("g()", "say()").format("pass"),
    "a line in the else": LINE + INSIDE.format("pass") + " else:\n  say()\n",
    "a line in the try of a finally": LINE + "def f():\n try:\n  say()\n finally:\n  g()\n",
    "a line before the yield": LINE + "@contextmanager\ndef f():\n say()\n yield\n",
    "a line after the yield of a generator": LINE + "def f():\n yield\n say()\n",
    "a line in the enter method": f"{LINE}class C:\n def __enter__(self):\n  say()\n",
    "another function in the handler": LINE + INSIDE.format("frameless(e)"),
    "a function made in the handler": LINE + INSIDE.format("def later():\n   say()"),
    "another object's method of a level's name": INSIDE.format("audit.warning('x')"),
    "another module's function of that name": "from .c import say\n" + INSIDE.format("say()"),
}


@pytest.mark.parametrize("source", LEFT.values(), ids=list(LEFT))
def test_anything_else_is_left_alone(source: str) -> None:
    quiet = "def say():\n pass\n"

    writers = Writers([(ast.parse(source), "a"), (ast.parse(quiet), "c")])

    assert writers.in_flight() == {}
