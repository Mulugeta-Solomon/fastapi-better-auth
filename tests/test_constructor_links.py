"""An error linked beneath a constructor leaves each building site with its links cut.

Each of the ten building sites (`tests/constructor_sites.py`) catches whatever the construction
raised and, outside the handler, makes four calls into `BaseException` from its own frame before
it raises the same object again. They clear the error's traceback, cut its cause and context,
and set its `__suppress_context__` false. An error raised beneath the constructor and linked to
the one that leaves has a traceback of its own, and the frames on it lead back through `f_back`
to the constructor's frame and what it was handed. These rows raise the row's error from a
function beneath the stand-in (`raised_beneath`), while an earlier error raised there is handled
or `from` it, and read every slot through `BaseException` (`slots_of`, `real_frames_of`):

* the stand-in's frame is freed while the error that left is still held, with the collector
  paused so only reference counts free anything; the same holds for the real `StoredSession`
  built by the real `session_from`, under a time zone whose `utcoffset` raises beneath it;
* an error whose class hides its links still leaves with its links cut;
* when the caller is itself handling an error, Python links that error as the context at the
  site's `raise`, and its own traceback is left as it was;
* the four calls `docs/stores.md` and `SECURITY.md` give a store's author are the four a site
  makes, and, run as printed, cut an error of a hiding class loose from a real `StoredSession`'s
  frames.
"""

from __future__ import annotations

import ast
import inspect
import pathlib
import re
import weakref
from collections.abc import Callable
from datetime import datetime, timedelta, tzinfo
from typing import Any, NoReturn

import pytest

from fastapi_better_auth import StoredSession
from fastapi_better_auth._internal.stores import sqlalchemy_core
from tests.constructor_sites import (
    HIDING_LINKS,
    LINKED_BENEATH,
    PLACES,
    SITE_CALLS,
    SITES,
    Interrupted,
    PlantedValueError,
    Planting,
    raised_beneath,
)
from tests.memory_sites import real_frames_of, slots_of
from tests.recursion_limit import collector_paused
from tests.refusal_frames import TOKEN
from tests.test_constructor_frames import CUT_CALLS, ERRORS, guard_in, left_by_call, plant

ROOT = pathlib.Path(__file__).resolve().parent.parent

CUT = (None, None, False)
"""`(__cause__, __context__, __suppress_context__)` of an error a site has cut loose."""


def plain_error() -> BaseException:
    return PlantedValueError("the constructor refused a value")


# ---------------------------------------------------------------- a link raised beneath


@pytest.mark.parametrize("link", LINKED_BENEATH)
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_an_error_linked_beneath_the_constructor_leaves_with_the_constructors_frame_freed(
    site: str, error: str, link: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The earlier error's traceback leads back to the stand-in's frame: with the links cut it is
    freed, and with it the stand-in's frame, while the error that left is still held."""
    planting = Planting(ERRORS[error], beneath=link)
    plant(monkeypatch, site, planting)

    with collector_paused():
        left = left_by_call(SITE_CALLS[site])

        assert left is planting.only
        assert planting.kept[0]() is None, "a link of the error keeps the constructor's frame"


# ---------------------------------------------------------------- the real constructor


class Canary:
    """What only the stored row, or the fields a store passes, holds."""


def beneath_a_post_init() -> bool:
    """Whether a `__post_init__` is on the stack: the store's reader asks the zone for its offset
    first, outside any constructor, and must get an answer."""
    frame = inspect.currentframe()
    while frame is not None:
        if frame.f_code.co_name == "__post_init__":
            return True
        frame = frame.f_back
    return False


def raising_zone(make: Callable[[], BaseException], link: str) -> tzinfo:
    """A time zone whose `utcoffset`, asked beneath a record's `__post_init__`, raises `make()`
    linked to an earlier error (`raised_beneath`)."""

    class Raising(tzinfo):
        def utcoffset(self, dt: datetime | None, /) -> timedelta:
            if beneath_a_post_init():
                raised_beneath(make, link)
            return timedelta(0)

        def dst(self, dt: datetime | None, /) -> None:
            return None

    return Raising()


def session_row(zone: tzinfo, canary: Canary) -> tuple[sqlalchemy_core.Plan, list[dict[str, Any]]]:
    """One joined row as the SQL store reads it, its expiry in `zone` and `canary` in a column."""
    columns = {"session": sqlalchemy_core.SESSION_COLUMNS, "user": sqlalchemy_core.USER_COLUMNS}
    plan = sqlalchemy_core.plan_for("session", "user", None, columns)
    row: dict[str, Any] = {f"s_{name}": None for name in plan.session_columns}
    row.update({f"u_{name}": None for name in plan.user_columns})
    row.update(
        {
            "s_id": "s1",
            "s_expiresAt": datetime(2999, 1, 1, tzinfo=zone),
            "s_userId": "u1",
            "s_token": TOKEN,
            "s_userAgent": canary,
            "u_id": "u1",
            "u_email": "seed@example.com",
            "u_banned": False,
        }
    )
    return plan, [row]


def left_by_session_from(
    make: Callable[[], BaseException], link: str
) -> tuple[BaseException, weakref.ref[Canary]]:
    """What the real `session_from` raises when the real `StoredSession` fails beneath, and a weak
    reference to a canary that only the row held. The row is dropped after the call."""
    canary = Canary()
    held = weakref.ref(canary)
    plan, rows = session_row(raising_zone(make, link), canary)
    del canary
    left: BaseException | None = None
    try:
        sqlalchemy_core.session_from(rows, plan, TOKEN)
    except BaseException as exc:  # noqa: BLE001 - the row is about what leaves, whatever it is
        left = exc
    finally:
        rows = []
    assert left is not None, "session_from returned"
    return left, held


@pytest.mark.parametrize("link", LINKED_BENEATH)
def test_the_real_session_from_leaves_no_link_to_the_real_constructors_frames(link: str) -> None:
    with collector_paused():
        left, canary = left_by_session_from(lambda: Interrupted("the zone broke"), link)

        assert type(left) is Interrupted
        assert canary() is None, "a link of the error keeps the row the constructor was handed"
        assert slots_of(left)[1:] == CUT


# ---------------------------------------------------------------- the caller's own error


class CallerError(Exception):
    """What the caller of a site is handling while it calls it."""


def raised_down(depth: int) -> NoReturn:
    """Raise a `CallerError` `depth` frames further down, so its traceback has frames to lose."""
    if depth:
        raised_down(depth - 1)
    raise CallerError("the caller's own failure")


NOT_LINKED = "not linked beneath"


@pytest.mark.parametrize("link", [NOT_LINKED, *LINKED_BENEATH])
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_the_error_the_caller_is_handling_becomes_the_context_and_keeps_its_traceback(
    site: str, link: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The site cuts only what the error that leaves carried. Python links what the caller is
    handling at the site's `raise`, and the site does not touch that error."""
    planting = Planting(plain_error, beneath=None if link == NOT_LINKED else link)
    plant(monkeypatch, site, planting)

    try:
        raised_down(3)
    except CallerError as handled:
        before = real_frames_of(handled)
        left = left_by_call(SITE_CALLS[site])

        assert left is planting.only
        assert slots_of(left)[1:] == (None, handled, False)
        assert len(before) == 5
        assert real_frames_of(handled) == before


# ---------------------------------------------------------------- a class that hides its links


@pytest.mark.parametrize("link", LINKED_BENEATH)
@pytest.mark.parametrize("kind", list(HIDING_LINKS))
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_an_error_whose_class_hides_its_links_leaves_with_them_cut(
    site: str, kind: str, link: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read through the instance its links look cut already; through `BaseException` they are
    there until the site cuts them, and then the stand-in's frame is freed."""
    planting = Planting(HIDING_LINKS[kind], beneath=link)
    plant(monkeypatch, site, planting)

    with collector_paused():
        left = left_by_call(SITE_CALLS[site])

        assert left is planting.only
        assert slots_of(left)[1:] == CUT
        assert planting.kept[0]() is None, "a link of the error keeps the constructor's frame"


# ---------------------------------------------------------------- the documents' recipe

RECIPE = (
    "BaseException.with_traceback(error, None)",
    'BaseException.__dict__["__cause__"].__set__(error, None)',
    'BaseException.__dict__["__context__"].__set__(error, None)',
    'BaseException.__dict__["__suppress_context__"].__set__(error, False)',
)
"""The four calls `docs/stores.md` and `SECURITY.md` give the author of a store or transport."""

READ_FROM = "S1"
"""The site whose four statements the recipe is compared with."""

STORES_PAGE = "docs/stores.md"
LEAD_IN = "make these four calls"
"""The words on `STORES_PAGE` that the fenced block of the four calls follows."""
SECURITY_PAGE = "SECURITY.md"


def the_four_a_site_makes(site: str) -> list[str]:
    """The four statements after the site's try, as written in its file, with `error` for the
    name the site keeps the error in. Found as the tripwire finds the guard."""
    _, function, built = PLACES[site]
    source = inspect.getsource(SITES[site].module)
    guard = guard_in(source, function, built)
    written = [ast.get_source_segment(source, statement) or "" for statement in guard.following]
    return [re.sub(rf"\b{guard.name}\b", "error", each) for each in written[: len(CUT_CALLS)]]


def fenced_after(text: str, lead_in: str) -> list[str]:
    """The lines inside the first fenced block that follows `lead_in` in `text`."""
    at = text.find(lead_in)
    assert at >= 0, f"the page lacks {lead_in!r}"
    lines = text[at:].splitlines()
    fences = [index for index, line in enumerate(lines) if line.startswith("```")]
    assert len(fences) >= 2, f"no fenced block follows {lead_in!r}"
    return lines[fences[0] + 1 : fences[1]]


def test_the_four_calls_the_documents_give_are_the_four_a_site_makes() -> None:
    assert the_four_a_site_makes(READ_FROM) == list(RECIPE)

    stores = (ROOT / STORES_PAGE).read_text(encoding="utf-8")
    assert fenced_after(stores, LEAD_IN) == list(RECIPE)

    security = " ".join((ROOT / SECURITY_PAGE).read_text(encoding="utf-8").split())
    assert [call for call in RECIPE if call not in security] == [], f"{SECURITY_PAGE} lacks a call"


def a_store_of_your_own(**fields: Any) -> StoredSession:
    """A store's own construction, guarded with the four calls as the documents print them."""
    error: BaseException | None = None
    try:
        try:
            return StoredSession(**fields)
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            error = exc
        BaseException.with_traceback(error, None)
        BaseException.__dict__["__cause__"].__set__(error, None)
        BaseException.__dict__["__context__"].__set__(error, None)
        BaseException.__dict__["__suppress_context__"].__set__(error, False)
        raise error
    finally:
        fields = {}
        error = None


def left_by_a_store_of_your_own(
    make: Callable[[], BaseException], link: str
) -> tuple[BaseException, weakref.ref[Canary]]:
    """What `a_store_of_your_own` raises when the real `StoredSession` fails beneath, and a weak
    reference to a canary that only the fields held. The fields are dropped after the call."""
    canary = Canary()
    held = weakref.ref(canary)
    fields: dict[str, Any] = {
        "token": TOKEN,
        "user_id": "u1",
        "expires_at": datetime(2999, 1, 1, tzinfo=raising_zone(make, link)),
        "payload": {"id": "s1", "token": TOKEN, "userId": "u1", "canary": canary},
        "id": "s1",
    }
    del canary
    left: BaseException | None = None
    try:
        a_store_of_your_own(**fields)
    except BaseException as exc:  # noqa: BLE001 - the row is about what leaves, whatever it is
        left = exc
    finally:
        fields = {}
    assert left is not None, "the store returned"
    return left, held


@pytest.mark.parametrize("link", LINKED_BENEATH)
@pytest.mark.parametrize("kind", list(HIDING_LINKS))
def test_the_four_calls_the_documents_give_cut_an_error_of_a_hiding_class_loose(
    kind: str, link: str
) -> None:
    source = inspect.getsource(a_store_of_your_own)
    assert [call for call in RECIPE if call not in source] == [], "the store is not the recipe"

    with collector_paused():
        left, canary = left_by_a_store_of_your_own(HIDING_LINKS[kind], link)

        assert slots_of(left)[1:] == CUT
        assert canary() is None, "a link of the error keeps the fields the constructor was handed"
