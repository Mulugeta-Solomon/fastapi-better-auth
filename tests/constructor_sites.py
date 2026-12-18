"""The ten places this library builds an object from a credential, and a stand-in to plant there.

A constructor's own frames cannot scrub themselves: a dataclass's generated `__init__`, a
`__post_init__`, pydantic's `BaseModel.__init__`. Each building site therefore catches whatever
the construction raised and, outside the handler and from its own frame, makes four calls into
`BaseException`: they clear that error's traceback, cut its cause and context, and set its
`__suppress_context__` false. Then it raises the same object, and its `finally` drops it. The
suites that prove it share this module:

* `PLACES` names every site, by file, function and the class it builds, under the row's name;
  `GUARDED` is the set of them, which the tripwire in `test_constructor_frames.py` compares with
  what `src/` actually builds.
* `Planting` is the stand-in: a class put in place of the real one in the building module, which
  takes the same arguments, keeps them (and `HELD`) in a frame local, and raises an error a row
  chose, from its own frame or from one beneath it linked to an earlier error
  (`raised_beneath`). A stand-in models the frame a constructor leaves on its error, not an
  allocation that failed; the real fault is run outside the suite (the work package's
  fault-injection sweep).
* `SITE_CALLS` calls each site function directly, with arguments that reach the construction.
"""

from __future__ import annotations

import weakref
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import ModuleType
from typing import Any, NoReturn

from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    CookieVerifier,
    CsrfDisabled,
    RemoteVerifier,
    StoredSession,
    StoredUser,
    User,
)
from fastapi_better_auth._internal import (
    cookie_parsing,
    cookie_verifier,
    jwt_verifier,
    remote_verifier,
)
from fastapi_better_auth._internal.stores import session_document, sqlalchemy_core
from tests.refusal_frames import COOKIE_NAME, COOKIE_VALUE, SECRET, TOKEN, Store, request
from tests.transports import ScriptedTransport, json_reply

HELD = "stand-in-held-credential-0f3c9a7e5b"
"""What every stand-in keeps in its own frame, beside the arguments it was handed: found anywhere
on an error, it means the constructor's frame is still there."""

PLACES: dict[str, tuple[str, str, str]] = {
    "S1": ("cookie_parsing.py", "parse_signed_value", "ParsedCookie"),
    "S2": ("cookie_verifier.py", "extract", "CookieCredential"),
    "S3": ("remote_verifier.py", "extract", "RemoteCredential"),
    "S4": ("sqlalchemy_core.py", "session_from", "StoredSession"),
    "S5": ("sqlalchemy_core.py", "user_from", "StoredUser"),
    "S6": ("session_document.py", "parse_session_document", "StoredSession"),
    "S7": ("session_document.py", "parse_stored_user", "StoredUser"),
    "S8": ("cookie_verifier.py", "_session", "Session"),
    "S9": ("remote_verifier.py", "_build_session", "Session"),
    "S10": ("jwt_verifier.py", "_session", "Session"),
}
"""Each site by file, function and the class it builds, under the name its rows use."""

GUARDED: frozenset[tuple[str, str, str]] = frozenset(PLACES.values())
"""Every place `src/` builds one of `BUILT`, guarded as `parse_signed_value` is: the traceback
cleared and the links cut by four calls into `BaseException` from the site's own frame, before
the same object is raised again."""

BUILT = frozenset(name for _, _, name in GUARDED)


class Interrupted(BaseException):
    """An error that is no `Exception`, as a compiled extension's panic is. Private, so neither
    the event loop nor pytest treats it as a signal (`KeyboardInterrupt`, `SystemExit` are)."""


class DroppingTracebackBySetattr(Exception):
    """An error whose `__setattr__` returns without writing anything."""

    def __setattr__(self, attribute: str, value: object) -> None:
        del attribute, value


class DroppingTracebackByProperty(Exception):
    """An error that carries `__traceback__` as a property whose getter answers `None` and whose
    setter does nothing."""

    __traceback__ = property(lambda self: None, lambda self, value: None)  # pyright: ignore[reportAssignmentType]


class RefusingTracebackBySetattr(Exception):
    """An error whose `__setattr__` refuses every write with an `AttributeError`."""

    def __setattr__(self, attribute: str, value: object) -> None:
        raise AttributeError(attribute)


class InterruptedDroppingBySetattr(BaseException):
    """An error that is no `Exception`, whose `__setattr__` returns without writing anything."""

    def __setattr__(self, attribute: str, value: object) -> None:
        del attribute, value


TAKING_OVER_THE_TRACEBACK: dict[str, Callable[[], BaseException]] = {
    "dropped by __setattr__": DroppingTracebackBySetattr,
    "dropped by a property": DroppingTracebackByProperty,
    "refused by __setattr__": RefusingTracebackBySetattr,
    "no Exception, dropped by __setattr__": InterruptedDroppingBySetattr,
}
"""Four classes of error that take over the writing of `__traceback__`: three take a write
without making it, one refuses it. Apart from `ERRORS`, so the rows that use it are their own."""


class PlantedMemoryError(MemoryError):
    """A `MemoryError` a weak reference can be taken to: the built-in one cannot."""


class PlantedValueError(ValueError):
    """A `ValueError` a weak reference can be taken to."""


class Kept:
    """What the stand-in's frame holds: `HELD`, and the arguments it was handed."""

    def __init__(self, *held: object) -> None:
        self.held = held


WHILE_HANDLING = "raised while an earlier error is handled"
FROM_AN_EARLIER = "raised from an earlier error"
LINKED_BENEATH = (WHILE_HANDLING, FROM_AN_EARLIER)
"""How `raised_beneath` links the row's error to the earlier one: as its context, or as its cause
(which makes it the context too, as `raise ... from` does inside a handler)."""


class EarlierFailure(Exception):
    """The error `raised_beneath` raises and handles before it raises the row's own."""


def raised_beneath(make: Callable[[], BaseException], link: str) -> NoReturn:
    """Raise `make()` while an `EarlierFailure` raised here is handled, or `from` it.

    The earlier error is raised and caught in this frame, so its own traceback holds this frame,
    whose `f_back` is the caller's: a stand-in's, or a time zone's beneath a real constructor.
    Neither error is kept in a local here, so no cycle keeps either frame alive.
    """
    try:
        raise EarlierFailure("an earlier failure beneath the constructor")
    except EarlierFailure as earlier:
        if link == FROM_AN_EARLIER:
            raise make() from earlier
        raise make()


HIDDEN_LINKS = frozenset({"__cause__", "__context__"})
DROPPED_WRITES = frozenset({"__traceback__", "__cause__", "__context__", "__suppress_context__"})


class HidingLinksByGetattribute(BaseException):
    """An error that is no `Exception`, whose `__getattribute__` answers `None` for its cause and
    context and whose `__setattr__` takes a write of a link without making it."""

    def __getattribute__(self, name: str) -> Any:
        if name in HIDDEN_LINKS:
            return None
        return super().__getattribute__(name)

    def __setattr__(self, name: str, value: object) -> None:
        if name in DROPPED_WRITES:
            return
        super().__setattr__(name, value)


class HidingLinksByProperties(BaseException):
    """An error that is no `Exception`, that carries its cause and context as properties whose
    getters answer `None` and whose setters do nothing."""

    __cause__ = property(lambda self: None, lambda self, value: None)  # pyright: ignore[reportAssignmentType]
    __context__ = property(lambda self: None, lambda self, value: None)  # pyright: ignore[reportAssignmentType]


HIDING_LINKS: dict[str, Callable[[], BaseException]] = {
    "hidden by __getattribute__": lambda: HidingLinksByGetattribute("links hidden"),
    "hidden by properties": lambda: HidingLinksByProperties("links hidden"),
}
"""Two classes of error that answer `None` for their links and take a write of one without
making it: read through the instance, each looks cut when it is not."""


class Planting:
    """One stand-in class, what it raised, and a weak reference to what its frame kept.

    The error is made by `make` and never bound in the stand-in's frame, so the frame and the
    error do not keep each other alive. With `weak=True` only a weak reference to the error is
    kept here too, so a row can ask whether anything else still holds it. With `beneath` set to
    one of `LINKED_BENEATH`, the stand-in calls `raised_beneath`, which raises the error linked to
    an earlier one whose traceback leads back to the stand-in's frame.
    """

    def __init__(
        self,
        make: Callable[[], BaseException],
        *,
        weak: bool = False,
        beneath: str | None = None,
    ) -> None:
        self._make = make
        self._weak = weak
        self.beneath = beneath
        self.raised: list[BaseException] = []
        self.raised_weakly: list[weakref.ref[BaseException]] = []
        self.kept: list[weakref.ref[Kept]] = []

    def error(self) -> BaseException:
        made = self._make()
        if self._weak:
            self.raised_weakly.append(weakref.ref(made))
        else:
            self.raised.append(made)
        return made

    def stand_in(self) -> type[Any]:
        planting = self

        class StandIn:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                kept = Kept(HELD, args, kwargs)
                planting.kept.append(weakref.ref(kept))
                if planting.beneath is not None:
                    raised_beneath(planting.error, planting.beneath)
                raise planting.error()

        return StandIn

    @property
    def only(self) -> BaseException:
        assert len(self.raised) == 1, f"the stand-in ran {len(self.raised)} times"
        return self.raised[0]


@dataclass(frozen=True)
class Site:
    """Where a class is looked up when a site builds it."""

    module: ModuleType
    name: str


SITES: dict[str, Site] = {
    "S1": Site(cookie_parsing, "ParsedCookie"),
    "S2": Site(cookie_verifier, "CookieCredential"),
    "S3": Site(remote_verifier, "RemoteCredential"),
    "S4": Site(sqlalchemy_core, "StoredSession"),
    "S5": Site(sqlalchemy_core, "StoredUser"),
    "S6": Site(session_document, "StoredSession"),
    "S7": Site(session_document, "StoredUser"),
    "S8": Site(cookie_verifier, "Session"),
    "S9": Site(remote_verifier, "Session"),
    "S10": Site(jwt_verifier, "Session"),
}

# ---------------------------------------------------------------- each site, called directly

FUTURE = datetime.now(timezone.utc) + timedelta(days=30)
USER_PAYLOAD = {"id": "u1", "email": "seed@example.com"}
DOCUMENT: dict[str, Any] = {
    "session": {
        "id": "s1",
        "token": TOKEN,
        "userId": "u1",
        "expiresAt": "2999-01-01T00:00:00.000Z",
    },
    "user": {"id": "u1", "email": "seed@example.com", "banned": False},
}
CLAIMS: dict[str, Any] = {
    "id": "u1",
    "sub": "u1",
    "email": "seed@example.com",
    "iat": int(FUTURE.timestamp()) - 60,
    "exp": int(FUTURE.timestamp()),
}
DISABLED = CsrfDisabled(reason="these rows are about a constructor's frames, not CSRF")


def _plan() -> sqlalchemy_core.Plan:
    columns = {"session": sqlalchemy_core.SESSION_COLUMNS, "user": sqlalchemy_core.USER_COLUMNS}
    return sqlalchemy_core.plan_for("session", "user", None, columns)


def _rows(plan: sqlalchemy_core.Plan) -> list[dict[str, Any]]:
    row: dict[str, Any] = {f"s_{name}": None for name in plan.session_columns}
    row.update({f"u_{name}": None for name in plan.user_columns})
    row.update(
        {
            "s_id": "s1",
            "s_expiresAt": FUTURE,
            "s_userId": "u1",
            "s_token": TOKEN,
            "u_id": "u1",
            "u_email": "seed@example.com",
            "u_banned": False,
        }
    )
    return [row]


def _record() -> tuple[StoredSession, StoredUser]:
    user = StoredUser(id="u1", payload=USER_PAYLOAD, banned=False)
    record = StoredSession(
        token=TOKEN,
        user_id="u1",
        expires_at=FUTURE,
        payload={"id": "s1", "token": TOKEN, "userId": "u1"},
        user=user,
        id="s1",
    )
    return record, user


def _connection() -> HTTPConnection:
    return request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])


def _cookie_verifier() -> CookieVerifier:
    return CookieVerifier(secret=SECRET, store=Store(), csrf=DISABLED, secure_cookies=False)


def _remote_verifier() -> RemoteVerifier:
    return RemoteVerifier(
        base_url="https://auth.example.com",
        csrf=DISABLED,
        transport=ScriptedTransport(json_reply(None)),
        secure_cookies=False,
    )


def _s4() -> object:
    plan = _plan()
    return sqlalchemy_core.session_from(_rows(plan), plan, TOKEN)


def _s5() -> object:
    plan = _plan()
    return sqlalchemy_core.user_from(_rows(plan), plan, TOKEN)


def _s8() -> object:
    record, user = _record()
    return cookie_verifier._session(  # pyright: ignore[reportPrivateUsage]
        record, user, TOKEN, User, (COOKIE_NAME, COOKIE_VALUE), None
    )


def _s9() -> object:
    record, user = _record()
    return remote_verifier._build_session(  # pyright: ignore[reportPrivateUsage]
        record, user, TOKEN, User, (COOKIE_NAME, COOKIE_VALUE), None
    )


def _s10() -> object:
    return jwt_verifier._session(dict(CLAIMS), User)  # pyright: ignore[reportPrivateUsage]


SITE_CALLS: dict[str, Callable[[], object]] = {
    "S1": lambda: cookie_parsing.parse_signed_value(COOKIE_VALUE),
    "S2": lambda: _cookie_verifier().extract(_connection()),
    "S3": lambda: _remote_verifier().extract(_connection()),
    "S4": _s4,
    "S5": _s5,
    "S6": lambda: session_document.parse_session_document(DOCUMENT, TOKEN),
    "S7": lambda: session_document.parse_stored_user(DOCUMENT["user"], TOKEN),
    "S8": _s8,
    "S9": _s9,
    "S10": _s10,
}
