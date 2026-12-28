"""The entry points a memory failure leaves through, and the plant the suites put beneath them.

A `MemoryError` that leaves one of these entry points is raised from it, or logged where the
library contains it, with nothing beneath that entry point on the traceback: each entry point
keeps a `MemoryError` outside its handler, cuts its traceback and its links (`_internal/frameless.py`),
and raises or logs the same object. The entry point's own frame is
put back on the error by that raise, so its `finally` drops every local that holds a credential,
a row or document, the user, or a value derived from them.

* `RAISE_SITES` names every such entry point by file and qualified name, and `LOGGING_SITES` the
  four places that log a contained one. `EXEMPT` names every other public callable of an exported
  name, each with the reason it is none. `test_memory_tripwire.py` holds `src/` to all three.
* `Plant` is what the rows put beneath an entry point: a stand-in that keeps `HELD` and whatever
  it was handed in a frame of its own and raises an error a row chose, alone or with a chain whose
  every link was raised in a frame that keeps `HELD` too.
* `AtEmit` records what a log handler sees while the record is emitted: the record's traceback,
  and `sys.exc_info()`.
"""

from __future__ import annotations

import contextlib
import logging
import sys
from collections.abc import Callable, Generator, Iterator, Sequence
from dataclasses import dataclass
from types import FrameType, TracebackType
from typing import Any, NoReturn, TypeVar, cast

from exceptiongroup import ExceptionGroup

from fastapi_better_auth._internal.containment import GROUP_TYPES
from tests.emit_frames import function_of, traceback_frames
from tests.log_hygiene import LIBRARY_LOGGER
from tests.refusal_frames import holding

HELD = "memory-site-held-7c41d0a9e2f8b356"
"""What every plant keeps in its own frame: found anywhere on an error, a frame beneath the entry
point is still there."""

PLANT_FRAME = "memory_sites.py:fire"


class Interrupted(BaseException):
    """An error that is no `Exception` and no `MemoryError`."""


ERRORS: dict[str, Callable[[], BaseException]] = {
    "MemoryError": MemoryError,
    "RuntimeError": lambda: RuntimeError("a fault beneath the entry point"),
    "RecursionError": lambda: RecursionError("a fault beneath the entry point"),
    "no Exception": Interrupted,
    "a group of one MemoryError": lambda: ExceptionGroup("a task group", [MemoryError()]),
}
OTHER_ERRORS = ("RuntimeError", "RecursionError", "no Exception", "a group of one MemoryError")
"""What the raise-site rows plant besides a `MemoryError` itself: each is raised as it came."""


class Locked(Exception):
    """An error whose class refuses the write of `__traceback__`."""

    __traceback__ = property(lambda self: None)  # pyright: ignore[reportAssignmentType]


def refusing_the_write_of(name: str, refusal: type[Exception]) -> type[MemoryError]:
    """A `MemoryError` class whose write of the attribute `name` raises `refusal`, and whose other
    writes are made as usual, so reading every attribute still gives its real value.

    The refusal is on while the class attribute `armed` is true; an instance turns it off to link
    its errors first and on again after.
    """

    class RefusingMemoryError(MemoryError):
        armed = True

        def __setattr__(self, attribute: str, value: object) -> None:
            if attribute == name and self.armed:
                raise refusal("refused")
            super().__setattr__(attribute, value)

    return RefusingMemoryError


SLOT_NAMES = ("__traceback__", "__cause__", "__context__", "__suppress_context__")


def _slot(error: BaseException, name: str) -> object:
    return BaseException.__dict__[name].__get__(error)


def slots_of(error: BaseException) -> tuple[object, object, object, object]:
    """The real traceback, cause, context and flag of `error`, each read through `BaseException`
    itself: a class that answers for one of them with a property of its own is not asked."""
    return (
        _slot(error, "__traceback__"),
        _slot(error, "__cause__"),
        _slot(error, "__context__"),
        _slot(error, "__suppress_context__"),
    )


def real_frames_of(error: BaseException) -> list[str]:
    """The frames on the real traceback of `error`, outermost first (see `slots_of`)."""
    found: list[str] = []
    traceback = cast("TracebackType | None", slots_of(error)[0])
    while traceback is not None:
        found.append(function_of(traceback.tb_frame))
        traceback = traceback.tb_next
    return found


def refusing_by_property(name: str) -> type[MemoryError]:
    """A `MemoryError` class that carries `name` as a property with a getter that answers `None`
    and no setter."""
    return type("RefusingByProperty", (MemoryError,), {name: property(lambda self: None)})


class RefusingEveryWrite(MemoryError):
    """A `MemoryError` that refuses every attribute write and overrides `with_traceback`."""

    def __setattr__(self, attribute: str, value: object) -> None:
        raise AttributeError(attribute)

    def with_traceback(self, tb: object, /) -> NoReturn:
        raise RuntimeError("refused")


@dataclass(frozen=True)
class FrozenMemoryError(MemoryError):
    """A `MemoryError` that is a frozen dataclass."""

    note: str = ""


def _refusing_kinds() -> dict[str, type[BaseException]]:
    kinds: dict[str, type[BaseException]] = {}
    for name in SLOT_NAMES:
        for refusal in (AttributeError, TypeError, RuntimeError):
            kinds[f"{name} by __setattr__, {refusal.__name__}"] = refusing_the_write_of(
                name, refusal
            )
    for name in SLOT_NAMES:
        kinds[f"{name} by a property"] = refusing_by_property(name)
    kinds["every write"] = RefusingEveryWrite
    kinds["a frozen dataclass"] = FrozenMemoryError
    return kinds


REFUSING_KINDS: dict[str, type[BaseException]] = _refusing_kinds()
"""Eighteen failure classes: each slot refused by `__setattr__` with three errors, each slot
refused by a property, a class that refuses every write, and a frozen dataclass."""


class DroppingBySetattr(MemoryError):
    """A `MemoryError` whose `__setattr__` returns without writing anything."""

    def __setattr__(self, attribute: str, value: object) -> None:
        del attribute, value


class DroppingByProperties(MemoryError):
    """A `MemoryError` that carries the three link names as properties whose setters do nothing
    and whose getters answer as if the links were cut."""

    __cause__ = property(lambda self: None, lambda self, value: None)  # pyright: ignore[reportAssignmentType]
    __context__ = property(lambda self: None, lambda self, value: None)  # pyright: ignore[reportAssignmentType]
    __suppress_context__ = property(lambda self: False, lambda self, value: None)  # pyright: ignore[reportAssignmentType]


class ShadowingByClassAttributes(MemoryError):
    """A `MemoryError` that carries the three link names as plain class attributes: a write of
    one lands in the instance `__dict__`, not in the slot."""

    __cause__ = None
    __context__ = None
    __suppress_context__ = False


class _DroppingMixin:
    def __setattr__(self, attribute: str, value: object) -> None:
        del attribute, value


class DroppingByAMixin(_DroppingMixin, MemoryError):
    """A `MemoryError` that gets a `__setattr__` that writes nothing from a mixin listed first."""


class _PassingThrough:
    """A data descriptor that reads through `BaseException`'s own descriptor for `name`, so read
    through the class it answers with that descriptor, and takes a write without making it."""

    def __init__(self, name: str) -> None:
        self._base = BaseException.__dict__[name]

    def __get__(self, instance: object, owner: type | None = None) -> object:
        return self._base.__get__(instance, owner)

    def __set__(self, instance: object, value: object) -> None:
        del instance, value


class _ReadingThrough:
    """As `_PassingThrough`, with no `__set__`: a write lands in the instance `__dict__`."""

    def __init__(self, name: str) -> None:
        self._base = BaseException.__dict__[name]

    def __get__(self, instance: object, owner: type | None = None) -> object:
        return self._base.__get__(instance, owner)


class PassingThroughDescriptors(MemoryError):
    """A `MemoryError` whose three link names are `_PassingThrough` descriptors."""

    __cause__ = _PassingThrough("__cause__")  # pyright: ignore[reportAssignmentType]
    __context__ = _PassingThrough("__context__")  # pyright: ignore[reportAssignmentType]
    __suppress_context__ = _PassingThrough("__suppress_context__")  # pyright: ignore[reportAssignmentType]


class ReadingThroughDescriptors(MemoryError):
    """A `MemoryError` whose three link names are `_ReadingThrough` descriptors."""

    __cause__ = _ReadingThrough("__cause__")  # pyright: ignore[reportAssignmentType]
    __context__ = _ReadingThrough("__context__")  # pyright: ignore[reportAssignmentType]
    __suppress_context__ = _ReadingThrough("__suppress_context__")  # pyright: ignore[reportAssignmentType]


class _AnsweringForSetattr(type):
    """A metaclass that answers `BaseException.__setattr__` when `__setattr__` is read through
    the class, whatever the class defines."""

    def __getattribute__(cls, name: str) -> Any:
        if name == "__setattr__":
            return BaseException.__setattr__
        return type.__getattribute__(cls, name)


class HidingItsSetattr(MemoryError, metaclass=_AnsweringForSetattr):
    """A `MemoryError` whose `__setattr__` returns without writing anything, and whose metaclass
    answers for it with `BaseException`'s."""

    def __setattr__(self, attribute: str, value: object) -> None:
        del attribute, value


DROPPING_KINDS: dict[str, type[BaseException]] = {
    "links dropped by __setattr__": DroppingBySetattr,
    "links dropped by properties": DroppingByProperties,
    "links shadowed by class attributes": ShadowingByClassAttributes,
    "links dropped by a mixin's __setattr__": DroppingByAMixin,
    "links dropped by descriptors that read through": PassingThroughDescriptors,
    "links shadowed by non-data descriptors that read through": ReadingThroughDescriptors,
    "links dropped by a __setattr__ its metaclass hides": HidingItsSetattr,
}
"""Seven failure classes that take a write of a link without making it, and raise nothing: by
`__setattr__`, by properties, by plain class attributes, by a mixin's `__setattr__`, by data
descriptors and by non-data descriptors that each answer with `BaseException`'s own descriptor
when read through the class, and by a `__setattr__` a metaclass answers for with
`BaseException`'s."""


SITE_KINDS: dict[str, type[BaseException]] = {
    "traceback by __setattr__": refusing_the_write_of("__traceback__", AttributeError),
    "traceback by a property": refusing_by_property("__traceback__"),
    "every write": RefusingEveryWrite,
    "a frozen dataclass": FrozenMemoryError,
    "links dropped by __setattr__": DroppingBySetattr,
}
"""The five classes the site rows use."""


LINKED_GROUPS = ("group at context", "group at cause")
"""Chains with an exception group linked to the plant's error, by `__context__` or by both
`__cause__` and `__context__`; the group's member was raised in a frame that keeps `HELD`."""

REFUSING = ("refusing first link", "refusing second link")
"""Chains with a `Locked` error one link, or two, below the plant's error."""

LINKS_AFTER_THE_CUT: tuple[str | None, str | None] = (None, None)


class Kept:
    """What a plant's frame holds: `HELD`, and what it was handed."""

    def __init__(self, *held: object) -> None:
        self.held = held


def _raised_holding(error: BaseException) -> NoReturn:
    """Raise `error` from a frame that keeps `HELD`, so a link that keeps its frames is found."""
    _kept = Kept(HELD)
    raise error


class Plant:
    """One stand-in and the errors it raised.

    `chain` is `"none"`, `"three links"` (raised while a `RuntimeError` was handled, which was
    raised while an `OSError` was) or `"cause and context differ"` (raised `from` a `LookupError`
    while an `OSError` was handled). Every link was raised in a frame that keeps `HELD`.
    """

    def __init__(self, kind: str, *, chain: str = "none") -> None:
        self.kind = kind
        self.chain = chain
        self.raised: list[BaseException] = []

    @property
    def only(self) -> BaseException:
        assert len(self.raised) == 1, f"the plant fired {len(self.raised)} times"
        return self.raised[0]

    def fire(self, *held: object) -> NoReturn:
        _kept = Kept(HELD, held)
        error = ERRORS[self.kind]()
        self.raised.append(error)
        if self.chain == "none":
            raise error
        if self.chain in LINKED_GROUPS:
            self._raise_with_a_group(error)
        if self.chain in REFUSING:
            self._raise_with_a_refusing_link(error)
        cause: BaseException | None = None
        try:
            _raised_holding(LookupError("the cause"))
        except LookupError as caught:
            cause = caught
        try:
            _raised_holding(OSError("the first link"))
        except OSError:
            if self.chain == "three links":
                try:
                    _raised_holding(RuntimeError("the second link"))
                except RuntimeError:
                    raise error
            raise error from cause

    def _raise_with_a_group(self, error: BaseException) -> NoReturn:
        """Raise `error` while a group is handled, or `from` it: the group's one member was
        raised in a frame that keeps `HELD`."""
        member: BaseException | None = None
        try:
            _raised_holding(ValueError("the member"))
        except ValueError as caught:
            member = caught
        assert member is not None
        try:
            raise ExceptionGroup("a group", [member])
        except ExceptionGroup as group:
            if self.chain == "group at context":
                raise error
            raise error from group

    def _raise_with_a_refusing_link(self, error: BaseException) -> NoReturn:
        """Raise `error` while an error that refuses the write of its `__traceback__` is handled:
        directly, or one error further down."""
        try:
            if self.chain == "refusing second link":
                try:
                    _raised_holding(OSError("the first link"))
                except OSError:
                    _raised_holding(Locked("the link"))
            _raised_holding(Locked("the link"))
        except Locked:
            raise error

    def function(self) -> Callable[..., Any]:
        def stand_in(*args: Any, **kwargs: Any) -> NoReturn:
            self.fire(args, kwargs)

        return stand_in

    def coroutine_function(self) -> Callable[..., Any]:
        async def stand_in(*args: Any, **kwargs: Any) -> NoReturn:
            self.fire(args, kwargs)

        return stand_in

    def stand_in_class(self) -> type[Any]:
        plant = self

        class StandIn:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                plant.fire(args, kwargs)

        return StandIn


class RaisingText(str):
    """A `str` whose methods the entry point calls raise a plant's error: a fault on a line of
    the entry point itself, while it holds this value."""

    plant: Plant

    def strip(self, chars: str | None = None) -> str:
        self.plant.fire(chars)

    def partition(self, sep: str) -> tuple[str, str, str]:
        self.plant.fire(sep)


def raising_text(value: str, plant: Plant) -> RaisingText:
    text = RaisingText(value)
    text.plant = plant
    return text


class OddClass:
    """An object whose `__class__` raises a plant's error the first time it is read, so the first
    `isinstance` or `inspect.isawaitable` asked about it does; later reads, a test's, answer."""

    def __init__(self, credential: str, plant: Plant) -> None:
        self.credential = credential
        self.plant = plant

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        if not self.plant.raised:
            self.plant.fire()
        return type(self)


# ---------------------------------------------------------------- what leaves


async def left_by(call: Callable[[], Any]) -> BaseException:
    """What leaves `call()`, awaited when it answers an awaitable."""
    try:
        outcome = call()
        if hasattr(outcome, "__await__"):
            await outcome
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    raise AssertionError("the call returned")


def frames_of(error: BaseException) -> list[str]:
    return [function_of(frame) for frame in traceback_frames(error)]


def reachable(error: BaseException) -> Iterator[BaseException]:
    """`error` and every error reachable from it, each once: through `__cause__`, `__context__`
    and, for an exception group, each of its members and the links of those."""
    seen: set[int] = set()
    pending = [error]
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        pending.extend(
            link for link in (current.__cause__, current.__context__) if link is not None
        )
        if isinstance(current, GROUP_TYPES):
            pending.extend(getattr(current, "exceptions", ()))


def framed_links(error: BaseException) -> list[str]:
    """Every error `error` links to, itself included, that still has a traceback."""
    return [type(each).__name__ for each in reachable(error) if each.__traceback__ is not None]


def linked_groups(error: BaseException) -> list[str]:
    """Every exception group reachable from `error`, `error` itself left out."""
    return [
        type(each).__name__
        for each in reachable(error)
        if each is not error and isinstance(each, GROUP_TYPES)
    ]


def link_kinds(error: BaseException) -> tuple[str | None, str | None]:
    return (
        None if error.__cause__ is None else type(error.__cause__).__name__,
        None if error.__context__ is None else type(error.__context__).__name__,
    )


def frameless_from(
    left: BaseException,
    plant: Plant,
    site: str,
    needles: Sequence[str] = (),
    *,
    ignore: Sequence[object] = (),
) -> list[str]:
    """Everything wrong with `left` as a memory failure that left through `site`; `[]` if none.

    It must be the plant's own error, `site` the innermost frame on its traceback, no linked
    error may keep a traceback, and no frame left on any of them may hold `HELD` or a needle.
    """
    wrong: list[str] = []
    if left is not plant.only:
        wrong.append(f"left as {type(left).__name__}, not the plant's own error")
    frames = frames_of(left)
    if not frames or frames[-1] != site:
        wrong.append(f"innermost frame {frames[-1:]}, not {site}")
    wrong += [f"linked {kind} keeps its traceback" for kind in framed_links(left)[1:]]
    wrong += [f"a linked {kind} is still reachable" for kind in linked_groups(left)]
    for needle in (HELD, *needles):
        wrong += [
            f"{needle[:12]}... held at {entry}" for entry in holding(left, needle, ignore=ignore)
        ]
    return wrong


def stack_kept(plant: Plant, site: str) -> list[str]:
    """Everything wrong with the plant's error as one the memory guard did not touch; `[]` if none."""
    wrong: list[str] = []
    frames = frames_of(plant.only)
    if frames[-1:] != [PLANT_FRAME]:
        wrong.append(f"innermost frame {frames[-1:]}, not the plant's")
    if site not in frames:
        wrong.append(f"{site} is not on its traceback")
    if not holding(plant.only, HELD):
        wrong.append("the plant's frame no longer holds what it kept")
    return wrong


EXPECTED_LINKS: dict[str, tuple[str | None, str | None]] = {
    "none": LINKS_AFTER_THE_CUT,
    "three links": LINKS_AFTER_THE_CUT,
    "cause and context differ": LINKS_AFTER_THE_CUT,
}
"""`(__cause__, __context__)` by type name once the error has left or been logged: none, whatever
was linked beneath it."""


# ---------------------------------------------------------------- at emit


@dataclass(frozen=True)
class Seen:
    message: str
    level: int
    logged: BaseException | None
    record_traceback: bool
    handled: BaseException | None
    handled_traceback: bool
    frames: tuple[str, ...]
    text: str = ""
    """What the default formatter renders for the record, traceback included."""


class _AtEmit(logging.Handler):
    def __init__(self, into: list[Seen]) -> None:
        super().__init__(logging.DEBUG)
        self._into = into

    def emit(self, record: logging.LogRecord) -> None:
        handled = sys.exc_info()
        logged = record.exc_info[1] if record.exc_info else None
        tb = record.exc_info[2] if record.exc_info else None
        frames: list[FrameType] = []
        while tb is not None:
            frames.append(tb.tb_frame)
            tb = tb.tb_next
        self._into.append(
            Seen(
                record.getMessage(),
                record.levelno,
                logged,
                record.exc_info is not None and record.exc_info[2] is not None,
                handled[1],
                handled[2] is not None,
                tuple(function_of(frame) for frame in frames),
                self.format(record),
            )
        )


@contextlib.contextmanager
def at_emit() -> Generator[list[Seen], None, None]:
    """Every record of the library's logger, and what `sys.exc_info()` was while it was emitted."""
    seen: list[Seen] = []
    library = logging.getLogger(LIBRARY_LOGGER)
    handler = _AtEmit(seen)
    library.addHandler(handler)
    try:
        yield seen
    finally:
        library.removeHandler(handler)


# ---------------------------------------------------------------- the rows, for the tripwire

RowT = TypeVar("RowT", bound=Callable[..., Any])


def covers(*sites: tuple[str, str], log: bool = False) -> Callable[[RowT], RowT]:
    """Name the sites (file and qualified name, as in `RAISE_SITES`) a row drives.

    No effect when the row runs: `test_memory_tripwire.py` reads the decorator by `ast`, and
    fails for a listed site that no row names. `log=True` says the row reads the log record, which
    a `LOGGING_SITES` entry needs, and the row must then call `at_emit`.
    """
    del sites, log

    def mark(row: RowT) -> RowT:
        return row

    return mark


# ---------------------------------------------------------------- the sites, for the tripwire


RAISE_SITES: frozenset[tuple[str, str]] = frozenset(
    {
        ("core.py", "BetterAuth._authenticate"),
        ("core.py", "BetterAuth.startup"),
        ("authz.py", "require_dependency.<locals>.authorized"),
        ("authz.py", "membership_dependency.<locals>.authorized"),
        ("cookie_verifier.py", "CookieVerifier.extract"),
        ("cookie_verifier.py", "CookieVerifier.verify"),
        ("cookie_verifier.py", "CookieVerifier.prepare"),
        ("jwt_verifier.py", "JwtVerifier.extract"),
        ("jwt_verifier.py", "JwtVerifier.verify"),
        ("jwt_verifier.py", "JwtVerifier.prepare"),
        ("remote_verifier.py", "RemoteVerifier.extract"),
        ("remote_verifier.py", "RemoteVerifier.verify"),
        ("remote_verifier.py", "RemoteVerifier.prepare"),
        ("remote_verifier.py", "RemoteVerifier.probe"),
        ("csrf.py", "OriginCheck.check"),
        ("csrf.py", "SignedDoubleSubmit.check"),
        ("csrf.py", "SignedDoubleSubmit.token_for"),
        ("csrf.py", "CsrfFacts.from_connection"),
        ("sqlalchemy_store.py", "CoreStore.connect"),
        ("sqlalchemy_store.py", "CoreStore.fetch_session_by_token"),
        ("sqlalchemy_store.py", "CoreStore.fetch_user_by_id"),
        ("redis_store.py", "RedisSessionStore.fetch_session_by_token"),
        ("httpx_transports.py", "_HttpxFamilyTransport.get"),
        ("httpx_transports.py", "_HttpxFamilyTransport.post"),
        ("parsing.py", "parse_user"),
    }
)
"""Every public entry point a memory failure leaves through, guarded as `CoreStore.connect` is."""

LOGGING_SITES: frozenset[tuple[str, str]] = frozenset(
    {
        ("core.py", "_extracted"),
        ("core.py", "_verified"),
        ("authz.py", "permitted"),
        ("authz.py", "granted"),
    }
)
"""Every place that contains an accident and logs it, guarded as `_verified` is."""

_REQUEST = "the request or connection: it carries the credential, and SECURITY.md says so"
_MODEL = "a user model class, chosen by the application: it holds no value from a request"
_SIZE = "a byte count from configuration"

MAY_STAY: dict[tuple[str, str], dict[str, str]] = {
    ("core.py", "BetterAuth._authenticate"): {"connection": _REQUEST, "user_model": _MODEL},
    ("cookie_verifier.py", "CookieVerifier.extract"): {"connection": _REQUEST},
    ("cookie_verifier.py", "CookieVerifier.verify"): {"user_model": _MODEL},
    ("jwt_verifier.py", "JwtVerifier.extract"): {"connection": _REQUEST},
    ("jwt_verifier.py", "JwtVerifier.verify"): {"user_model": _MODEL},
    ("remote_verifier.py", "RemoteVerifier.extract"): {"connection": _REQUEST},
    ("remote_verifier.py", "RemoteVerifier.verify"): {"user_model": _MODEL},
    ("csrf.py", "CsrfFacts.from_connection"): {
        "connection": _REQUEST,
        "policy": "the configured CSRF policy: the application's object, which outlives the request",
    },
    ("httpx_transports.py", "_HttpxFamilyTransport.get"): {"max_bytes": _SIZE},
    ("httpx_transports.py", "_HttpxFamilyTransport.post"): {"max_bytes": _SIZE},
    ("parsing.py", "parse_user"): {"user_model": _MODEL},
}
"""A parameter a raise site's outer `finally` does not rebind, with the reason the frame may keep
it. A new parameter that is neither rebound nor named here fails `test_memory_tripwire.py`."""

FRAMELESS_LOGGERS: frozenset[tuple[str, str]] = frozenset(
    {("core.py", "_contained_frameless"), ("authz.py", "_contained_frameless")}
)
"""The two functions that log a memory failure: `frameless` first, then the log call."""

OLDER_LOGGERS: frozenset[tuple[str, str]] = frozenset(
    {("core.py", "_contained"), ("authz.py", "_contained")}
)
"""The two older functions that log a contained accident with `logger.exception`."""

EXEMPT: dict[tuple[str, str], str] = {
    ("core.py", "BetterAuth.from_env"): "builds the bridge while the application starts",
    ("core.py", "BetterAuth.current_session"): "builds a dependency; no request, no credential",
    ("core.py", "BetterAuth.optional_session"): "builds a dependency; no request, no credential",
    ("core.py", "BetterAuth.require"): "builds a dependency; no request, no credential",
    ("core.py", "BetterAuth.require_membership"): "builds a dependency; no request, no credential",
    ("core.py", "BetterAuth.lifespan"): "its one call is `startup`, a site",
    ("core.py", "BetterAuth.outages"): "reads counts and times; no request, no credential",
    ("csrf.py", "CsrfDisabled.check"): "`del session_token` and nothing else: nothing beneath it",
    ("redis_store.py", "RedisSessionStore.fetch_user_by_id"): "`return None`: nothing beneath it",
    ("redis_store.py", "RedisSessionStore.aclose"): "closes a client; holds no credential",
    ("redis_store.py", "RedisSessionStore.__aenter__"): "`return self`",
    ("redis_store.py", "RedisSessionStore.__aexit__"): "closes a client; holds no credential",
    ("httpx_transports.py", "_HttpxFamilyTransport.aclose"): "closes a client; no credential",
    ("httpx_transports.py", "_HttpxFamilyTransport.__aenter__"): "`return self`",
    ("httpx_transports.py", "_HttpxFamilyTransport.__aexit__"): "closes a client; no credential",
    ("shared_secret.py", "SharedSecret.get_secret_value"): "returns the secret it holds; no call",
    ("urls.py", "normalize_base_url"): "configuration: a URL, read while the application starts",
}
"""Every public callable of an exported name that is no site, and why. Constructors and
properties are none by kind: they run while the application is built, or read a stored value."""

DEPENDENCY_FILES = frozenset({"core.py", "authz.py"})
"""Where the dependencies FastAPI calls are built, as closures no export names."""

EXEMPT_DEPENDENCIES: dict[tuple[str, str], str] = {
    ("core.py", "BetterAuth._resolve.<locals>.resolve"): "its one call is `_authenticate`, a site",
    ("core.py", "BetterAuth._resolve.<locals>.documented"): "its one call is `_authenticate`",
    ("core.py", "BetterAuth._require.<locals>.require"): (
        "holds the verified session or `None`, and builds its refusal from the operator's labels"
    ),
    ("core.py", "BetterAuth._allow.<locals>.allow"): (
        "holds the verified session or `None`, and returns it"
    ),
}
"""Every dependency closure that is no site, and why."""

GUIDE = (
    "a public entry point of a shipped component must keep a memory failure off its traceback:"
    " put its whole body in `try: try: ... except MemoryError as exc: starved = exc`, then"
    " `frameless(starved)` and `raise starved` straight after that inner try, inside a `finally`"
    " that sets `starved = None` and rebinds every local holding a credential, a row or document,"
    " the user, or a value derived from them (see `CoreStore.connect`); then add it to"
    " `RAISE_SITES` in tests/memory_sites.py, or add it to `EXEMPT` there with the reason nothing"
    " beneath it can hold such a value"
)
