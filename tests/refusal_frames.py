"""The instrument the refusal-frame suites share: a frame-locals walker and the rows it walks.

D-094 promises that an error reporter which captures frame locals - Sentry, `cgitb`, a debug
middleware - finds nothing on any refusal traceback this library produces. `holding` is how that
is checked from the outside: drive the dispatcher through the resolver FastAPI itself awaits, then
walk every frame of the resulting exception, and of everything it reaches, looking for the
credential.

`holding` is the one walk, and the strict one. It reaches an exception's cause and context, a
group's members at any nesting, and any exception a frame local holds, entered through its own
traceback (an exception a finished future that is a frame local holds included). Every local, `self` included, and every exception it enters, is also checked as a
value: a reporter writes the message of each exception in the chain, so an exception's `args`,
attributes, the fields its type keeps outside `__dict__` (`OSError.filename`, `ImportError.name`,
a base class's slot) and its own text are read, an exception that is also a mapping included.
The depth limit applies to an exception and to what it holds, read one level deeper than the
exception. The text is `str(exc)`, read whole for every exception at the exception's own depth:
the limit does not cut a message short, and `ignore` skips an object as a value without editing
a message, so an ignored object whose `repr` shows the credential, held in an exception, is a hit
through the text. A hit on a local is `file:function.local`; a hit on an exception entered is
`(raised):` and the type's name, with nothing from its text. Each exception is walked once, so a
cycle ends. An exception inside a list or a dict is read as a value but its traceback is not
entered.

What the value check reads, named, because a carrier it cannot see makes every assertion resting
on it pass while the promise is broken: a `str`, `bytes`, a `bytearray` and a `memoryview` (as the
bytes it shows); a mapping's keys and values; a list, tuple, set, frozenset, `collections.deque`
and a `dict`'s keys, values and items views; a `functools.partial`'s function, positional and
keyword arguments; a bound method's object and its function's attributes; a finished
`asyncio.Future`'s result or exception, a `Task`'s included, read through the C-level
descriptors `asyncio.Future` declares, so a read never raises, cancels a future or marks its
exception retrieved; and an exception as above. A pending or a cancelled future gives up nothing,
and neither a future's done callbacks, its loop, the message it was cancelled with nor a task's
coroutine is read; a future inside a container is read as a value, and an exception it holds is
not entered there. Every object that is not an exception, a class or a module also gives up its `__dict__`
and every slot its class and bases declare, whether or not it is one of those containers: a
`dict`, `list`, `tuple`, `set`, `frozenset`, `deque` or `Mapping` subclass is read through its
entries, its `__dict__` and its slots, all three. The `__dict__` is read through the C-level
descriptor that stores it, getset or member (a `SimpleNamespace`'s is a member), never through a
property: a `__dict__` property a class declares is never run. A class's own attributes and a
module's globals are not read: an instance's attributes are, a class-level default is not.
Nothing else is iterated: not a `range`, a file, a generator, a view over any other mapping or
any other iterable, which may be unbounded or lazy. A `collections.abc` view keeps its mapping in
a slot (`_mapping`), so that mapping is still read, through the slot. A property is not read, and
neither is any other C-level member or getset of an object that is not an exception: only an
exception's are fields here. `reaches` is the same check on one object, for a row that holds no
traceback.

Known limits, left out on purpose: a `weakref.ref`'s referent, which the frame does not keep
alive and whose `repr` names only its type (a `weakref.proxy` is the same: its referent's
`__dict__` and slots are not read, though a proxy to a container still gives up its entries,
as `isinstance` sees the referent's class through it; a proxy to a future gives up nothing); an instance's attributes when the class
body that first gives instances their dict is the one that declares the `__dict__` property
(CPython then adds no descriptor for that dict, so it has no accessor short of `gc` or
`ctypes`; its entries and slots are still read); and, measured on WP-71's starting commit, a
closure cell and the locals of a suspended generator or coroutine. No reporter's `repr` shows
any of them. Reading the last two found nothing in any library frame across the unit suite (7910
tests; its one new hit was a test fixture's statement log, through a closure in SQLAlchemy's
frame), and took the nineteen files that use the walk from 12.9 s to 14.4 s on one machine.
`test_refusal_frames_carriers.py::TestKnownLimits` pins each, so a change is a decision.

Two objects are deliberately out of scope, and each row passes them to `holding(ignore=...)`:

* **The connection.** It *is* the credential's carrier, and Starlette, FastAPI and the ASGI server
  each hold it in frames above this library. Nothing this package does can scrub it, so counting
  it would make the assertion unfalsifiable rather than strict.
* **The store.** It is the operator's object; the fakes here hold the seeded record in memory by
  construction, which is a property of the test fixture and not of any code under test.

A fake client a row hands a shipped store (the Redis rows' fakes) is the same case as the store:
it holds the seeded keys by construction, and the shipped store's frames reach it through `self`.
Those rows pass the client in `ignore` and never the shipped store, so anything the store itself
kept is still found.

A plain module rather than a test file - the peer of `tests/tokens.py` and `tests/stores.py` - so
that the cookie matrix, the bearer matrix and the dispatcher rows all walk the same instrument.
`test_refusal_frames_cookie.py` proves the walk before using it, and
`test_refusal_frames_carriers.py` proves `self` and every carrier above.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import functools
import hashlib
import hmac
import inspect
import types
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import pytest
from exceptiongroup import BaseExceptionGroup
from pydantic import SecretStr
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    BetterAuthError,
    CookieVerifier,
    CsrfDisabled,
    OriginCheck,
    SessionError,
    SharedSecret,
    SignedDoubleSubmit,
    StoredSession,
    StoredUser,
    User,
)
from fastapi_better_auth._internal.jwt_verifier import JwtVerifier
from tests.fakes import resolver_of
from tests.tokens import (
    GOLDEN_JWKS,
    GOLDEN_KID,
    GOLDEN_TOKEN,
    ORIGIN,
    claims,
    ed25519_signer,
    key_set,
    tampered,
)
from tests.transports import ScriptedTransport, json_reply

SECRET_VALUE = "Zq7Xm2vTz6Lp1RkYd9Wn4Hs7Cj3Fg5Ae"
SECRET = SharedSecret(SECRET_VALUE)
TOKEN = "victim-session-token-0123456789abcdefXYZ"
COOKIE_NAME = "better-auth.session_token"
APP = "https://app.example.com"
EVIL = "https://evil.example.com"
USER_ID = "u1"

RAISED = "(raised)"
"""The prefix of a hit on an exception the walk entered, in place of `file:function.local`."""

MAX_DEPTH = 6
"""How far into a frame local the walk reaches.

One level past the deepest container the library actually builds, which is the dispatcher's
`presented`: a list of `(verifier, credential)` pairs, whose `CookieCredential` holds a tuple of
`(name, value)` cookie pairs - list, tuple, credential, tuple, tuple, str, five deep. A walk that
stopped at four would report the bearer token in that frame and miss the cookie value beside it,
so the ambiguous row's cookie assertions would have been unfalsifiable."""

FAR_FUTURE = datetime.now(timezone.utc) + timedelta(days=7)
FAR_PAST = datetime(2000, 1, 1, tzinfo=timezone.utc)

SIGNER = ed25519_signer("frames-1")
KEY_SET = key_set(SIGNER)


def signed(token: str) -> str:
    digest = hmac.new(SECRET_VALUE.encode(), token.encode(), hashlib.sha256).digest()
    return f"{token}.{base64.b64encode(digest).decode()}"


COOKIE_VALUE = signed(TOKEN)


class Opaque:
    """An object whose `repr` does not show what it holds, so only a walk through it finds it.

    The tests of the instrument use it wherever a case is about the walk through objects (the
    depth limit, `ignore`): an exception's text renders a list's contents, and would find the
    value without the walk.
    """

    def __init__(self, held: str) -> None:
        self.held = held


def buried(token: str, depth: int) -> object:
    """`token` in an `Opaque`, in `depth - 1` lists: `depth` containers between it and the walk."""
    held: object = Opaque(token)
    for _ in range(depth - 1):
        held = [held]
    return held


# ---------------------------------------------------------------- the walker

_NO_ENTRIES: dict[object, object] = {}

_SEQUENCES = cast(
    "tuple[type[object], ...]",
    (
        list,
        tuple,
        set,
        frozenset,
        collections.deque,
        type(_NO_ENTRIES.keys()),
        type(_NO_ENTRIES.values()),
        type(_NO_ENTRIES.items()),
    ),
)
"""The containers `_entries` iterates, each bounded by what it holds. A `dict`'s views are named
by their concrete types, so a view over some other mapping is not iterated (one built on
`collections.abc` is still read, through the mapping in its slot)."""

Searched = dict[int, tuple[object, int]]
"""Each object searched without a hit, by id: the object itself, kept so that its id cannot be
reused while the walk runs, and the shallowest depth it was searched at."""


def _holds(
    value: object,
    needle: str,
    excluded: frozenset[int],
    depth: int = 0,
    searched: Searched | None = None,
) -> bool:
    """Whether `value` carries `needle` as readable text, `MAX_DEPTH` containers deep.

    A `SecretStr` is not a hit: its `repr` and `str` are the mask, so a reporter that serializes
    it writes `**********`. That is the whole point of putting the verified token in one, and a
    walker that could not tell it from a raw `str` would refuse the fix as well as the bug.

    `excluded` is checked at every level, not only at the frame local: the store is reached
    through the verifier as readily as it is held directly, and an exclusion that only held at
    the top would be one the recursion walked around. `excluded`, `SecretStr` and the depth limit
    come first, for every object and every carrier, and each carrier counts as one level.

    A `memoryview` is compared like the bytes it shows. What else is read, and what is not, is
    in `_contents` and the module docstring.

    An exception is read for what a reporter writes of it, whatever else it is (a mapping, say):
    its `args`, its instance attributes, the fields its class and bases declare as slots or
    C-level members outside `__dict__` (`OSError.filename`, `ImportError.name`, a base class's
    slot), and its text, `str(exc)`, whole. The limit applies to an exception itself and to what
    it holds, which is read one level deeper than the exception. The text is read at the
    exception's own depth and not one deeper, and it is a string: the limit does not cut it
    short, and `excluded` does not edit it, so an excluded object whose `repr` shows the
    credential, held in an exception, is a hit through the text. A property is not a field, and
    is not read.
    """
    if depth > MAX_DEPTH or id(value) in excluded or isinstance(value, SecretStr):
        return False
    if isinstance(value, str):
        return needle in value
    if isinstance(value, (bytes, bytearray)):
        return needle.encode("utf-8", "replace") in value
    if isinstance(value, memoryview):
        return _shows(cast("memoryview[int]", value), needle)
    if isinstance(value, BaseException) and any(needle in text for text in _text(value)):
        return True
    return _holds_within(value, needle, excluded, depth, {} if searched is None else searched)


def _holds_within(
    value: object, needle: str, excluded: frozenset[int], depth: int, searched: Searched
) -> bool:
    """Whether anything `value` holds carries `needle`, each item read one level deeper.

    An object already searched without a hit, at this depth or a shallower one, is not searched
    again: it had at least the room it has now, so a second search would find nothing the first
    did not. Without that, a `self` and its slots are read again on every path that reaches them.
    """
    before = searched.get(id(value))
    if before is not None and before[1] <= depth:
        return False
    contents = _contents(value)
    found = contents is not None and any(
        _holds(item, needle, excluded, depth + 1, searched) for item in contents
    )
    if not found:
        searched[id(value)] = (value, depth)
    return found


def _shows(view: memoryview[int], needle: str) -> bool:
    """`needle`, encoded, in the bytes `view` shows, compared as `bytes` are."""
    try:
        return needle.encode("utf-8", "replace") in view.tobytes()
    except ValueError:  # a released view shows nothing, and the walk goes on
        return False


def _entries(value: object) -> list[object] | None:
    """The entries of a mapping (keys and values) or of a `_SEQUENCES` container; else `None`."""
    if isinstance(value, Mapping):
        mapping = cast("Mapping[object, object]", value)
        return [*mapping.keys(), *mapping.values()]
    if isinstance(value, _SEQUENCES):
        return list(cast("Iterable[object]", value))
    return None


def _contents(value: object) -> list[object] | None:
    """What `value` holds that a reporter could write, or `None` for a class or a module.

    An exception's payload is read whatever else the object is, so an exception that is also a
    mapping gives up its `args` and attributes as well as its entries. Any other object gives up
    its entries if it is a mapping or a `_SEQUENCES` container, what a `partial` or a bound method
    keeps (`_parts`), its `__dict__`, and every slot its class and bases declare (`_slots`), all
    of them: one does not stand in for another, so a subclass of `dict` or `deque` that keeps
    something on an attribute or in a slot is read there as well as through its entries.
    """
    held = _entries(value)
    if isinstance(value, BaseException):
        return [*(held or []), *_payload(value)]
    if inspect.isclass(value) or inspect.ismodule(value):
        return held
    return [*(held or []), *_parts(value), *_attributes(value), *_slots(value)]


_DICT_DESCRIPTORS = (types.GetSetDescriptorType, types.MemberDescriptorType)
_DictDescriptor = types.GetSetDescriptorType | types.MemberDescriptorType


def _attributes(value: object) -> list[object]:
    """The values in `value`'s instance dict, read through the descriptor that stores it.

    The first class in the MRO whose own `__dict__` is a C-level descriptor, getset (a plain class,
    a function) or member (`SimpleNamespace`), is the one that gave instances their dict, so a
    `__dict__` property a subclass declares is never run: it may raise, or answer another dict,
    and the real attributes are still read. An object whose class has no such descriptor keeps no
    attributes here, a proxy included, and so does one whose class body declares the property
    where the dict first comes in (the module docstring names that limit).
    """
    for kind in type(value).__mro__:
        storage = vars(kind).get("__dict__")
        if isinstance(storage, _DICT_DESCRIPTORS):
            return _stored(value, storage)
    return []


def _stored(value: object, storage: _DictDescriptor) -> list[object]:
    try:
        held = storage.__get__(value, type(value))
    except (AttributeError, TypeError):  # the descriptor does not apply to this object
        return []
    return list(cast("dict[str, object]", held).values()) if isinstance(held, dict) else []


def _parts(value: object) -> list[object]:
    """What a `partial`, a bound method and a future keep outside `__dict__` and slots.

    A `partial`'s function, positional arguments and keyword arguments (names and values), as its
    `repr` shows them; a bound method's object, Python's or a builtin's (`[].append`), and a
    Python method's function's own attributes, which the method forwards to; a finished future's
    result or exception (`_outcome`).
    """
    if isinstance(value, functools.partial):
        bound = cast("functools.partial[object]", value)
        return [bound.func, *bound.args, *bound.keywords.keys(), *bound.keywords.values()]
    if isinstance(value, types.MethodType):
        return [value.__self__, *_attributes(value.__func__)]
    if isinstance(value, types.BuiltinMethodType):
        return [value.__self__]
    return _outcome(value)


_FUTURE_FIELDS = vars(asyncio.Future)
_FUTURE_STATE = _FUTURE_FIELDS["_state"]
_FUTURE_RESULT = _FUTURE_FIELDS["_result"]
_FUTURE_EXCEPTION = _FUTURE_FIELDS["_exception"]


def _outcome(value: object) -> list[object]:
    """A finished `asyncio.Future`'s result, or its exception; a `Task` is one.

    Read through the C-level descriptors `asyncio.Future` declares, never `result()` or
    `exception()`: the first raises for a pending or a cancelled future, and the second marks the
    exception retrieved, which silences asyncio's own report of it. A pending or a cancelled
    future gives up nothing, and nothing else a future keeps is read (the module docstring).

    A `weakref.proxy` to a future gives up nothing either, finished or not. `isinstance` sees the
    future's class through the proxy, but the descriptors refuse the proxy itself with `TypeError`,
    so the type is tested with `type()`, which a proxy does not forward. That is consistent with
    the module docstring, which leaves a proxy's referent unread; reading through the proxy is not
    done, and a result or an exception a proxied future holds is not found.
    """
    if not issubclass(type(value), asyncio.Future) or _FUTURE_STATE.__get__(value) != "FINISHED":
        return []
    failure: object = _FUTURE_EXCEPTION.__get__(value)
    return [failure] if failure is not None else [_FUTURE_RESULT.__get__(value)]


def _entered(value: object) -> list[BaseException]:
    """The exceptions a frame local leads the walk into: itself, or a finished future's."""
    if isinstance(value, BaseException):
        return [value]
    return [held for held in _outcome(value) if isinstance(held, BaseException)]


def _slots(value: object) -> list[object]:
    """Every slot `type(value)` and its bases declare that is set, read through its descriptor.

    Through the descriptor and not `getattr`, so a property a subclass declares under the same
    name is never run in its place. An unset slot holds nothing.
    """
    kinds = type(value).__mro__
    declared = [vars(kind).get(name) for kind in kinds for name in _slot_names(kind)]
    return [
        held
        for descriptor in declared
        if isinstance(descriptor, types.MemberDescriptorType)
        for held in _slot_value(value, descriptor)
    ]


def _slot_names(kind: type) -> list[str]:
    """The slots `kind` itself declares, a private name mangled as `kind` mangles it."""
    declared: object = vars(kind).get("__slots__", ())
    names = [declared] if isinstance(declared, str) else list(cast("Iterable[str]", declared))
    return [
        f"_{kind.__name__.lstrip('_')}{name}"
        if name.startswith("__") and not name.endswith("__")
        else name
        for name in names
        if name not in ("__dict__", "__weakref__")
    ]


def _slot_value(value: object, descriptor: types.MemberDescriptorType) -> list[object]:
    try:
        return [descriptor.__get__(value, type(value))]
    except AttributeError:  # an unset slot
        return []


def _payload(exc: BaseException) -> list[object]:
    """The objects `exc` holds: its `args`, attributes and declared fields, one level deeper.

    Its text is not among them. `_holds` reads `str(exc)` at the exception's own depth, for every
    exception: it is not compared with a rendering of `args` and not skipped because an ignored
    object is a field. The depth limit bounds the walk through these objects, and neither it nor
    `ignore` edits a message.
    """
    declared = [_field(exc, name) for name in declared_fields(type(exc))]
    return [*exc.args, *_attributes(exc), *declared]


def _field(exc: BaseException, name: str) -> object:
    """The field `name` of `exc`, or `None` when reading it raises: that field is no field."""
    try:
        return getattr(exc, name, None)
    except Exception:  # noqa: BLE001 - e.g. HTTPError.characters_written raises KeyError unset
        return None


def declared_fields(kind: type[BaseException]) -> list[str]:
    """The data fields `kind` and its bases keep outside `__dict__`, named by their descriptors.

    `OSError.filename`, `ImportError.name`, `AttributeError.obj` and a `__slots__` entry on a base
    class are all member or getset descriptors on the class that declares them, so the rule is
    over the type and not a list of names. Dunder names (`__traceback__`, `__cause__`) and `args`
    are not fields to read here: the walk already follows the first, and reads the second.
    """
    kinds = (types.MemberDescriptorType, types.GetSetDescriptorType)
    return sorted(
        {
            name
            for base in kind.__mro__
            for name, attr in vars(base).items()
            if isinstance(attr, kinds) and not name.startswith("__") and name != "args"
        }
    )


def _text(exc: BaseException) -> list[str]:
    """`str(exc)`, read as it is. A `__str__` that raises has no text, and nothing else is lost."""
    try:
        return [str(exc)]
    except Exception:  # noqa: BLE001 - one exception's broken `__str__` must not end the walk
        return []


def _linked(exc: BaseException) -> list[BaseException]:
    """The exceptions `exc` links to itself: its cause, its context and a group's members.

    `.exceptions` is read on a group only: on anything else it may be a property that raises, or
    a plain attribute that is not a member list.
    """
    linked = [found for found in (exc.__cause__, exc.__context__) if found is not None]
    if isinstance(exc, BaseExceptionGroup):
        group = cast("BaseExceptionGroup[BaseException]", exc)
        linked += list(group.exceptions)
    return linked


def _locals(exc: BaseException) -> Iterator[tuple[str, str, str, object]]:
    """Every `(file, function, local name, value)` on `exc`'s own traceback, `self` included."""
    traceback = exc.__traceback__
    while traceback:
        frame = traceback.tb_frame
        name = frame.f_code.co_filename.replace("\\", "/").rsplit("/", 1)[-1]
        for key, value in list(frame.f_locals.items()):
            yield name, frame.f_code.co_name, key, value
        traceback = traceback.tb_next


def _frames(exc: BaseException) -> Iterator[tuple[str, object]]:
    """Every `(entry, value)` reachable from `exc`, each exception once.

    An exception is entered through its cause, its context, a group's members and any frame local
    that is itself an exception, and that local is entered whatever its name. Each exception
    entered is yielded as a value, named `(raised):` and its type's name: a reporter writes the
    message of every exception in the chain, and the name carries nothing from that message. Each
    frame local is yielded as `file:function.local`, `self` included: a reporter that captures
    locals serializes the object a method runs on like any other local.
    """
    seen: set[int] = set()
    pending: list[BaseException] = [exc]
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        pending.extend(_linked(current))
        yield f"{RAISED}:{type(current).__name__}", current
        for file, function, key, value in _locals(current):
            pending.extend(_entered(value))
            yield f"{file}:{function}.{key}", value


def holding(exc: BaseException, needle: str, *, ignore: Sequence[object] = ()) -> list[str]:
    """Every frame local, and every exception entered, that still carries `needle`.

    The one walk. It covers the frames of `exc` and of everything it reaches: its cause and
    context, a group's members at any nesting, and an exception that a frame local holds, followed
    into that exception's own traceback, chain and members. A local, `self` included, is checked
    as a value as well as followed, and so is every exception entered, `exc` itself included. A
    `self` that reaches a test fake or an operator's object (a client the test built) is put out
    of scope by passing that object in `ignore`, never the library object. An exception is read
    as a value for its `args`, its attributes, the fields its type declares outside `__dict__`
    (`OSError.filename`, `ImportError.name`, a slot on a base class) and its `str()`, whole, at the
    exception's own depth: the depth limit does not cut the message short, and `ignore` does not
    edit it. A field whose read raises, and a `__str__` that raises, are skipped and end nothing.
    A group's `.exceptions` is entered on a group only. A group is entered for its members, and is
    itself listed when its `args` or fields carry the member that holds the credential, which a
    real group's `args` do. Every other carrier read as a value is listed in the module docstring.

    A hit on a frame local is `file:function.local`. A hit on an exception entered is
    `(raised):` and the type's name, such as `(raised):ValueError`: stable, and never a value.

    A local that is a finished future holding an exception leads the walk into that exception,
    as an exception local does. Not covered: an exception inside a list or a dict in a local, or
    in a future inside one, is read as a value but its traceback is not entered; a future's
    callbacks and cancel message are not read; a `weakref.ref`'s referent and a `weakref.proxy`'s are not read at
    all (a proxy over a container still gives up its entries); nor is an instance dict behind a
    `__dict__` property in the class that first stores it, a closure cell or a suspended
    generator's or coroutine's locals (the module docstring has the numbers).
    `ignore` skips an object as a value at every depth, an exception included, text and all; it
    does not stop the walk entering that exception's frames.
    """
    excluded = frozenset(id(item) for item in ignore)
    searched: Searched = {}
    found = {entry for entry, value in _frames(exc) if _holds(value, needle, excluded, 0, searched)}
    return sorted(found)


def reaches(value: object, needle: str, *, ignore: Sequence[object] = ()) -> bool:
    """Whether `value` carries `needle`, by exactly the rule `holding` applies to each local.

    For a row that holds an object rather than a traceback: what a thread runner was handed, the
    response a client keeps. `ignore` is as for `holding`.
    """
    return _holds(value, needle, frozenset(id(item) for item in ignore))


# ---------------------------------------------------------------- fixtures


class Store:
    """Answers one session and one user, or raises. The store contract, and nothing else."""

    def __init__(
        self, *, session: StoredSession | None = None, error: BaseException | None = None
    ) -> None:
        self.session = session
        self.error = error

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        if self.error is not None:
            raise self.error
        return self.session

    async def fetch_user_by_id(self, user_id: str) -> StoredUser | None:
        return None


def stored_user(**overrides: Any) -> StoredUser:
    fields: dict[str, Any] = {
        "id": USER_ID,
        "payload": {"id": USER_ID, "email": "seed@example.com"},
    }
    fields.update(overrides)
    return StoredUser(**fields)


def stored_session(
    *, expires_at: datetime = FAR_FUTURE, user: StoredUser | None = None
) -> StoredSession:
    return StoredSession(
        token=TOKEN,
        user_id=USER_ID,
        expires_at=expires_at,
        payload={"id": "sess", "userId": USER_ID, "token": TOKEN},
        user=stored_user() if user is None else user,
    )


def request(method: str = "GET", *, cookies: Sequence[str] = (), **headers: str) -> HTTPConnection:
    raw = [(b"cookie", value.encode()) for value in cookies]
    raw += [(key.replace("_", "-").encode(), value.encode()) for key, value in headers.items()]
    return HTTPConnection({"type": "http", "method": method, "path": "/x", "headers": raw})


def ws_request(*, cookies: Sequence[str] = (), **headers: str) -> HTTPConnection:
    """A handshake scope: no `method` key at all, so `requires_check` is forced on by the type.

    The handshake is a GET the same-origin policy does not cover, so a cross-site page can open
    one and the browser attaches the cookie anyway. It is therefore the one refusal path where
    CSRF runs on a request no method test would have selected - and the CSRF frames are the ones
    that hold the victim's live session token (D-180).
    """
    raw = [(b"cookie", value.encode()) for value in cookies]
    raw += [(key.replace("_", "-").encode(), value.encode()) for key, value in headers.items()]
    return HTTPConnection({"type": "websocket", "path": "/ws", "headers": raw})


class Unparsable(User):
    """A model no stored payload here satisfies, so `parse_user` refuses at the last rung."""

    required_field: int


REFUSALS = (BetterAuthError, SessionError)


async def refused_by(
    verifiers: Sequence[Any], connection: HTTPConnection, *, model: type[User] = User
) -> BaseException:
    """Drive the dispatcher through its resolver - the callable FastAPI itself awaits.

    Going through `resolver_of` rather than reaching for `_authenticate` keeps the walk on the
    same frames a real request produces, dependency wrapper included.
    """
    auth = BetterAuth(verifiers=list(verifiers))
    resolve = resolver_of(auth.current_session(user_model=model))
    with pytest.raises(REFUSALS) as caught:
        await resolve(connection)
    return caught.value


async def refused(
    verifier: Any, connection: HTTPConnection, *, model: type[User] = User
) -> BaseException:
    """One verifier's refusal, walked exactly as a composed one is."""
    return await refused_by([verifier], connection, model=model)


# ---------------------------------------------------------------- cookie mode


def cookie_row(
    label: str,
) -> tuple[CookieVerifier, HTTPConnection, type[User], Store]:
    """One refusal, built end to end: the verifier, the request, the model and the store."""
    policy: Any = CsrfDisabled(reason="this row is not about cross-site request forgery")
    store = Store(session=stored_session())
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    model: type[User] = User

    if label == "malformed value":
        connection = request(cookies=[f"{COOKIE_NAME}={TOKEN}"])
    elif label == "duplicate cookie name":
        connection = request(
            cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}", f"{COOKIE_NAME}={COOKIE_VALUE}"]
        )
    elif label == "bad signature":
        planted = f"{TOKEN}.{signed('another-token').split('.', 1)[1]}"
        connection = request(cookies=[f"{COOKIE_NAME}={planted}"])
    elif label == "origin cross-site":
        policy = OriginCheck(allowed_origins=[APP])
        connection = request("POST", cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"], origin=EVIL)
    elif label == "origin absent":
        policy = OriginCheck(allowed_origins=[APP])
        connection = request("POST", cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    elif label == "websocket origin cross-site":
        policy = OriginCheck(allowed_origins=[APP])
        connection = ws_request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"], origin=EVIL)
    elif label == "websocket origin absent":
        policy = OriginCheck(allowed_origins=[APP])
        connection = ws_request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    elif label == "double submit header absent":
        policy = SignedDoubleSubmit(secret=SECRET, allowed_origins=[APP])
        connection = request("POST", cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"], origin=APP)
    elif label == "double submit header forged":
        policy = SignedDoubleSubmit(secret=SECRET, allowed_origins=[APP])
        connection = request(
            "POST",
            cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"],
            origin=APP,
            x_csrf_token="forged",
        )
    elif label == "store miss":
        store = Store(session=None)
    elif label == "store raises":
        store = Store(error=RuntimeError("the database is gone"))
    elif label == "expired":
        store = Store(session=stored_session(expires_at=FAR_PAST))
    elif label == "banned":
        store = Store(session=stored_session(user=stored_user(banned=True)))
    elif label == "parse_user failure":
        model = Unparsable
    else:  # pragma: no cover - a typo in the matrix must not pass silently
        raise AssertionError(f"unknown row {label!r}")

    verifier = CookieVerifier(secret=SECRET, store=store, csrf=policy, secure_cookies=False)
    return verifier, connection, model, store


WEBSOCKET_ROWS = ("websocket origin cross-site", "websocket origin absent")

COOKIE_ROWS = (
    "malformed value",
    "duplicate cookie name",
    "bad signature",
    "origin cross-site",
    "origin absent",
    *WEBSOCKET_ROWS,
    "double submit header absent",
    "double submit header forged",
    "store miss",
    "store raises",
    "expired",
    "banned",
    "parse_user failure",
)


# ---------------------------------------------------------------- bearer mode


def bearer_row(label: str) -> tuple[JwtVerifier, str]:
    """One bearer refusal: the verifier over a scripted key set, and the token to present."""
    if label == "malformed":
        return jwt_verifier(json_reply(KEY_SET)), "two.segments"
    if label == "unknown kid, unreachable key set":
        return jwt_verifier(RuntimeError("the key set host is gone")), _minted(kid=GOLDEN_KID)
    if label == "bad signature":
        return jwt_verifier(json_reply(KEY_SET)), tampered(_minted())
    if label == "expired":
        return jwt_verifier(json_reply(KEY_SET)), _minted(expired=True)
    raise AssertionError(f"unknown row {label!r}")  # pragma: no cover - as cookie_row


def jwt_verifier(answer: Any) -> JwtVerifier:
    return JwtVerifier(base_url=ORIGIN, transport=ScriptedTransport(answer))


def _minted(*, kid: str | None = None, expired: bool = False) -> str:
    issued = datetime.now(timezone.utc) - (timedelta(hours=2) if expired else timedelta(minutes=1))
    payload = claims(issued_at=int(issued.timestamp()))
    headers = None if kid is None else {"kid": kid}
    return SIGNER.sign(payload, headers=headers)


BEARER_ROWS = ("malformed", "unknown kid, unreachable key set", "bad signature", "expired")


# ---------------------------------------------------------------- both modes at once


def ambiguous_row() -> tuple[list[Any], HTTPConnection, Store]:
    """One request carrying a valid cookie AND a bearer token: the dispatcher's own refusal.

    Neither verifier is ever asked to verify, so this is the one refusal whose only library
    frames are `_authenticate`'s - which holds the cookie credential and the bearer token in
    `presented`, and the last-extracted one in `credential`, at the moment it raises.
    """
    store = Store(session=stored_session())
    verifiers: list[Any] = [
        CookieVerifier(
            secret=SECRET,
            store=store,
            csrf=CsrfDisabled(reason="this row is not about cross-site request forgery"),
            secure_cookies=False,
        ),
        jwt_verifier(json_reply(GOLDEN_JWKS)),
    ]
    connection = request(
        cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"], authorization=f"Bearer {GOLDEN_TOKEN}"
    )
    return verifiers, connection, store
