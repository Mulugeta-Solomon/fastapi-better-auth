"""A constructor that fails while it holds a credential leaves none of its frames on the error.

Every function of this library scrubs its credential locals in a `finally`; a constructor's own
frames cannot. So each of the ten places that builds an object from a credential, the stored
row or the user (`tests/constructor_sites.py`) catches whatever the construction raised and,
outside the handler, clears its traceback and cuts its cause and context with four calls into
`BaseException` made from its own frame, then raises the same object. An error whose own class
takes over the writing of `__traceback__`, dropping the write or refusing it, leaves the same
way (`TAKING_OVER_THE_TRACEBACK`). An error linked beneath the constructor is
`test_constructor_links.py`'s; what happens between a site's handler and its `raise` is
`test_constructor_cut.py`'s.

Each row here puts a stand-in in place of the real class in the building module. The stand-in
takes the same arguments, keeps them and `HELD` in a frame local, and raises a `MemoryError`, a
`ValueError` or an error that is no `Exception`. Then, through the site's real entry point:

* on a request, where the dispatcher logs the failure, a handler reads the logged traceback at
  `emit` (`tests/emit_frames.py`): no frame holds `HELD` or the credential; the client gets the
  uniform refusal and the log line its usual text, as before. An error that is no `Exception`
  passes the dispatcher's `except Exception` and leaves the request as itself;
* on a direct call to a shipped store, or to `RemoteVerifier.prepare()` and `probe()`, the error
  that leaves is the object the stand-in raised, with no frame holding either, and nothing is
  logged;
* called directly, the stand-in's frame is gone while the error is still held, and once the
  error is dropped nothing keeps it alive: no frame of the site holds it in a cycle.

The tripwire at the end walks `src/` for every construction of these classes and judges the
shape of the guard around each.
"""

from __future__ import annotations

import ast
import logging
import pathlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import pytest
from pydantic import field_validator
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    InvalidCredential,
    RedisSessionStore,
    RemoteVerifier,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
    User,
)
from tests import remote_fixtures
from tests.constructor_sites import (
    BUILT,
    DISABLED,
    GUARDED,
    HELD,
    SITE_CALLS,
    SITES,
    TAKING_OVER_THE_TRACEBACK,
    Interrupted,
    PlantedMemoryError,
    PlantedValueError,
    Planting,
)
from tests.emit_frames import Looking, traceback_frames, walked, watching
from tests.fakes import resolver_of
from tests.memory_sites import real_frames_of, slots_of
from tests.recursion_limit import collector_paused
from tests.refusal_frames import (
    COOKIE_NAME,
    COOKIE_VALUE,
    KEY_SET,
    SECRET,
    SIGNER,
    TOKEN,
    Store,
    jwt_verifier,
    request,
    stored_session,
)
from tests.stores import TOKEN as STORED_TOKEN
from tests.stores import USER_ID as STORED_USER_ID
from tests.stores import RecordingRedis, StoreFixture, stored
from tests.tokens import claims
from tests.transports import ScriptedTransport, json_reply

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"

ERRORS: dict[str, Callable[[], BaseException]] = {
    "MemoryError": MemoryError,
    "ValueError": lambda: ValueError("the constructor refused a value"),
    "no Exception": Interrupted,
}
WEAK_ERRORS: dict[str, Callable[[], BaseException]] = {
    "MemoryError": PlantedMemoryError,
    "ValueError": lambda: PlantedValueError("the constructor refused a value"),
    "no Exception": Interrupted,
}


def plant(monkeypatch: pytest.MonkeyPatch, site: str, planting: Planting) -> None:
    where = SITES[site]
    monkeypatch.setattr(where.module, where.name, planting.stand_in())


def unchained(error: BaseException) -> tuple[object, object]:
    return error.__cause__, error.__context__


# ---------------------------------------------------------------- on a request


@dataclass
class Deployed:
    """One verifier on a request that reaches a site, and what its frames may hold by design."""

    verifier: Any
    connection: HTTPConnection
    owner: str
    method: str
    credential: str
    ignore: list[object] = field(default_factory=list[object])


def cookie_mode(method: str) -> Deployed:
    store = Store(session=stored_session())
    verifier = CookieVerifier(secret=SECRET, store=store, csrf=DISABLED, secure_cookies=False)
    connection = request(cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])
    return Deployed(verifier, connection, "CookieVerifier", method, TOKEN, [store])


def remote_mode(method: str) -> Deployed:
    transport = ScriptedTransport(json_reply(remote_fixtures.document()))
    verifier = remote_fixtures.verifier(transport, secret=remote_fixtures.SECRET)
    connection = remote_fixtures.with_cookie()
    return Deployed(
        verifier, connection, "RemoteVerifier", method, remote_fixtures.TOKEN, [transport]
    )


def bearer_mode(method: str) -> Deployed:
    issued = int((datetime.now(timezone.utc) - timedelta(minutes=1)).timestamp())
    token = SIGNER.sign(claims(issued_at=issued))
    verifier = jwt_verifier(json_reply(KEY_SET))
    connection = request(authorization=f"Bearer {token}")
    return Deployed(verifier, connection, "JwtVerifier", method, token)


REQUEST_ROWS: dict[str, tuple[str, Callable[[str], Deployed], str]] = {
    "S1 in cookie mode": ("S1", cookie_mode, "verify"),
    "S1 in remote mode": ("S1", remote_mode, "verify"),
    "S2": ("S2", cookie_mode, "extract"),
    "S3": ("S3", remote_mode, "extract"),
    "S6 in remote mode": ("S6", remote_mode, "verify"),
    "S7 in remote mode": ("S7", remote_mode, "verify"),
    "S8": ("S8", cookie_mode, "verify"),
    "S9": ("S9", remote_mode, "verify"),
    "S10": ("S10", bearer_mode, "verify"),
}


async def outcome(verifier: Any, connection: HTTPConnection) -> BaseException:
    """What leaves the resolver FastAPI awaits: a refusal, or an error the dispatcher passed."""
    resolve = resolver_of(BetterAuth(verifiers=[verifier]).current_session(user_model=User))
    try:
        await resolve(connection)
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    raise AssertionError("the request was let in")


@pytest.mark.anyio
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("row", list(REQUEST_ROWS))
async def test_a_failure_logged_on_a_request_carries_no_constructor_frame(
    row: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, mode, method = REQUEST_ROWS[row]
    planting = Planting(ERRORS[error])
    plant(monkeypatch, site, planting)
    deployed = mode(method)

    with watching(
        [HELD, deployed.credential], ignore=deployed.ignore, ignore_types=(HTTPConnection,)
    ) as emitted:
        left = await outcome(deployed.verifier, deployed.connection)

    raised = planting.only
    assert unchained(raised) == (None, None)
    if isinstance(raised, Exception):
        name = f"{deployed.owner}.{deployed.method}"
        assert type(left) is InvalidCredential
        assert getattr(left, "reason", None) == f"{type(raised).__name__} escaped {name}"
        assert [(seen.message, seen.level) for seen in emitted] == [
            (f"{name} raised", logging.ERROR)
        ]
        assert emitted[0].logged is raised
        assert emitted[0].held == ()
        assert emitted[0].again().held == ()
    else:
        assert left is raised
        assert emitted == []
        looking = Looking((HELD, deployed.credential), (*deployed.ignore, deployed.connection))
        assert walked(left, looking).held == ()


# ---------------------------------------------------------------- the user model stays outside


class Refuses(User):
    """A user model whose own validator breaks: the application's error, with its own frames."""

    @field_validator("id")
    @classmethod
    def breaks(cls, value: str) -> str:
        raise RuntimeError("the application's validator broke")


@pytest.mark.anyio
@pytest.mark.parametrize("row", ["S8", "S9", "S10"])
async def test_a_user_models_own_failure_keeps_its_frames_on_the_logged_traceback(
    row: str,
) -> None:
    """`parse_user` runs before the guarded construction, so a user model's validator fails
    exactly as it did: its frame is still on the logged traceback, as an operator needs it."""
    _, mode, method = REQUEST_ROWS[row]
    deployed = mode(method)
    resolve = resolver_of(
        BetterAuth(verifiers=[deployed.verifier]).current_session(user_model=Refuses)
    )

    with watching([deployed.credential]) as emitted, pytest.raises(InvalidCredential):
        await resolve(deployed.connection)

    assert [seen.message for seen in emitted] == [f"{deployed.owner}.verify raised"]
    logged = emitted[0].logged
    assert type(logged) is RuntimeError
    assert "breaks" in [frame.f_code.co_name for frame in traceback_frames(logged)]


@pytest.mark.anyio
async def test_the_bearer_expiry_checks_own_failure_keeps_its_frames_on_the_logged_traceback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`_expiry` runs before the guarded construction, as `parse_user` does: a failure in it is
    not the constructor's, and fails exactly as it did, its frame on the logged traceback."""

    def expiry_check_breaks(claims: object) -> datetime:
        raise RuntimeError("the expiry check broke")

    monkeypatch.setattr(SITES["S10"].module, "_expiry", expiry_check_breaks)
    deployed = bearer_mode("verify")
    resolve = resolver_of(
        BetterAuth(verifiers=[deployed.verifier]).current_session(user_model=User)
    )

    with watching([deployed.credential]) as emitted, pytest.raises(InvalidCredential):
        await resolve(deployed.connection)

    assert [seen.message for seen in emitted] == ["JwtVerifier.verify raised"]
    logged = emitted[0].logged
    assert type(logged) is RuntimeError
    assert "expiry_check_breaks" in [frame.f_code.co_name for frame in traceback_frames(logged)]


# ---------------------------------------------------------------- a direct call


def direct_outcome(planting: Planting, left: BaseException) -> None:
    raised = planting.only
    assert left is raised
    assert unchained(left) == (None, None)
    assert walked(left, Looking((HELD,))).held == ()


async def left_by(call: Callable[[], Awaitable[object]]) -> BaseException:
    try:
        await call()
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    raise AssertionError("the call returned")


SQL_ROWS: dict[str, tuple[str, str]] = {
    "S4, fetch_session_by_token": ("S4", "session"),
    "S5, fetch_session_by_token": ("S5", "session"),
    "S5, fetch_user_by_id": ("S5", "user"),
}


class TestTheSqlStores:
    @pytest.fixture
    def anyio_backend(self) -> str:
        """aiosqlite is an asyncio driver; there is no trio leg of these rows to run."""
        return "asyncio"

    @pytest.fixture(params=["async", "sync"])
    async def store(
        self, request: pytest.FixtureRequest, tmp_path: pathlib.Path
    ) -> AsyncIterator[SqlAlchemySessionStore | SyncStoreAdapter]:
        build = StoreFixture(tmp_path, str(request.param))
        store, _ = build()
        yield store
        await build.aclose()

    @pytest.mark.anyio
    @pytest.mark.parametrize("error", list(ERRORS))
    @pytest.mark.parametrize("row", list(SQL_ROWS))
    async def test_the_error_that_leaves_is_the_constructors_own_without_its_frames(
        self,
        store: SqlAlchemySessionStore | SyncStoreAdapter,
        row: str,
        error: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        site, lookup = SQL_ROWS[row]
        planting = Planting(ERRORS[error])
        plant(monkeypatch, site, planting)

        with watching([HELD, STORED_TOKEN]) as emitted:
            if lookup == "session":
                left = await left_by(lambda: store.fetch_session_by_token(STORED_TOKEN))
            else:
                left = await left_by(lambda: store.fetch_user_by_id(STORED_USER_ID))

        direct_outcome(planting, left)
        assert walked(left, Looking((STORED_TOKEN,))).held_in_library == ()
        assert emitted == []


def redis_store() -> tuple[RedisSessionStore, RecordingRedis]:
    client = RecordingRedis({STORED_TOKEN: stored()})
    return RedisSessionStore(client=client), client


def unprobed() -> tuple[RemoteVerifier, ScriptedTransport]:
    """Upstream answering a bare request with a live document: the dead jar the probe reads."""
    transport = ScriptedTransport(json_reply(remote_fixtures.document()))
    verifier = RemoteVerifier(
        base_url=remote_fixtures.ORIGIN, transport=transport, csrf=DISABLED, secure_cookies=False
    )
    return verifier, transport


@pytest.mark.anyio
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("site", ["S6", "S7"])
async def test_a_redis_lookup_leaves_the_constructors_error_without_its_frames(
    site: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    planting = Planting(ERRORS[error])
    plant(monkeypatch, site, planting)
    store, client = redis_store()

    with watching([HELD, STORED_TOKEN], ignore=[client]) as emitted:
        left = await left_by(lambda: store.fetch_session_by_token(STORED_TOKEN))

    direct_outcome(planting, left)
    assert walked(left, Looking((STORED_TOKEN,), (client,))).held_in_library == ()
    assert emitted == []


@pytest.mark.anyio
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("call", ["prepare", "probe", "startup"])
@pytest.mark.parametrize("site", ["S6", "S7"])
async def test_the_boot_probe_leaves_the_constructors_error_without_its_frames(
    site: str, call: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    planting = Planting(ERRORS[error])
    plant(monkeypatch, site, planting)
    verifier, transport = unprobed()
    owner: object = BetterAuth(verifiers=[verifier]) if call == "startup" else verifier

    with watching([HELD, remote_fixtures.TOKEN], ignore=[transport]) as emitted:
        left = await left_by(getattr(owner, call))

    direct_outcome(planting, left)
    looking = Looking((remote_fixtures.TOKEN,), (transport,))
    assert walked(left, looking).held_in_library == ()
    assert emitted == []


# ---------------------------------------------------------------- the frames are freed


@pytest.mark.parametrize("error", list(WEAK_ERRORS))
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_the_constructors_frame_dies_with_the_traceback_and_no_cycle_keeps_the_error(
    site: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the collector paused, so only reference counts free anything: the stand-in's frame
    is gone while the error is still held, and the error dies when it is dropped. The second
    is the site's `failure = None`: without it the error's traceback holds the site's frame,
    and the frame holds the error."""
    planting = Planting(WEAK_ERRORS[error], weak=True)
    plant(monkeypatch, site, planting)
    frame_alive = True

    with collector_paused():
        try:
            SITE_CALLS[site]()
        except BaseException:  # noqa: BLE001 - every kind the stand-in raises is the row's
            frame_alive = planting.kept[0]() is not None
        assert len(planting.raised_weakly) == 1, "the site was not reached"
        assert not frame_alive, "the constructor's frame outlived its traceback"
        assert planting.raised_weakly[0]() is None, "a cycle keeps the error alive"


# ---------------------------------------------------------------- the chain is cut


CHAINS = ("cause", "context", "context, suppressed")


def carrying(error: BaseException, chain: str) -> BaseException:
    """`error` with a cause, or a context shown, or a context hidden. Made and linked here, never
    raised, so no traceback of the earlier failure holds the stand-in's frame."""
    earlier = PlantedValueError("an earlier failure")
    if chain == "cause":
        error.__cause__ = earlier  # also hides the context, as `raise ... from` does
        return error
    error.__context__ = earlier
    error.__suppress_context__ = chain == "context, suppressed"
    return error


def left_by_call(call: Callable[[], object]) -> BaseException:
    """What a site raises, with no handler of the test's own active while it does."""
    try:
        call()
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    raise AssertionError("the call returned")


@pytest.mark.parametrize("chain", CHAINS)
@pytest.mark.parametrize("error", list(ERRORS))
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_the_error_that_leaves_a_site_has_its_cause_and_context_cut(
    site: str, error: str, chain: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same object leaves, with no cause, no context and its suppress flag false, whatever
    chain it was raised with: a site that raised it `from None` would leave a context in place."""
    planted = carrying(ERRORS[error](), chain)
    planting = Planting(lambda: planted)
    plant(monkeypatch, site, planting)

    left = left_by_call(SITE_CALLS[site])

    assert planting.only is planted
    assert left is planted
    assert slots_of(left)[1:] == (None, None, False)


# ---------------------------------------------------------------- a class that takes over the write

STAND_IN_FRAME = "constructor_sites.py:__init__"
"""The stand-in constructor's frame, as `real_frames_of` names it."""


@pytest.mark.parametrize("error", list(TAKING_OVER_THE_TRACEBACK))
@pytest.mark.parametrize("site", list(SITE_CALLS))
def test_an_error_whose_class_takes_over_its_traceback_leaves_without_the_constructors_frame(
    site: str, error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The traceback is cleared through `BaseException` itself, so the class can neither keep
    the constructor's frame on it by dropping the write nor replace the error by refusing it."""
    planting = Planting(TAKING_OVER_THE_TRACEBACK[error])
    plant(monkeypatch, site, planting)

    left = left_by_call(SITE_CALLS[site])

    assert left is planting.only, f"{type(left).__name__} left, not the constructor's error"
    assert STAND_IN_FRAME not in real_frames_of(left)


class RefusingMemoryError(MemoryError):
    """A `MemoryError` whose `__setattr__` refuses every write with an `AttributeError`."""

    def __setattr__(self, attribute: str, value: object) -> None:
        raise AttributeError(attribute)


@pytest.mark.parametrize(
    ("site", "entry"), [("S2", "cookie_verifier.py:extract"), ("S3", "remote_verifier.py:extract")]
)
def test_extract_lets_a_memory_error_that_refuses_writes_leave_as_itself(
    site: str, entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    planting = Planting(RefusingMemoryError)
    plant(monkeypatch, site, planting)

    left = left_by_call(SITE_CALLS[site])

    assert left is planting.only, f"{type(left).__name__} left, not the constructor's error"
    assert real_frames_of(left)[-1] == entry


# ---------------------------------------------------------------- the tripwire


@dataclass(frozen=True)
class Construction:
    file: str
    function: str
    built: str
    line: int
    problem: str | None
    """What is missing around the construction, or `None` when it is guarded as it must be."""


Parents = dict[ast.AST, ast.AST]
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def constructions(tree: ast.Module, file: str) -> Iterator[Construction]:
    """Every call that builds one of `BUILT`, with the function it is in and what its guard lacks,
    or, when the guard is whole, what is wrong with how the file binds `BaseException`."""
    parents: Parents = {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }
    calls = sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.Call)),
        key=lambda node: (node.lineno, node.col_offset),
    )
    binding = _binding_problem(tree)
    for call in calls:
        name = _called(call)
        if name in BUILT:
            problem = _problem(call, parents) or binding
            yield Construction(file, _function_of(call, parents), name, call.lineno, problem)


def _called(call: ast.Call) -> str | None:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else None


def _function_of(node: ast.AST, parents: Parents) -> str:
    current = parents.get(node)
    while current is not None:
        if isinstance(current, FUNCTIONS):
            return current.name
        current = parents.get(current)
    return "<module>"


def _guard_of(call: ast.Call, parents: Parents) -> ast.Try | None:
    """The innermost `try` whose body holds the call, within its own function; a call in a
    handler, an `else` or a `finally` is in no guard."""
    child: ast.AST = call
    current = parents.get(child)
    while current is not None and not isinstance(current, FUNCTIONS):
        if isinstance(current, ast.Try):
            return current if child in current.body else None
        child, current = current, parents.get(current)
    return None


def _problem(call: ast.Call, parents: Parents) -> str | None:
    guard = _guard_of(call, parents)
    if guard is None:
        return "it is not in the body of a try"
    name = _kept_name(guard)
    if name is None:
        return "no handler of its try is `except BaseException as exc` that keeps `exc` in a name"
    if not _cut_then_raised(guard, name, parents):
        return f"the four `{BUILTIN}` calls on `{name}` and `raise {name}` do not follow its try"
    if not _reset_in_finally(guard, name, parents):
        return f"no finally around it sets `{name} = None`"
    return None


def _kept(guard: ast.Try) -> ast.Assign | None:
    """`failure = exc`, in a handler of the guard that is `except BaseException as exc:`."""
    for handler in guard.handlers:
        if not (isinstance(handler.type, ast.Name) and handler.type.id == "BaseException"):
            continue
        for statement in handler.body:
            if (
                handler.name is not None
                and isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and isinstance(statement.value, ast.Name)
                and statement.value.id == handler.name
            ):
                return statement
    return None


def _kept_name(guard: ast.Try) -> str | None:
    """`failure`, for `except BaseException as exc:` whose body is `failure = exc`."""
    kept = _kept(guard)
    return None if kept is None else cast("ast.Name", kept.targets[0]).id


def _following(node: ast.AST, parents: Parents) -> list[ast.stmt]:
    """The statements after `node` in the list that holds it."""
    for _, value in ast.iter_fields(parents[node]):
        if not isinstance(value, list):
            continue
        for index, item in enumerate(cast("list[ast.stmt]", value)):
            if item is node:
                return cast("list[ast.stmt]", value)[index + 1 :]
    return []


def _is_none(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


CUT_CALLS = (
    "BaseException.with_traceback({name}, None)",
    'BaseException.__dict__["__cause__"].__set__({name}, None)',
    'BaseException.__dict__["__context__"].__set__({name}, None)',
    'BaseException.__dict__["__suppress_context__"].__set__({name}, False)',
)
"""The four statements a guarded site makes on the name it kept the error in, in this order: the
traceback cleared, the cause and the context cut, and the flag the cause's setter sets made false
again."""

BUILTIN = "BaseException"


def is_cut_call(statement: ast.stmt, index: int, name: str) -> bool:
    """Whether `statement` is the `index`th of `CUT_CALLS` on `name`, as a tree: quoting, spacing
    and comments aside, nothing differs."""
    expected = ast.parse(CUT_CALLS[index].format(name=name)).body[0]
    return ast.dump(statement) == ast.dump(expected)


def _cut_then_raised(guard: ast.Try, name: str, parents: Parents) -> bool:
    following = _following(guard, parents)[: len(CUT_CALLS) + 1]
    if len(following) <= len(CUT_CALLS):
        return False
    *cuts, reraise = following
    return (
        all(is_cut_call(cut, index, name) for index, cut in enumerate(cuts))
        and isinstance(reraise, ast.Raise)
        and isinstance(reraise.exc, ast.Name)
        and reraise.exc.id == name
        and reraise.cause is None
    )


def _bound_name(alias: ast.alias, node: ast.Import | ast.ImportFrom) -> str:
    """The name an import binds: its `as` name, or for `import a.b` the first part, `a`."""
    if alias.asname is not None:
        return alias.asname
    return alias.name.split(".", 1)[0] if isinstance(node, ast.Import) else alias.name


def _binds(node: ast.AST, name: str) -> list[ast.AST]:
    """What in `node` itself binds `name`: a definition, a target, a parameter, a handler, an
    import's alias, or a pattern's capture."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node] if node.name == name else []
    if isinstance(node, ast.Name):
        return [node] if node.id == name and not isinstance(node.ctx, ast.Load) else []
    if isinstance(node, ast.arg):
        return [node] if node.arg == name else []
    if isinstance(node, ast.ExceptHandler):
        return [node] if node.name == name else []
    if isinstance(node, (ast.MatchAs, ast.MatchStar)):
        return [node] if node.name == name else []
    if isinstance(node, ast.MatchMapping):
        return [node] if node.rest == name else []
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [alias for alias in node.names if _bound_name(alias, node) == name]
    if type(node).__name__ in TYPE_PARAMETERS:
        return [node] if getattr(node, "name", None) == name else []
    return []


TYPE_PARAMETERS = frozenset({"TypeVar", "ParamSpec", "TypeVarTuple"})
"""The nodes of a type parameter list (Python 3.12 on), each of which binds its `name`."""

BINDING = f"the file must bind `{BUILTIN}` nowhere and have no star import"


def _star_imports(tree: ast.Module) -> list[ast.ImportFrom]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
    ]


def _binding_problem(tree: ast.Module) -> str | None:
    """`None` when nothing in the file binds `BaseException`, at module level or in any function,
    and it has no star import; otherwise what is wrong."""
    bindings = [found for node in ast.walk(tree) for found in _binds(node, BUILTIN)]
    stars = _star_imports(tree)
    if not bindings and not stars:
        return None
    return f"{BINDING}: it binds it {len(bindings)} times and has {len(stars)} star imports"


def _sets_none(statement: ast.stmt, name: str) -> bool:
    """`name = None`, alone or among the targets of `a = b = None`."""
    return (
        isinstance(statement, ast.Assign)
        and _is_none(statement.value)
        and any(isinstance(target, ast.Name) and target.id == name for target in statement.targets)
    )


def _reset_in_finally(guard: ast.Try, name: str, parents: Parents) -> bool:
    child: ast.AST = guard
    current = parents.get(child)
    while current is not None and not isinstance(current, FUNCTIONS):
        if (
            isinstance(current, ast.Try)
            and any(child is item for item in current.body)
            and any(_sets_none(statement, name) for statement in current.finalbody)
        ):
            return True
        child, current = current, parents.get(current)
    return False


@dataclass(frozen=True)
class Guard:
    """One site's guard, as the tripwire finds it in the source of the site's file."""

    first_line: int
    """The line the function's code object starts on: its first decorator, or its `def`."""
    kept: ast.Assign
    """The handler's `failure = exc`."""
    name: str
    """The name the handler keeps the error in."""
    following: tuple[ast.stmt, ...]
    """The statements after the try, in the list that holds it."""
    statements: tuple[ast.stmt, ...]
    """Every statement in the function, wherever it is."""


def guard_in(source: str, function: str, built: str) -> Guard:
    """The guard around the one call in `function` that builds `built`."""
    tree = ast.parse(source)
    parents: Parents = {
        child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
    }
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        if _called(call) != built or _function_of(call, parents) != function:
            continue
        guard = _guard_of(call, parents)
        assert guard is not None, f"{function} builds {built} outside a try"
        kept = _kept(guard)
        assert kept is not None, f"no handler around {built} in {function} keeps the error"
        owner: ast.AST | None = parents.get(guard)
        while owner is not None and not isinstance(owner, FUNCTIONS):
            owner = parents.get(owner)
        assert isinstance(owner, FUNCTIONS)
        return Guard(
            first_line=min([owner.lineno, *(each.lineno for each in owner.decorator_list)]),
            kept=kept,
            name=cast("ast.Name", kept.targets[0]).id,
            following=tuple(_following(guard, parents)),
            statements=tuple(node for node in ast.walk(owner) if isinstance(node, ast.stmt)),
        )
    raise AssertionError(f"{function} builds no {built}")


def aliased_imports(tree: ast.Module, file: str) -> Iterator[str]:
    """Each import that binds a name in `BUILT` under another name: the tripwire reads the name a
    call is made by, so an alias would hide the place that builds it."""
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for alias in node.names:
            imported = alias.name.rsplit(".", 1)[-1]
            if imported in BUILT and alias.asname not in (None, imported):
                yield f"{file}:{node.lineno} imports {imported} as {alias.asname}"


def parsed_src() -> Iterator[tuple[str, ast.Module]]:
    for path in sorted(SRC.rglob("*.py")):
        yield path.name, ast.parse(path.read_text(encoding="utf-8"))


def src_constructions() -> list[Construction]:
    return [found for file, tree in parsed_src() for found in constructions(tree, file)]


GUIDE = (
    "guard it as `parse_signed_value` does: a try whose handler is `except BaseException as exc:"
    " failure = exc`, then straight after that try the four calls "
    + ", ".join(f"`{call.format(name='failure')}`" for call in CUT_CALLS)
    + ", in that order, and `raise failure`, inside a finally that sets `failure = None`, in a"
    " file that binds `BaseException` nowhere and has no star import; then add it to `PLACES`"
    " in tests/constructor_sites.py"
)
ALIAS_GUIDE = "import it under its own name so the tripwire can see where it is built"


def test_every_place_src_builds_these_classes_is_a_guarded_site() -> None:
    found = src_constructions()
    sites = {(each.file, each.function, each.built) for each in found}

    new = sorted(sites - GUARDED)
    assert not new, "\n".join(
        f"a new place builds {built} ({file}:{function}): {GUIDE}" for file, function, built in new
    )
    gone = sorted(GUARDED - sites)
    assert not gone, f"GUARDED names sites src/ no longer has: {gone}"
    unguarded = sorted(
        f"{each.file}:{each.line} builds {each.built}, and {each.problem}"
        for each in found
        if each.problem is not None
    )
    assert not unguarded, "\n".join([*unguarded, GUIDE])


def test_no_module_imports_a_built_class_under_another_name() -> None:
    aliased = [found for file, tree in parsed_src() for found in aliased_imports(tree, file)]

    assert not aliased, "\n".join([*aliased, ALIAS_GUIDE])


CALLS = [f"        {call.format(name='failure')}\n" for call in CUT_CALLS]
CUT_BLOCK = "".join(CALLS)

GUARDED_SOURCE = (
    "def guarded(token):\n"
    "    failure = None\n"
    "    try:\n"
    "        try:\n"
    "            return StoredSession(token=token)\n"
    "        except BaseException as exc:\n"
    "            failure = exc\n"
    "        # a comment between the statements changes nothing\n"
    f"{CUT_BLOCK}"
    "        raise failure\n"
    "    finally:\n"
    "        token = ''\n"
    "        failure = None\n"
)


def planted_problems(source: str) -> list[str | None]:
    return [each.problem for each in constructions(ast.parse(source), "planted.py")]


def test_the_tripwire_sees_a_new_site_and_an_unguarded_one() -> None:
    """The instrument, both directions: a planted construction is found, named and judged."""
    source = (
        GUARDED_SOURCE + "def bare(token):\n"
        "    return models.Session(raw=token)\n"
        "def other(token):\n"
        "    return Unrelated(token)\n"
    )

    found = list(constructions(ast.parse(source), "planted.py"))

    assert [(each.function, each.built, each.problem is None) for each in found] == [
        ("guarded", "StoredSession", True),
        ("bare", "Session", False),
    ]


def in_place_of_the_cut(*statements: str) -> str:
    return GUARDED_SOURCE.replace(CUT_BLOCK, "".join(f"        {each}\n" for each in statements))


def calls(*indices: int, name: str = "failure") -> list[str]:
    return [CUT_CALLS[index].format(name=name) for index in indices]


NOT_FOLLOWED = "do not follow its try"
IN_THE_HANDLER = "".join(f"    {line}" for line in CALLS)


@pytest.mark.parametrize(
    ("what", "broken", "expected"),
    [
        *(
            (
                f"the call {CUT_CALLS[index]} missing",
                GUARDED_SOURCE.replace(CALLS[index], ""),
                NOT_FOLLOWED,
            )
            for index in range(len(CUT_CALLS))
        ),
        ("none of the four", GUARDED_SOURCE.replace(CUT_BLOCK, ""), NOT_FOLLOWED),
        (
            "the flag written before the cause",
            in_place_of_the_cut(*calls(0, 3, 1, 2)),
            NOT_FOLLOWED,
        ),
        (
            "frameless in place of the four",
            in_place_of_the_cut("frameless(failure)"),
            NOT_FOLLOWED,
        ),
        (
            "a statement between two of the four",
            in_place_of_the_cut(*calls(0, 1), "pass", *calls(2, 3)),
            NOT_FOLLOWED,
        ),
        (
            "the four inside the handler",
            GUARDED_SOURCE.replace(CUT_BLOCK, "").replace(
                "            failure = exc\n", f"            failure = exc\n{IN_THE_HANDLER}"
            ),
            NOT_FOLLOWED,
        ),
        (
            "one of the four on another name",
            in_place_of_the_cut(*calls(0, 1), *calls(2, name="exc"), *calls(3)),
            NOT_FOLLOWED,
        ),
        (
            "the links assigned in place of the calls",
            in_place_of_the_cut(
                "failure.__traceback__ = None",
                "failure.__cause__ = None",
                "failure.__context__ = None",
                "failure.__suppress_context__ = False",
            ),
            NOT_FOLLOWED,
        ),
        (
            "the four after the raise",
            GUARDED_SOURCE.replace(CUT_BLOCK, "").replace(
                "        raise failure\n", f"        raise failure\n{CUT_BLOCK}"
            ),
            NOT_FOLLOWED,
        ),
        (
            "BaseException rebound at module level",
            GUARDED_SOURCE + "BaseException = Exception\n",
            BINDING,
        ),
        (
            "BaseException rebound inside the function",
            GUARDED_SOURCE.replace(
                "def guarded(token):\n", "def guarded(token):\n    BaseException = Exception\n"
            ),
            BINDING,
        ),
        (
            "BaseException a parameter of the function",
            GUARDED_SOURCE.replace(
                "def guarded(token):\n", "def guarded(token, BaseException=Exception):\n"
            ),
            BINDING,
        ),
        (
            "another name imported as BaseException",
            "from .errors import Refused as BaseException\n" + GUARDED_SOURCE,
            BINDING,
        ),
        (
            "a class named BaseException",
            GUARDED_SOURCE + "class BaseException(Exception):\n    pass\n",
            BINDING,
        ),
        ("a star import", "from .errors import *\n" + GUARDED_SOURCE, BINDING),
        (
            "no reset",
            GUARDED_SOURCE.replace("        failure = None\n", "        pass\n"),
            "no finally around it sets `failure = None`",
        ),
        (
            "no raise",
            GUARDED_SOURCE.replace("        raise failure\n", "        pass\n"),
            NOT_FOLLOWED,
        ),
        (
            "raised from None",
            GUARDED_SOURCE.replace("raise failure", "raise failure from None"),
            NOT_FOLLOWED,
        ),
        (
            "a handler for Exception only",
            GUARDED_SOURCE.replace("except BaseException", "except Exception"),
            "no handler of its try",
        ),
        (
            "a handler that keeps nothing",
            GUARDED_SOURCE.replace("            failure = exc\n", "            pass\n"),
            "no handler of its try",
        ),
    ],
)
def test_the_tripwire_judges_the_whole_shape_of_a_guard(
    what: str, broken: str, expected: str
) -> None:
    assert planted_problems(GUARDED_SOURCE) == [None]

    (problem,) = planted_problems(broken)

    assert problem is not None and expected in problem, what


def test_the_tripwire_sees_an_aliased_import() -> None:
    source = (
        "from .records import StoredSession as Rec\n"
        "import package.records.StoredUser as Stored\n"
        "from .records import StoredSession\n"
        "from .records import StoredUser as StoredUser\n"
        "from .other import Unrelated as Other\n"
    )

    assert list(aliased_imports(ast.parse(source), "planted.py")) == [
        "planted.py:1 imports StoredSession as Rec",
        "planted.py:2 imports StoredUser as Stored",
    ]
