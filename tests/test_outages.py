"""`BetterAuth.outages()` through a bridge: what is asked, what counts, and what changes nothing.

Every way into a verifier is driven through a real application: the four dependencies, a WebSocket
and a bridge from `from_env`. That there is no other way in is held by a search of the source.
"""

from __future__ import annotations

import ast
import copy
import pathlib
import pickle
import threading
from collections.abc import Callable
from typing import Any, NoReturn, cast

import anyio
import pytest
from exceptiongroup import ExceptionGroup
from fastapi import Depends, WebSocket
from starlette.requests import HTTPConnection
from starlette.websockets import WebSocketDisconnect

from fastapi_better_auth import (
    AmbiguousCredentials,
    AuthServiceUnavailable,
    BetterAuth,
    ConfigurationError,
    CsrfFailure,
    InvalidCredential,
    JwtVerifier,
    Session,
    SessionExpired,
    SessionRevoked,
    User,
)
from fastapi_better_auth._internal import core, outages
from fastapi_better_auth._internal.unavailable import AuthServiceUnavailable503
from tests.fakes import (
    NullVerifier,
    SyncVerifyVerifier,
    TestClient,
    WrongModelVerifier,
    client,
    websocket,
)
from tests.fakes import connection as request_with
from tests.outage_support import (
    CREDENTIAL,
    HEADER,
    REASON,
    Answering,
    Asked,
    entry,
    unavailable,
    wind_outage_clocks,
)
from tests.tokens import Clock, claims, ed25519_signer
from tests.transports import ScriptedTransport
from tests.unavailable_support import GATED_PATHS, gated_app

OPT_IN: dict[str, Any] = {"unavailable_status": 503, "unavailable_retry_after": 7}
OTHER = "x-other"


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return wind_outage_clocks(monkeypatch)


def down() -> Answering:
    verifier = Answering()
    verifier.error = unavailable
    return verifier


# ---------------------------------------------------------------- asking


@pytest.mark.anyio
async def test_a_bridge_that_was_never_asked_lists_nothing(clock: Clock) -> None:
    asked = Asked(clock, down())

    assert asked.listed == ()
    assert asked.at(10_000).listed == ()


@pytest.mark.anyio
async def test_an_entry_is_told_as_often_as_it_is_asked_for_until_a_session(clock: Clock) -> None:
    """Asking takes nothing away: an alert that could not be sent is there the next time."""
    verifier = down()
    asked = Asked(clock, verifier)

    await asked.down_for(0, 15)
    assert asked.listed == ()
    await asked.down_for(30)
    assert asked.listed == asked.listed == (entry(0, 30, 3),)
    assert asked.at(500).listed == (entry(0, 30, 3),)
    await asked.down_for(500)
    assert asked.listed == (entry(0, 500, 4),)

    verifier.error = None
    assert await asked.at(501).ask() is None
    assert asked.listed == ()


@pytest.mark.anyio
async def test_a_new_process_starts_with_nothing(clock: Clock) -> None:
    """A worker replaced during an outage, or as it ends, is right as soon as it is asked."""
    verifier = down()
    await Asked(clock, verifier).down_for(0, 15, 30)
    replacement = Asked(clock, verifier)

    assert replacement.listed == ()
    await replacement.down_for(31, 46, 61)
    assert replacement.listed == (entry(31, 61, 3),)


@pytest.mark.anyio
async def test_two_bridges_over_one_verifier_each_keep_their_own(clock: Clock) -> None:
    verifier = down()
    first, second = Asked(clock, verifier), Asked(clock, verifier)

    await first.down_for(0, 15, 30)

    assert first.listed == (entry(0, 30, 3),)
    assert second.listed == ()


@pytest.mark.anyio
async def test_an_entry_names_the_verifier_as_it_was_at_construction(clock: Clock) -> None:
    """No code of a verifier runs when an entry is asked for, a property's included."""
    verifier = down()
    asked = Asked(clock, verifier)
    verifier.credential_source = "header:x-renamed"

    await asked.down_for(0, 15, 30)

    assert asked.listed == (entry(0, 30, 3),)


class Standing:
    """Stands for a `str` and is none, as a transparent proxy does."""

    def __init__(self, text: str) -> None:
        self.text = text

    @property
    def __class__(self) -> type:  # pyright: ignore[reportIncompatibleMethodOverride]
        return str

    def __getattr__(self, name: str) -> Any:
        return getattr(self.text, name)

    def __str__(self) -> str:
        return self.text


@pytest.mark.anyio
async def test_a_name_that_only_stands_for_text_is_listed_as_text(clock: Clock) -> None:
    verifier = down()
    verifier.credential_source = cast("str", Standing(verifier.credential_source))
    asked = Asked(clock, verifier)

    await asked.down_for(0, 15, 30)

    (listed,) = asked.listed
    assert type(listed.credential_source) is str
    assert listed == entry(0, 30, 3)


def through_pickle(auth: BetterAuth) -> BetterAuth:
    return pickle.loads(pickle.dumps(auth))


@pytest.mark.anyio
@pytest.mark.parametrize("copied", [copy.deepcopy, through_pickle], ids=["deepcopy", "pickle"])
async def test_a_deep_copy_of_a_bridge_counts_for_itself(
    clock: Clock, copied: Callable[[BetterAuth], BetterAuth]
) -> None:
    """Copied before either is asked: a bridge that was asked holds its dependencies, and functions
    cannot be pickled. A shallow copy shares the count, as it shares the verifiers."""
    auth = BetterAuth(verifiers=[down()])
    copy_of_it = Asked.over(clock, copied(auth))
    original = Asked.over(clock, auth)

    await original.down_for(0, 15, 30)

    assert copy_of_it.listed == ()
    await copy_of_it.down_for(40, 55, 70)
    assert copy_of_it.listed == (entry(40, 70, 3),)
    assert original.listed == (entry(0, 30, 3),)


@pytest.mark.anyio
async def test_one_of_two_verifiers_is_down(clock: Clock) -> None:
    """The sessions of the one say nothing about the other, and entries keep the declared order."""
    well, ill = Answering(OTHER), down()
    asked = Asked(clock, well, ill)
    through_well = request_with(x_other=CREDENTIAL)

    for moment in (0, 15, 30):
        await asked.down_for(moment)
        assert await asked.ask(through_well) is None
    assert asked.listed == (entry(0, 30, 3),)

    well.error = unavailable
    await asked.down_for(40, 55, 70, request=through_well)
    assert asked.listed == (entry(40, 70, 3, f"header:{OTHER}"), entry(0, 30, 3))

    ill.error = None
    assert await asked.ask() is None
    assert asked.listed == (entry(40, 70, 3, f"header:{OTHER}"),)


# ---------------------------------------------------------------- what one after another means


async def ask_together(asked: Asked, verifier: Answering, requests: int) -> None:
    """`requests` lookups that are all inside `verify` before the first of them is answered."""
    verifier.gate, verifier.inside = anyio.Event(), 0
    async with anyio.create_task_group() as group:
        for _ in range(requests):
            group.start_soon(asked.ask)
        while verifier.inside < requests:
            await anyio.lowlevel.checkpoint()
        verifier.gate.set()
    verifier.gate = None


@pytest.mark.anyio
async def test_lookups_that_fail_together_count_once(clock: Clock) -> None:
    verifier = down()
    asked = Asked(clock, verifier)

    for moment in (0, 15):
        await ask_together(asked.at(moment), verifier, 50)
    assert asked.at(30).listed == ()
    await ask_together(asked, verifier, 50)

    assert asked.listed == (entry(0, 30, 3),)


@pytest.mark.anyio
async def test_a_lookup_from_before_the_last_session_says_nothing_after_it(clock: Clock) -> None:
    verifier = down()
    asked = Asked(clock, verifier)
    held = verifier.gate = anyio.Event()

    async with anyio.create_task_group() as group:
        for _ in range(3):
            group.start_soon(asked.ask)
        while verifier.inside < 3:
            await anyio.lowlevel.checkpoint()
        verifier.gate, verifier.error = None, None
        assert await asked.ask() is None
        held.set()

    assert asked.state().version == 1
    verifier.error = unavailable
    await asked.down_for(30, 45)
    assert asked.listed == ()


# ---------------------------------------------------------------- what changes nothing


def missing() -> InvalidCredential:
    return InvalidCredential(reason="no such session")


OTHER_ANSWERS: dict[str, Callable[[], BaseException]] = {
    "a miss": missing,
    "a ban": lambda: SessionRevoked(reason="the session's user is banned"),
    "an expiry": lambda: SessionExpired(reason="the session has expired"),
    "a CSRF refusal": lambda: CsrfFailure(reason="cross-site"),
    "a configuration error": lambda: ConfigurationError("the store was never connected"),
    "an accident": lambda: RuntimeError("a bug"),
    "a memory failure": MemoryError,
    "a group of two refusals": lambda: ExceptionGroup("two", [unavailable(), unavailable()]),
}


@pytest.mark.anyio
@pytest.mark.parametrize("what", list(OTHER_ANSWERS))
@pytest.mark.parametrize("settings", [{}, OPT_IN], ids=["401", "503"])
async def test_an_answer_of_any_other_kind_neither_counts_nor_ends_anything(
    clock: Clock, what: str, settings: dict[str, Any]
) -> None:
    verifier = down()
    asked = Asked(clock, verifier, **settings)

    async def other() -> None:
        before = asked.state().version
        verifier.error = OTHER_ANSWERS[what]
        raised = await asked.ask()
        assert raised is not None and not isinstance(raised, AuthServiceUnavailable)
        assert asked.state().version == before
        verifier.error = unavailable

    await other()
    await asked.down_for(0, 15)
    await other()
    assert asked.at(29).listed == ()
    await asked.down_for(30)
    assert asked.listed == (entry(0, 30, 3),)
    await other()
    assert asked.listed == (entry(0, 30, 3),)


@pytest.mark.anyio
async def test_a_request_that_never_reaches_a_verifier_changes_nothing(clock: Clock) -> None:
    asked = Asked(clock, down(), Answering(OTHER))
    await asked.down_for(0, 15, 30)

    assert await asked.ask(request_with()) is None
    both = await asked.ask(request_with(x_cred=CREDENTIAL, x_other=CREDENTIAL))
    assert isinstance(both, AmbiguousCredentials)

    assert asked.listed == (entry(0, 30, 3),)
    assert [asked.state(index).version for index in (0, 1)] == [3, 0]


@pytest.mark.anyio
async def test_a_cancelled_lookup_is_no_refusal_and_no_session(clock: Clock) -> None:
    verifier = down()
    asked = Asked(clock, verifier)
    await asked.down_for(0, 15, 30)
    before = asked.state().version

    verifier.gate = anyio.Event()
    async with anyio.create_task_group() as group:
        group.start_soon(asked.ask)
        while not verifier.inside:
            await anyio.lowlevel.checkpoint()
        group.cancel_scope.cancel()

    assert asked.state().version == before
    assert asked.listed == (entry(0, 30, 3),)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "broken",
    [
        NullVerifier(HEADER).verify,
        WrongModelVerifier(HEADER).verify,
        SyncVerifyVerifier().verify,
    ],
    ids=["None", "another-user-model", "not-awaitable"],
)
async def test_an_answer_that_is_no_session_ends_nothing(clock: Clock, broken: Any) -> None:
    """Only what passed the dispatcher's own check of the answer is a verified session."""

    class Model(User):
        pass

    verifier = down()
    asked = Asked(clock, verifier)
    await asked.down_for(0, 15, 30)
    resolve = asked.resolver_for(Model)
    verifier.verify = broken

    with pytest.raises(ConfigurationError):
        await resolve(request_with(x_cred=CREDENTIAL))

    assert asked.listed == (entry(0, 30, 3),)


@pytest.mark.anyio
async def test_a_refusal_from_extract_is_no_verifier_s_answer(clock: Clock) -> None:
    verifier = Answering()

    def refusing(connection: HTTPConnection) -> NoReturn:
        raise unavailable()

    verifier.extract = refusing
    asked = Asked(clock, verifier)
    for moment in (0, 15, 30):
        assert isinstance(await asked.at(moment).ask(), InvalidCredential)

    assert asked.state().version == 0


# ---------------------------------------------------------------- every form of the refusal


REFUSALS: dict[str, Callable[[], BaseException]] = {
    "plain": unavailable,
    "the 503 form": lambda: AuthServiceUnavailable503(reason=REASON, retry_after=5),
    "a group of one": lambda: ExceptionGroup("one", [unavailable()]),
}


@pytest.mark.anyio
@pytest.mark.parametrize("form", list(REFUSALS))
@pytest.mark.parametrize("settings", [{}, OPT_IN], ids=["401", "503"])
async def test_every_form_of_the_refusal_counts(
    clock: Clock, form: str, settings: dict[str, Any]
) -> None:
    verifier = Answering()
    verifier.error = REFUSALS[form]
    asked = Asked(clock, verifier, **settings)

    await asked.down_for(0, 15, 30)

    assert asked.listed == (entry(0, 30, 3),)


# ---------------------------------------------------------------- every way in


@pytest.mark.parametrize("path", [path for path in GATED_PATHS if path != "/refused"])
def test_every_dependency_counts_and_ends_an_entry(
    clock: Clock, path: str, client_backend: str
) -> None:
    verifier = down()
    asked = Asked(clock, verifier)
    headers = {HEADER: CREDENTIAL}
    with client(gated_app(asked.auth), client_backend) as http:
        for moment in (0, 15, 30):
            asked.at(moment)
            assert http.get(path, headers=headers).status_code == 401
        assert asked.listed == (entry(0, 30, 3),)

        verifier.error = None
        assert http.get(path, headers=headers).status_code == 200

    assert asked.listed == ()


def test_a_session_a_rule_refuses_is_a_verified_session(clock: Clock) -> None:
    verifier = down()
    asked = Asked(clock, verifier)
    with TestClient(gated_app(asked.auth)) as http:
        for moment in (0, 15, 30):
            asked.at(moment)
            assert http.get("/refused", headers={HEADER: CREDENTIAL}).status_code == 401
        assert asked.listed == (entry(0, 30, 3),)

        verifier.error = None
        assert http.get("/refused", headers={HEADER: CREDENTIAL}).status_code == 403

    assert asked.listed == ()


def test_a_websocket_counts_and_ends_an_entry(clock: Clock, client_backend: str) -> None:
    verifier = down()
    asked = Asked(clock, verifier)
    app = gated_app(asked.auth)
    current = asked.auth.current_session()

    @app.websocket("/ws")
    async def socket(opened: WebSocket, session: Session[User] = Depends(current)) -> None:
        await opened.accept()
        await opened.close(code=1000)

    def accepted(http: TestClient) -> bool:
        with (
            pytest.raises(WebSocketDisconnect) as left,
            websocket(http, "/ws", headers={HEADER: CREDENTIAL}) as opened,
        ):
            opened.receive_text()
        return getattr(left.value, "code", None) == 1000

    with client(app, client_backend) as http:
        for moment in (0, 15, 30):
            asked.at(moment)
            assert not accepted(http)
        assert asked.listed == (entry(0, 30, 3),)

        verifier.error = None
        assert accepted(http)

    assert asked.listed == ()


@pytest.mark.anyio
async def test_a_bridge_from_the_environment_counts(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BETTER_AUTH_URL", "https://auth.example.com")
    auth = BetterAuth.from_env()
    (verifier,) = auth.verifiers
    assert isinstance(verifier, JwtVerifier)
    monkeypatch.setattr(
        verifier._keys,  # pyright: ignore[reportPrivateUsage]
        "_transport",
        ScriptedTransport(OSError("connection refused")),
    )
    asked = Asked.over(clock, auth)
    token = ed25519_signer("kid-1").sign(claims())

    await asked.down_for(0, 15, 30, request=request_with(authorization=f"Bearer {token}"))

    assert asked.listed == (entry(0, 30, 3, "header:authorization-bearer"),)


@pytest.mark.parametrize("path", ["rule", "lookup"])
@pytest.mark.parametrize("settings", [{}, OPT_IN], ids=["401", "503"])
def test_a_refusal_of_the_application_s_own_rule_is_not_counted(
    clock: Clock, path: str, settings: dict[str, Any]
) -> None:
    """Its verifier had just verified the session."""
    asked = Asked(clock, Answering(), **settings)

    def rule(session: Session[User]) -> bool:
        raise unavailable()

    async def lookup(resource_id: str, session: Session[User]) -> str:
        raise unavailable()

    gates = {
        "rule": asked.auth.require(rule, reason="asks a service"),
        "lookup": asked.auth.require_membership("org_id", lookup, reason="asks a service"),
    }
    app = gated_app(asked.auth)

    async def gated(access: Any = Depends(gates[path])) -> None: ...

    app.add_api_route("/gated/{org_id}", gated, methods=["GET"])
    with TestClient(app) as http:
        for moment in (0, 15, 30):
            asked.at(moment)
            answer = http.get("/gated/org_a", headers={HEADER: CREDENTIAL})
            assert answer.status_code == settings.get("unavailable_status", 401)

    assert asked.listed == ()
    assert asked.state().version == 3


def test_a_verifier_is_asked_in_one_place_and_that_place_is_counted() -> None:
    """Found by search: `verify` is called once in the package, by `_verified`, and `_verified`
    once, by `_authenticate`. Every way in passes the one place the answers are counted."""
    package = pathlib.Path(core.__file__).resolve().parent
    asking: list[tuple[str, str, str]] = []
    for path in sorted(package.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for call in ast.walk(function):
                if not isinstance(call, ast.Call):
                    continue
                name = getattr(call.func, "attr", getattr(call.func, "id", None))
                if name in ("verify", "_verified", "answered"):
                    asking.append((path.name, function.name, name))

    assert [each for each in asking if each[2] == "verify"] == [("core.py", "_verified", "verify")]
    # `outages.py` has a `_verified` of its own, which counts and asks nobody.
    asked = [each for each in asking if each[2] == "_verified" and each[0] != "outages.py"]
    assert asked == [("core.py", "_authenticate", "_verified")]
    assert asking.count(("core.py", "_authenticate", "answered")) == 2


# ---------------------------------------------------------------- two event loops


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_two_event_loops_in_two_threads_share_one_state(backend: str) -> None:
    verifier = Answering()
    auth = BetterAuth(verifiers=[verifier])
    rounds = 200
    together = threading.Barrier(2)
    raised: list[BaseException] = []

    async def load() -> None:
        asked = Asked.over(Clock(), auth)
        together.wait()
        for _ in range(rounds):
            answer = await asked.ask()
            if answer is not None:
                raised.append(answer)

    def both() -> None:
        threads = [
            threading.Thread(target=anyio.run, args=(load,), kwargs={"backend": backend})
            for _ in range(2)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    both()
    state = Asked.over(Clock(), auth).state()
    assert raised == []
    assert state.version == 2 * rounds

    verifier.error = unavailable
    both()
    assert len(raised) == 2 * rounds
    assert all(isinstance(each, AuthServiceUnavailable) for each in raised)
    assert 2 * rounds < state.version <= 4 * rounds


def test_a_stretch_outlives_the_event_loop_it_began_in(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bridge keeps the count, and no loop does, so it goes on in the next one."""
    asked = Asked(clock, down())
    for moment, backend in ((0, "asyncio"), (15, "trio"), (30, "asyncio")):
        anyio.run(asked.down_for, moment, backend=backend)

    assert asked.listed == (entry(0, 30, 3),)
    assert outages.LEAST_REFUSALS == 3
