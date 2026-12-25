"""Counting an answer changes nothing about it: the hook in the dispatcher, seen from outside.

`_authenticate` catches the refusal, leaves the handler, counts, and raises the same object again.
The rows compare what leaves the dependency with what `_verified` raised beneath it, for a verifier
of the application's own and for each shipped one, in the 401 and the 503 form. The rest break
the hook itself: a clock, the lock, memory and an interrupt.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from types import FrameType
from typing import Any, NamedTuple, NoReturn

import pytest
from exceptiongroup import ExceptionGroup
from fastapi import HTTPException
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    AuthServiceUnavailable,
    BetterAuth,
    CsrfDisabled,
    JwtVerifier,
    RemoteVerifier,
    Session,
)
from fastapi_better_auth._internal import core, outages
from tests import remote_fixtures as remote
from tests.cookies import CAPTURED_TOKEN, COOKIE, FakeStore, http, sign, stored_session
from tests.cookies import verifier as cookie_verifier
from tests.fakes import connection as request_with
from tests.memory_sites import real_frames_of, slots_of
from tests.outage_support import (
    CREDENTIAL,
    Answering,
    Asked,
    entry,
    unavailable,
    wind_outage_clocks,
)
from tests.refusal_frames import holding
from tests.tokens import ORIGIN, Clock, claims, ed25519_signer
from tests.transports import ScriptedTransport

OPT_IN: dict[str, Any] = {"unavailable_status": 503, "unavailable_retry_after": 7}
FORMS = pytest.mark.parametrize("settings", [{}, OPT_IN], ids=["401", "503"])
AUTHENTICATE = "core.py:_authenticate"


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return wind_outage_clocks(monkeypatch)


# ---------------------------------------------------------------- the verifiers, all refusing


class Linking(Answering):
    """An application's own verifier that refuses from inside its own handler."""

    def __init__(self, how: str) -> None:
        super().__init__()
        self.how = how

    async def verify(self, credential: str, user_model: Any) -> Session[Any]:
        del credential
        try:
            raise OSError("beneath")
        except OSError as beneath:
            if self.how == "from it":
                raise unavailable() from beneath
            if self.how == "from None":
                raise unavailable() from None
            if self.how == "in a group":
                raise ExceptionGroup("one", [unavailable()]) from None
            raise unavailable()


class Row(NamedTuple):
    verifier: Any
    request: HTTPConnection
    needle: str


def own(how: str) -> Callable[[], Row]:
    return lambda: Row(Linking(how), request_with(x_cred=CREDENTIAL), CREDENTIAL)


def mode_a(store: Callable[[], FakeStore]) -> Callable[[], Row]:
    return lambda: Row(
        cookie_verifier(store=store()),
        http(cookie=f"{COOKIE}={sign(CAPTURED_TOKEN)}"),
        CAPTURED_TOKEN,
    )


def mode_b() -> Row:
    token = ed25519_signer("kid-1").sign(claims())
    transport = ScriptedTransport(OSError("connection refused"))
    return Row(
        JwtVerifier(base_url=ORIGIN, transport=transport),
        http(authorization=f"Bearer {token}"),
        token,
    )


def mode_c() -> Row:
    transport = ScriptedTransport(OSError("connection refused"))
    return Row(remote.verifier(transport), remote.with_cookie(), remote.TOKEN)


def mode_c_unprobed() -> Row:
    verifier = RemoteVerifier(
        base_url=remote.ORIGIN,
        transport=ScriptedTransport(OSError("connection refused")),
        csrf=CsrfDisabled(reason="these rows are about outages, not cross-site requests"),
        secure_cookies=False,
    )
    return Row(verifier, remote.with_cookie(), remote.TOKEN)


def session_lookup_down() -> FakeStore:
    return FakeStore(session_error=OSError("connection refused"))


def user_lookup_down() -> FakeStore:
    session = stored_session(CAPTURED_TOKEN, user=None)
    return FakeStore(sessions={CAPTURED_TOKEN: session}, user_error=OSError("refused"))


SHIPPED: dict[str, Callable[[], Row]] = {
    "mode A, sessions": mode_a(session_lookup_down),
    "mode A, users": mode_a(user_lookup_down),
    "mode B": mode_b,
    "mode C": mode_c,
    "mode C, no probe yet": mode_c_unprobed,
}
OWN: dict[str, Callable[[], Row]] = {
    f"own, {how}": own(how) for how in ("implicit", "from it", "from None", "in a group")
}
ROWS = {**OWN, **SHIPPED}


# ---------------------------------------------------------------- what leaves


class Raised(NamedTuple):
    """Everything a handler can read of a refusal, but its traceback."""

    status: object
    detail: object
    headers: object
    reason: object
    args: object
    response: tuple[object, object, object]
    links: tuple[object, object, object]


def read(refusal: BaseException) -> Raised:
    assert isinstance(refusal, AuthServiceUnavailable)
    _traceback, cause, context, suppressed = slots_of(refusal)
    return Raised(
        refusal.status_code,
        refusal.detail,
        dict(refusal.headers or {}),
        refusal.reason,
        refusal.args,
        (
            refusal.response_status,
            refusal.response_detail,
            dict(refusal.response_headers or {}),
        ),
        (cause, context, suppressed),
    )


class Beneath:
    """Stands around `_verified`: what it raised, as it was before the hook ran."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.refusal: BaseException | None = None
        self.was: Raised | None = None
        self.frames: list[str] = []
        real: Any = core._verified  # pyright: ignore[reportPrivateUsage]

        async def verified(*asked: Any) -> Any:
            try:
                return await real(*asked)
            except BaseException as raised:
                self.refusal = raised
                self.was = read(raised)
                self.frames = real_frames_of(raised)
                raise
            finally:
                del asked

        monkeypatch.setattr(core, "_verified", verified)


@pytest.mark.anyio
@FORMS
@pytest.mark.parametrize("name", list(ROWS))
async def test_the_refusal_leaves_as_itself_with_one_entry_more(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, name: str, settings: dict[str, Any]
) -> None:
    verifier, request, needle = ROWS[name]()
    beneath = Beneath(monkeypatch)
    asked = Asked(clock, verifier, **settings)

    left = await asked.ask(request)

    assert left is not None
    assert left is beneath.refusal
    assert read(left) == beneath.was
    assert left.status_code == settings.get("unavailable_status", 401)  # pyright: ignore[reportAttributeAccessIssue, reportUnknownMemberType]
    frames = real_frames_of(left)
    assert frames[-len(beneath.frames) :] == beneath.frames
    assert frames.count(AUTHENTICATE) == 2
    assert asked.state().version == 1
    if name in SHIPPED:
        assert holding(left, needle, ignore=[request, verifier]) == []


def frames_named(error: BaseException, name: str) -> list[FrameType]:
    found: list[FrameType] = []
    traceback = error.__traceback__
    while traceback is not None:
        if traceback.tb_frame.f_code.co_name == name:
            found.append(traceback.tb_frame)
        traceback = traceback.tb_next
    return found


def kept_by_the_dispatcher(error: BaseException) -> dict[str, Any]:
    frames = frames_named(error, "_authenticate")
    assert frames
    assert len({id(frame) for frame in frames}) == 1
    return dict(frames[0].f_locals)


def assert_nothing_kept(error: BaseException) -> None:
    kept = kept_by_the_dispatcher(error)
    assert kept["credential"] is None
    assert kept["answer"] is None
    assert kept["refusal"] is None
    assert kept["presented"] == []
    assert not any(isinstance(value, BaseException) for value in kept.values())


@pytest.mark.anyio
@FORMS
async def test_the_dispatcher_s_frame_keeps_no_credential_answer_or_refusal(
    clock: Clock, settings: dict[str, Any]
) -> None:
    verifier = Answering()
    verifier.error = unavailable

    left = await Asked(clock, verifier, **settings).ask()

    assert left is not None
    assert_nothing_kept(left)


# ---------------------------------------------------------------- a caller that handles an error


async def asked_while_handling(asked: Asked, request: HTTPConnection) -> tuple[Any, KeyError]:
    """The dependency awaited by hand, in a handler. FastAPI never does this."""
    handled = KeyError("the caller's own")
    try:
        raise handled
    except KeyError:
        return await asked.ask(request), handled


@pytest.mark.anyio
@FORMS
@pytest.mark.parametrize("name", [*SHIPPED, "own, in a group"])
async def test_awaited_in_a_handler_the_links_are_those_it_had(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, name: str, settings: dict[str, Any]
) -> None:
    verifier, request, _needle = ROWS[name]()
    beneath = Beneath(monkeypatch)

    left, handled = await asked_while_handling(Asked(clock, verifier, **settings), request)

    assert left is beneath.refusal
    assert read(left) == beneath.was
    assert slots_of(left)[2] is handled


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["implicit", "from it", "from None"])
async def test_awaited_in_a_handler_an_own_verifier_s_refusal_is_linked_to_the_caller_s_error(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The one row where a link moves, and Python moves it: raised again under an error its caller
    is handling, the refusal has that error for its `__context__`, as every refusal the bridge
    builds has. What the verifier named as the cause stays."""
    verifier, request, _needle = own(how)()
    beneath = Beneath(monkeypatch)

    left, handled = await asked_while_handling(Asked(clock, verifier), request)

    assert left is beneath.refusal
    _traceback, cause, context, suppressed = slots_of(left)
    assert context is handled
    assert (type(cause) is OSError) is (how == "from it")
    assert suppressed is (how != "implicit")


# ---------------------------------------------------------------- what the hook sees


class Looking:
    """A clock that looks around as the hook reads it."""

    def __init__(self) -> None:
        self.in_flight: list[object] = []
        self.kept: list[dict[str, Any]] = []

    def __call__(self) -> float:
        self.in_flight.append(sys.exc_info()[1])
        frame: FrameType | None = sys._getframe()  # pyright: ignore[reportPrivateUsage]
        while frame is not None:
            if frame.f_code.co_name == "_authenticate":
                self.kept.append(dict(frame.f_locals))
            frame = frame.f_back
        return 0.0


@pytest.mark.anyio
@FORMS
async def test_as_the_hook_runs_the_credential_is_dropped_and_nothing_is_in_flight(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, settings: dict[str, Any]
) -> None:
    looking = Looking()
    monkeypatch.setattr(outages, "monotonic_clock", looking)
    verifier = Answering()
    verifier.error = unavailable

    await Asked(clock, verifier, **settings).ask()

    assert looking.in_flight == [None]
    (kept,) = looking.kept
    assert kept["credential"] is None
    assert kept["presented"] == []


# ---------------------------------------------------------------- a hook that breaks


class BrokenLock:
    """A lock that cannot be taken: the one thing both halves of the hook need."""

    def __init__(self, error: BaseException) -> None:
        self.error = error

    def __enter__(self) -> NoReturn:
        raise self.error

    def __exit__(self, *exc: object) -> None: ...


def break_the_lock(asked: Asked, error: BaseException) -> None:
    asked.state()._lock = BrokenLock(error)  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]


BREAKS = pytest.mark.parametrize(
    "broken",
    [ValueError("broken"), MemoryError(), RecursionError()],
    ids=["value", "memory", "depth"],
)


@pytest.mark.anyio
@FORMS
@BREAKS
async def test_a_hook_that_breaks_changes_no_refusal(
    clock: Clock, monkeypatch: pytest.MonkeyPatch, broken: Exception, settings: dict[str, Any]
) -> None:
    verifier = Answering()
    verifier.error = unavailable
    beneath = Beneath(monkeypatch)
    asked = Asked(clock, verifier, **settings)
    await asked.down_for(0, 15, 30)
    break_the_lock(asked, broken)

    left = await asked.at(40).ask()

    assert left is not None
    assert left is beneath.refusal
    assert read(left) == beneath.was
    assert broken.__traceback__ is None
    assert asked.listed == (entry(0, 30, 3),)


@pytest.mark.anyio
@BREAKS
async def test_a_hook_that_breaks_refuses_no_verified_session(
    clock: Clock, broken: Exception
) -> None:
    asked = Asked(clock, Answering())
    break_the_lock(asked, broken)

    session = await asked.resolver_for(core.User)(request_with(x_cred=CREDENTIAL))

    assert session is not None
    assert session.user.id == "u1"
    assert broken.__traceback__ is None


@pytest.mark.anyio
@pytest.mark.parametrize("refusing", [True, False], ids=["a refusal", "a session"])
async def test_an_interrupt_in_the_hook_leaves_as_itself_and_links_to_nothing(
    clock: Clock, refusing: bool
) -> None:
    interrupt = KeyboardInterrupt()
    verifier = Answering()
    verifier.error = unavailable if refusing else None
    asked = Asked(clock, verifier)
    break_the_lock(asked, interrupt)

    with pytest.raises(KeyboardInterrupt) as left:
        await asked.ask()

    assert left.value is interrupt
    assert slots_of(interrupt)[1:] == (None, None, False)
    assert_nothing_kept(interrupt)


class StarvedRefusal(AuthServiceUnavailable, MemoryError):
    """An application's refusal that is a `MemoryError` too: an answer, not an accident."""


@pytest.mark.anyio
async def test_a_refusal_that_is_also_a_memory_error_leaves_frameless_and_is_counted(
    clock: Clock,
) -> None:
    raised = StarvedRefusal(reason="out of connections")
    verifier = Answering()
    verifier.error = lambda: raised
    asked = Asked(clock, verifier)

    left = await asked.ask()

    assert left is raised
    assert real_frames_of(raised)[-1] == AUTHENTICATE
    assert real_frames_of(raised).count(AUTHENTICATE) == 1
    assert asked.state().version == 1


def test_a_refusal_is_still_an_http_answer_of_fastapi() -> None:
    """What the two rows above compare is what FastAPI's own handler reads."""
    assert issubclass(AuthServiceUnavailable, HTTPException)
    assert BetterAuth(verifiers=[Answering()]).outages() == ()
