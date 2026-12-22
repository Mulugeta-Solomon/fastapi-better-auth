"""The dispatcher, startup and the authorization gates: a `MemoryError` that leaves one has nothing
beneath the entry point, and one the library logs is logged with no stack.

Raise sites: `_authenticate` (what `current_session` and its kin resolve through), `startup`,
`RemoteVerifier.prepare` and `probe`, and the two gate dependencies. Logging places: a verifier's
`extract` and `verify`, a rule and a membership lookup, where the library contains the accident.
There, a `MemoryError`, raised alone or as a task group's one error, is logged as that same object
with no traceback, and `sys.exc_info()` is empty while the record is emitted; the memory guard does
not touch any other error. Status, reason, message and level are pinned in
`test_memory_contained.py`. `tests/memory_sites.py` has the plant and the checks.
"""

from __future__ import annotations

import inspect
import types
from collections.abc import Callable
from typing import Any, TypeVar

import pytest
from pydantic import SecretStr
from starlette.requests import HTTPConnection

from fastapi_better_auth import BetterAuth, Session, User
from fastapi_better_auth._internal import authz, core, remote_verifier
from tests import remote_fixtures
from tests.emit_frames import function_of, traceback_frames
from tests.fakes import FakeVerifier, connection, resolver_of
from tests.memory_sites import (
    ERRORS,
    EXPECTED_LINKS,
    HELD,
    OTHER_ERRORS,
    PLANT_FRAME,
    OddClass,
    Plant,
    Seen,
    at_emit,
    covers,
    framed_links,
    frameless_from,
    left_by,
    link_kinds,
    stack_kept,
)
from tests.refusal_frames import holding
from tests.transports import ScriptedTransport, json_reply

UserModelT = TypeVar("UserModelT", bound=User)

HEADER = "x-memory"
CREDENTIAL = "memory-core-credential-0b7e2c91"
EMAIL = "memory-core-user@example.com"
SESSION_TOKEN = "memory-core-session-token-a41f"
SESSION: Session[User] = Session(
    user=User(id="u1", email=EMAIL),
    expires_at=None,
    raw={},
    token=SecretStr(SESSION_TOKEN),
)
NEEDLES = [CREDENTIAL, EMAIL, SESSION_TOKEN]
OTHER_WHERE_LOGGED = tuple(kind for kind in OTHER_ERRORS if kind != "a group of one MemoryError")
"""A logging place contains a group's one `MemoryError` as one raised alone: it is not other here."""


def accepting() -> FakeVerifier:
    return FakeVerifier(HEADER, accepts=CREDENTIAL, payload={"id": "u1", "email": EMAIL})


OUT_OF_SCOPE: list[object] = []
"""What a row's own objects are: the request that carries the credential, the bridge and the
test's verifier, which keeps the credential it accepts. Read by `ignore=`, never as values."""


def resolving(*verifiers: Any) -> Callable[[], Any]:
    auth = BetterAuth(verifiers=list(verifiers))
    resolve = resolver_of(auth.current_session())
    request = connection(x_memory=CREDENTIAL)
    OUT_OF_SCOPE[:] = [request, auth, *verifiers]
    return lambda: resolve(request)


def library(entries: list[str]) -> list[str]:
    return [entry for entry in entries if entry.split(":", 1)[0] in LIBRARY_FILES]


LIBRARY_FILES = frozenset({"core.py", "authz.py", "remote_verifier.py"})


# ---------------------------------------------------------------- raise sites


@covers(("core.py", "BetterAuth._authenticate"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("chain", list(EXPECTED_LINKS))
async def test_authenticate(kind: str, chain: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind, chain=chain)
    monkeypatch.setattr(core, "_checked", plant.function())

    left = await left_by(resolving(accepting()))

    site = "core.py:_authenticate"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, NEEDLES, ignore=OUT_OF_SCOPE) == []
        assert link_kinds(left) == EXPECTED_LINKS[chain]


@covers(("core.py", "BetterAuth.startup"))
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
async def test_startup(kind: str) -> None:
    plant = Plant(kind)

    class Preparing(FakeVerifier):
        prepare = plant.coroutine_function()

    auth = BetterAuth(verifiers=[Preparing(HEADER)])

    left = await left_by(auth.startup)

    if kind in OTHER_ERRORS:
        assert stack_kept(plant, "core.py:startup") == []
    else:
        assert frameless_from(left, plant, "core.py:startup") == []


@covers(
    ("remote_verifier.py", "RemoteVerifier.prepare"), ("remote_verifier.py", "RemoteVerifier.probe")
)
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("method", ["prepare", "probe"])
async def test_remote_startup(kind: str, method: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    transport = ScriptedTransport(json_reply(None))
    verifier = remote_fixtures.verifier(transport)
    if method == "prepare":
        monkeypatch.setattr(verifier, "_ready", plant.coroutine_function())
    else:
        monkeypatch.setattr(remote_verifier, "run_probe", plant.coroutine_function())

    left = await left_by(getattr(verifier, method))

    site = f"remote_verifier.py:{method}"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, ignore=[verifier, transport]) == []


def gate(kind: str, rule: Any) -> Callable[[], Any]:
    auth = BetterAuth(verifiers=[accepting()])
    if kind == "require":
        required = auth.require(rule, reason="a rule of the application's")
        return lambda: required(session=SESSION)
    scoped = auth.require_membership("org_id", rule, reason="a rule of the application's")
    return lambda: scoped(org_id="org_a", session=SESSION)


def allow(session: Session[Any]) -> bool:
    del session
    return True


async def member(resource_id: str, session: Session[Any]) -> str:
    del resource_id, session
    return "owner"


@covers(
    ("authz.py", "require_dependency.<locals>.authorized"),
    ("authz.py", "membership_dependency.<locals>.authorized"),
)
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize(
    ("dependency", "beneath"), [("require", "_exactly_true"), ("membership", "_usable")]
)
async def test_a_gate(
    kind: str, dependency: str, beneath: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(authz, beneath, plant.function())

    left = await left_by(gate(dependency, allow if dependency == "require" else member))

    site = "authz.py:authorized"
    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, NEEDLES) == []


GRANT = "memory-core-grant-9d3e41c7"


@covers(("authz.py", "membership_dependency.<locals>.authorized"))
@pytest.mark.anyio
async def test_a_membership_gate_drops_the_grant_it_holds(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fault comes once the lookup has answered, while the gate builds the `Membership`."""
    plant = Plant("MemoryError")
    monkeypatch.setattr(authz, "Membership", plant.stand_in_class())

    async def granting(resource_id: str, session: Session[Any]) -> str:
        del resource_id, session
        return GRANT

    auth = BetterAuth(verifiers=[accepting()])
    scoped = auth.require_membership("org_id", granting, reason="a rule of the application's")

    left = await left_by(lambda: scoped(org_id="org_a", session=SESSION))

    assert frameless_from(left, plant, "authz.py:authorized", [*NEEDLES, GRANT]) == []


@pytest.mark.anyio
async def test_a_failure_of_the_helper_itself_leaves_the_site_s_frame_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Memory can run out in the call to `frameless`: that new error leaves from the site."""
    plant = Plant("MemoryError")
    monkeypatch.setattr(core, "_checked", plant.function())
    helper_failed = MemoryError()

    def failing(failure: BaseException) -> None:
        del failure
        raise helper_failed

    monkeypatch.setattr(core, "frameless", failing)

    left = await left_by(resolving(accepting()))

    assert left is helper_failed
    assert "core.py:_authenticate" in [function_of(frame) for frame in traceback_frames(left)]
    held = [entry for needle in NEEDLES for entry in holding(left, needle, ignore=OUT_OF_SCOPE)]
    assert library(held) == []


# ---------------------------------------------------------------- what `extract` returns


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["MemoryError", "RuntimeError"])
async def test_an_extract_answer_whose_class_cannot_be_read(kind: str) -> None:
    """`_presence` asks whether the answer is awaitable, which reads its `__class__`: the error
    leaves as itself, and neither `_extracted` nor `_presence` holds the credential."""
    plant = Plant(kind)
    odd = OddClass(CREDENTIAL, plant)

    class Odd(FakeVerifier):
        def extract(self, connection: HTTPConnection) -> Any:
            del connection
            return odd

    left = await left_by(resolving(Odd(HEADER)))

    assert left is plant.only
    held = library(holding(left, CREDENTIAL, ignore=OUT_OF_SCOPE))
    assert [e for e in held if e.startswith(("core.py:_extracted", "core.py:_presence"))] == []
    if kind == "MemoryError":
        ignored = [odd, *OUT_OF_SCOPE]
        assert frameless_from(left, plant, "core.py:_authenticate", [], ignore=ignored) == []


# ---------------------------------------------------------------- logging places


class Failing:
    """A custom verifier that fires a plant from `extract` or from `verify`."""

    credential_source = f"header:{HEADER}"

    def __init__(self, method: str, plant: Plant) -> None:
        self.method = method
        self.plant = plant

    def extract(self, connection: HTTPConnection) -> str | None:
        found = connection.headers.get(HEADER)
        if self.method == "extract":
            self.plant.fire(found)
        return found

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        self.plant.fire(credential)


def contained_error(plant: Plant) -> BaseException:
    """The plant's own error, or its one member when it is a group: what a logging place logs."""
    (error,) = getattr(plant.only, "exceptions", (plant.only,))
    return error


def logged_frameless(seen: list[Seen], plant: Plant) -> list[str]:
    """Everything wrong with the one record as a memory failure logged with no stack."""
    wrong: list[str] = []
    if len(seen) != 1:
        return [f"{len(seen)} records"]
    record = seen[0]
    error = contained_error(plant)
    if record.logged is not error:
        wrong.append("the record does not carry the plant's memory error")
    if record.record_traceback:
        wrong.append(f"the record carries a traceback: {record.frames}")
    if record.handled is not None or record.handled_traceback:
        wrong.append("sys.exc_info() was not empty while the record was emitted")
    wrong += [f"linked {kind} keeps its traceback" for kind in framed_links(error)]
    for needle in (HELD, *NEEDLES):
        wrong += [f"held at {entry}" for entry in holding(error, needle)]
    return wrong


def logged_as_today(seen: list[Seen], plant: Plant) -> list[str]:
    """Everything wrong with the one record as one the memory guard did not touch; `[]` if none."""
    if len(seen) != 1:
        return [f"{len(seen)} records"]
    record = seen[0]
    wrong: list[str] = []
    if not record.record_traceback or record.frames[-1:] != (PLANT_FRAME,):
        wrong.append(f"the record's stack ends at {record.frames[-1:]}, not the plant")
    if record.handled is None or not record.handled_traceback:
        wrong.append("sys.exc_info() was empty while the record was emitted")
    if record.logged is not plant.only:
        wrong.append("the record does not carry the plant's own error")
    return wrong


@covers(("core.py", "_extracted"), ("core.py", "_verified"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("method", ["extract", "verify"])
@pytest.mark.parametrize("chain", list(EXPECTED_LINKS))
async def test_a_verifier_s_accident(kind: str, method: str, chain: str) -> None:
    plant = Plant(kind, chain=chain)
    with at_emit() as seen:
        left = await left_by(resolving(Failing(method, plant)))

    if kind == "no Exception":
        assert left is plant.only
        assert seen == []
    elif kind in OTHER_WHERE_LOGGED:
        assert logged_as_today(seen, plant) == []
    else:
        assert logged_frameless(seen, plant) == []
        assert link_kinds(contained_error(plant)) == EXPECTED_LINKS[chain]


@covers(("authz.py", "permitted"), ("authz.py", "granted"), log=True)
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("dependency", ["require", "membership"])
async def test_a_rule_s_accident(kind: str, dependency: str) -> None:
    plant = Plant(kind)
    rule = plant.function() if dependency == "require" else plant.coroutine_function()
    with at_emit() as seen:
        left = await left_by(gate(dependency, rule))

    if kind == "no Exception":
        assert left is plant.only
        assert seen == []
    elif kind in OTHER_WHERE_LOGGED:
        assert logged_as_today(seen, plant) == []
    else:
        assert logged_frameless(seen, plant) == []


@pytest.mark.anyio
@pytest.mark.filterwarnings("ignore:coroutine .* was never awaited:RuntimeWarning")
async def test_verified_drops_a_verify_coroutine_it_never_started(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fault comes between `verify()` and its await: the coroutine is dropped unstarted, and
    # Python warns about exactly that when it is collected.
    plant = Plant("MemoryError")

    def isawaitable(value: object) -> bool:
        if inspect.iscoroutine(value):  # `verify`'s answer; `extract`'s goes through untouched
            plant.fire()
        return inspect.isawaitable(value)

    faulty = types.SimpleNamespace(isawaitable=isawaitable, iscoroutine=inspect.iscoroutine)
    monkeypatch.setattr(core, "inspect", faulty)

    with at_emit() as seen:
        left = await left_by(resolving(accepting()))

    frames = [
        frame for frame in traceback_frames(left) if function_of(frame) == "core.py:_verified"
    ]
    assert len(seen) == 1
    assert [frame.f_locals.get("answer") for frame in frames] == [None]
