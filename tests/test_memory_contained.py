"""What a request answers when a verifier, a rule or a membership lookup raises a `MemoryError`.

The dispatcher and the authorization gates contain an accident: they log it at `ERROR` and answer
the uniform refusal, whose `reason` names the accident's type. A `MemoryError` is answered the same
way, with the same status, reason, message and level: these rows pin all four at each of the four
places that contain one, through the dependency FastAPI calls.

A refusal raised on purpose keeps its own path whatever else its class derives from, a
`MemoryError` included, bare or as a task group's one leaf.

A `MemoryError` that arrives as a task group's one leaf is contained as one raised alone is: the
leaf is what is logged, with no stack and no linked error, and nothing is being handled while the
record is emitted. A group with more than one error is nobody's single answer, and the group is
what is logged.
"""

from __future__ import annotations

import logging
import sys
from types import FrameType
from typing import Any, TypeVar

import anyio
import pytest
from exceptiongroup import ExceptionGroup
from starlette.requests import HTTPConnection

from fastapi_better_auth import (
    AuthorizationRefused,
    BetterAuth,
    ConfigurationError,
    InvalidCredential,
    NotAuthorized,
    Session,
    SessionRevoked,
    User,
)
from fastapi_better_auth._internal.containment import GROUP_TYPES
from tests.emit_frames import function_of, is_library, watching, where
from tests.fakes import connection, resolver_of
from tests.log_hygiene import LIBRARY_LOGGER
from tests.memory_sites import Plant, Seen, at_emit, framed_links, link_kinds

UserModelT = TypeVar("UserModelT", bound=User)
RaisedT = TypeVar("RaisedT", bound=BaseException)

HEADER = "x-memory"
CREDENTIAL = "memory-credential-0123456789abcdef"
REASON = "a rule of the application's"
SESSION: Session[User] = Session(user=User(id="u1"), expires_at=None, raw={})
PLACES = ["extract", "verify", "predicate", "lookup"]
"""The four places that contain an accident: a verifier's two methods, a rule and a lookup."""
WHAT = {"predicate": "authorization predicate", "lookup": "membership lookup"}
GROUPED = pytest.mark.parametrize("grouped", [False, True], ids=["bare", "a group's one leaf"])


class SessionRevokedOutOfMemory(SessionRevoked, MemoryError):
    """A deliberate refusal whose class also derives from `MemoryError`."""


class ConfigurationOutOfMemory(ConfigurationError, MemoryError):
    """A deployment fault whose class also derives from `MemoryError`."""


class RefusedOutOfMemory(AuthorizationRefused, MemoryError):
    """A rule's own refusal whose class also derives from `MemoryError`."""


class ShiftingGroup(ExceptionGroup[Exception]):
    """A group whose `exceptions` answers a `RuntimeError` on the first read, and a `MemoryError`
    on every later one."""

    reads = 0

    @property
    def exceptions(self) -> tuple[Exception, ...]:
        self.reads += 1
        return (RuntimeError(),) if self.reads == 1 else (MemoryError(),)


class CallsItselfOutOfMemory(Exception):
    """An ordinary error whose `__class__` answers `MemoryError`."""

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return MemoryError


class CallsItselfAnAnswer(MemoryError):
    """A `MemoryError` whose `__class__` answers `claimed`."""

    def __init__(self, claimed: type[BaseException]) -> None:
        super().__init__()
        self.claimed = claimed

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return self.claimed


class Failing:
    """A custom verifier that raises `error` from `extract` or from `verify`."""

    credential_source = f"header:{HEADER}"

    def __init__(self, method: str, error: BaseException) -> None:
        self.method = method
        self.error = error

    def extract(self, connection: HTTPConnection) -> str | None:
        if self.method == "extract":
            raise self.error
        return connection.headers.get(HEADER)

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential
        raise self.error


async def left_the_request(verifier: Failing, **options: Any) -> BaseException:
    resolve = resolver_of(BetterAuth(verifiers=[verifier], **options).current_session())
    try:
        await resolve(connection(x_memory=CREDENTIAL))
    except BaseException as error:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return error
    raise AssertionError("the request was let in")


def raising(error: BaseException) -> Any:
    def rule(session: Session[Any]) -> bool:
        del session
        raise error

    return rule


def looking_up(error: BaseException) -> Any:
    async def lookup(resource_id: str, session: Session[Any]) -> str | None:
        del resource_id, session
        raise error

    return lookup


async def left_the_gate(kind: str, error: BaseException, **options: Any) -> BaseException:
    auth = BetterAuth(verifiers=[Failing("verify", RuntimeError("not reached"))], **options)
    try:
        if kind == "predicate":
            await auth.require(raising(error), reason=REASON)(session=SESSION)
        else:
            gate = auth.require_membership("org_id", looking_up(error), reason=REASON)
            await gate(org_id="org_a", session=SESSION)
    except BaseException as caught:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return caught
    raise AssertionError("the gate let the request in")


def in_a_group(leaf: Exception) -> ExceptionGroup[Exception]:
    return ExceptionGroup("a task group", [leaf])


def once_raised(error: RaisedT) -> RaisedT:
    """`error` with a traceback of its own, as a leaf that a task group delivers has."""
    try:
        raise error
    except BaseException as caught:  # noqa: BLE001 - the same object is returned
        assert caught.__traceback__ is not None
    return error


def raised_with_links() -> MemoryError:
    """A `MemoryError` raised `from` one error while another was handled."""
    plant = Plant("MemoryError", chain="cause and context differ")
    try:
        plant.fire()
    except MemoryError as caught:
        return caught


async def delivered_by_a_task_group(leaf: Exception) -> BaseException:
    """What a real `anyio` task group with one failing child raises."""

    async def child() -> None:
        raise leaf

    try:
        async with anyio.create_task_group() as group:
            group.start_soon(child)
    except BaseException as caught:  # noqa: BLE001 - whatever the backend hands on
        assert isinstance(caught, GROUP_TYPES)
        assert getattr(caught, "exceptions", ()) == (leaf,)
        return caught
    raise AssertionError("the task group raised nothing")


async def contained(place: str, raised: BaseException, name: str, **options: Any) -> Seen:
    """Raise `raised` at `place`, hold the refusal and its one line to the class `name`, and
    hand back that line's record. `options` are the bridge's."""
    with at_emit() as seen:
        if place in WHAT:
            left = await left_the_gate(place, raised, **options)
            expected = (NotAuthorized, 403, f"{name} escaped the {WHAT[place]}")
            message = f"the {WHAT[place]} raised"
        else:
            left = await left_the_request(Failing(place, raised), **options)
            expected = (InvalidCredential, 401, f"{name} escaped Failing.{place}")
            message = f"Failing.{place} raised"

    status, reason = getattr(left, "status_code", None), getattr(left, "reason", None)
    assert (type(left), status, reason) == expected
    assert [(each.message, each.level) for each in seen] == [(message, logging.ERROR)]
    return seen[0]


def assert_logged_with_no_stack(record: Seen, leaf: BaseException) -> None:
    assert record.logged is leaf
    assert (record.record_traceback, record.handled) == (False, None)
    assert (leaf.__traceback__, leaf.__cause__, leaf.__context__) == (None, None, None)


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["extract", "verify"])
async def test_a_memory_failure_in_a_verifier_is_the_uniform_401_and_one_error_line(
    method: str,
) -> None:
    raised = MemoryError()
    with watching([]) as emitted:
        left = await left_the_request(Failing(method, raised))

    assert type(left) is InvalidCredential
    assert (left.status_code, getattr(left, "reason", None)) == (
        401,
        f"MemoryError escaped Failing.{method}",
    )
    assert [(seen.message, seen.level) for seen in emitted] == [
        (f"Failing.{method} raised", logging.ERROR)
    ]
    assert emitted[0].logged is raised


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("kind", "what"),
    [("predicate", "authorization predicate"), ("lookup", "membership lookup")],
)
async def test_a_memory_failure_in_a_rule_is_the_uniform_403_and_one_error_line(
    kind: str, what: str
) -> None:
    raised = MemoryError()
    with watching([]) as emitted:
        left = await left_the_gate(kind, raised)

    assert type(left) is NotAuthorized
    assert (left.status_code, getattr(left, "reason", None)) == (
        403,
        f"MemoryError escaped the {what}",
    )
    assert [(seen.message, seen.level) for seen in emitted] == [
        (f"the {what} raised", logging.ERROR)
    ]
    assert emitted[0].logged is raised


@pytest.mark.anyio
@GROUPED
async def test_a_refusal_that_is_also_a_memory_error_keeps_its_own_path_out_of_verify(
    grouped: bool,
) -> None:
    refusal = SessionRevokedOutOfMemory(reason="revoked on purpose")
    with watching([]) as emitted:
        left = await left_the_request(
            Failing("verify", in_a_group(refusal) if grouped else refusal)
        )

    assert left is refusal
    assert emitted == []


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["extract", "verify"])
@GROUPED
async def test_a_deployment_fault_that_is_also_a_memory_error_keeps_its_own_path(
    method: str, grouped: bool
) -> None:
    fault = ConfigurationOutOfMemory("a fault the deployment must see")
    with watching([]) as emitted:
        left = await left_the_request(Failing(method, in_a_group(fault) if grouped else fault))

    assert left is fault
    assert emitted == []


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["predicate", "lookup"])
@GROUPED
async def test_a_rule_s_refusal_that_is_also_a_memory_error_is_honoured(
    kind: str, grouped: bool
) -> None:
    refusal = RefusedOutOfMemory(status_code=403, detail="not this organization")
    raised = ExceptionGroup("a task group", [refusal]) if grouped else refusal
    with watching([]) as emitted:
        left = await left_the_gate(kind, raised)

    assert left is refusal
    assert emitted == []


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["predicate", "lookup"])
@pytest.mark.parametrize(
    "refusal",
    [
        SessionRevokedOutOfMemory(reason="revoked on purpose"),
        ConfigurationOutOfMemory("a fault the deployment must see"),
    ],
    ids=["a session refusal", "a deployment fault"],
)
@GROUPED
async def test_a_gate_keeps_the_path_of_a_dispatcher_refusal_that_is_also_a_memory_error(
    kind: str, refusal: Exception, grouped: bool
) -> None:
    with watching([]) as emitted:
        left = await left_the_gate(kind, in_a_group(refusal) if grouped else refusal)

    assert left is refusal
    assert emitted == []


@pytest.mark.anyio
async def test_a_refusal_that_is_also_a_memory_error_is_contained_out_of_extract() -> None:
    """`extract` honours a `BetterAuthError` only: a session refusal there is an accident."""
    raised = SessionRevokedOutOfMemory(reason="not extract's to raise")
    with watching([]) as emitted:
        left = await left_the_request(Failing("extract", raised))

    assert type(left) is InvalidCredential
    assert (left.status_code, getattr(left, "reason", None)) == (
        401,
        "SessionRevokedOutOfMemory escaped Failing.extract",
    )
    assert [(seen.message, seen.level, seen.logged) for seen in emitted] == [
        ("Failing.extract raised", logging.ERROR, raised)
    ]


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["extract", "verify"])
async def test_a_memory_error_as_a_group_s_one_leaf_in_a_verifier_is_contained_as_one_alone(
    method: str,
) -> None:
    leaf = once_raised(MemoryError())

    record = await contained(method, in_a_group(leaf), "MemoryError")

    assert_logged_with_no_stack(record, leaf)


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["predicate", "lookup"])
async def test_a_memory_error_as_a_group_s_one_leaf_in_a_rule_is_contained_as_one_alone(
    kind: str,
) -> None:
    leaf = once_raised(MemoryError())

    record = await contained(kind, in_a_group(leaf), "MemoryError")

    assert_logged_with_no_stack(record, leaf)


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
async def test_a_memory_error_two_groups_deep_is_contained_as_one_alone(place: str) -> None:
    leaf = once_raised(MemoryError())

    record = await contained(place, in_a_group(in_a_group(leaf)), "MemoryError")

    assert_logged_with_no_stack(record, leaf)


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
async def test_a_memory_error_out_of_a_real_task_group_is_contained_as_one_alone(
    place: str,
) -> None:
    """`extract` and a rule are synchronous, so the group is taken from the task group first."""
    leaf = MemoryError()
    group = await delivered_by_a_task_group(leaf)
    assert leaf.__traceback__ is not None

    record = await contained(place, group, "MemoryError")

    assert_logged_with_no_stack(record, leaf)


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
async def test_a_group_s_one_memory_error_loses_its_cause_and_its_context(place: str) -> None:
    leaf = raised_with_links()
    assert link_kinds(leaf) == ("LookupError", "OSError")
    assert sorted(framed_links(leaf)) == ["LookupError", "MemoryError", "OSError"]

    record = await contained(place, in_a_group(leaf), "MemoryError")

    assert_logged_with_no_stack(record, leaf)
    assert "LookupError" not in record.text and "OSError" not in record.text


@pytest.mark.anyio
async def test_a_session_refusal_as_a_group_s_one_leaf_is_contained_out_of_extract() -> None:
    """As the bare one is: `extract` honours a `BetterAuthError` only."""
    leaf = once_raised(SessionRevokedOutOfMemory(reason="not extract's to raise"))

    record = await contained("extract", in_a_group(leaf), "SessionRevokedOutOfMemory")

    assert_logged_with_no_stack(record, leaf)


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
async def test_a_group_whose_members_change_between_reads_is_read_once(place: str) -> None:
    group = ShiftingGroup("a task group", [RuntimeError()])

    record = await contained(place, group, "RuntimeError")

    assert record.logged is group


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
@GROUPED
async def test_an_error_whose_class_only_answers_memory_error_is_contained_with_its_stack(
    place: str, grouped: bool
) -> None:
    error = CallsItselfOutOfMemory()
    assert isinstance(error, MemoryError) and not issubclass(type(error), MemoryError)
    raised = in_a_group(once_raised(error)) if grouped else error

    record = await contained(place, raised, "CallsItselfOutOfMemory")

    assert record.logged is raised
    assert record.handled is raised
    assert record.record_traceback
    assert error.__traceback__ is not None


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("place", "claimed"),
    [
        ("extract", ConfigurationError),
        ("verify", SessionRevoked),
        ("predicate", AuthorizationRefused),
        ("lookup", AuthorizationRefused),
    ],
)
@GROUPED
async def test_a_memory_error_whose_class_only_answers_a_refusal_is_logged_with_no_stack(
    place: str, claimed: type[BaseException], grouped: bool
) -> None:
    error = once_raised(CallsItselfAnAnswer(claimed))
    assert isinstance(error, claimed) and not issubclass(type(error), claimed)

    record = await contained(place, in_a_group(error) if grouped else error, "CallsItselfAnAnswer")

    assert_logged_with_no_stack(record, error)


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize(
    "members",
    [(MemoryError, MemoryError), (MemoryError, RuntimeError), (RuntimeError, MemoryError)],
    ids=["two MemoryErrors", "a MemoryError first", "a MemoryError second"],
)
async def test_a_group_of_two_errors_is_contained_as_the_group(
    place: str, members: tuple[type[Exception], ...]
) -> None:
    group = ExceptionGroup("a task group", [member() for member in members])

    record = await contained(place, group, "ExceptionGroup")

    assert record.logged is group
    assert record.handled is group


class _KeepsTheGroup(logging.Handler):
    """At `emit`, every library frame on the call stack that holds an exception group."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.keeping: list[str] = []
        self.passed: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        frame: FrameType | None = sys._getframe()  # pyright: ignore[reportPrivateUsage]
        while frame is not None:
            if is_library(frame):
                self.passed.append(function_of(frame))
                self.keeping += [
                    where(frame, local)
                    for local, value in list(frame.f_locals.items())
                    if isinstance(value, GROUP_TYPES)
                ]
            frame = frame.f_back


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("place", "function"),
    [
        ("extract", "core.py:_extracted"),
        ("verify", "core.py:_verified"),
        ("predicate", "authz.py:permitted"),
        ("lookup", "authz.py:granted"),
    ],
)
async def test_no_local_keeps_the_group_while_its_one_memory_error_is_logged(
    place: str, function: str
) -> None:
    """The leaf is logged with nothing linked to it. The group still has its own frames, so the
    place that contains it lets the group go before the record is made."""
    group = in_a_group(once_raised(MemoryError()))
    library = logging.getLogger(LIBRARY_LOGGER)
    handler = _KeepsTheGroup()
    library.addHandler(handler)
    try:
        await contained(place, group, "MemoryError")
    finally:
        library.removeHandler(handler)

    assert function in handler.passed
    assert handler.keeping == []
