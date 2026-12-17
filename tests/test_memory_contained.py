"""What a request answers when a verifier, a rule or a membership lookup raises a `MemoryError`.

The dispatcher and the authorization gates contain an accident: they log it at `ERROR` and answer
the uniform refusal, whose `reason` names the accident's type. A `MemoryError` is answered the same
way, with the same status, reason, message and level: these rows pin all four at each of the four
places that contain one, through the dependency FastAPI calls.

A refusal raised on purpose keeps its own path whatever else its class derives from, a
`MemoryError` included, and so does a `MemoryError` that arrives as a task group's one leaf: the
group is what was raised, and the memory guard does not touch it. The last rows pin both.
"""

from __future__ import annotations

import logging
from typing import Any, TypeVar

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
from tests.emit_frames import watching
from tests.fakes import connection, resolver_of

UserModelT = TypeVar("UserModelT", bound=User)

HEADER = "x-memory"
CREDENTIAL = "memory-credential-0123456789abcdef"
REASON = "a rule of the application's"
SESSION: Session[User] = Session(user=User(id="u1"), expires_at=None, raw={})


class SessionRevokedOutOfMemory(SessionRevoked, MemoryError):
    """A deliberate refusal whose class also derives from `MemoryError`."""


class ConfigurationOutOfMemory(ConfigurationError, MemoryError):
    """A deployment fault whose class also derives from `MemoryError`."""


class RefusedOutOfMemory(AuthorizationRefused, MemoryError):
    """A rule's own refusal whose class also derives from `MemoryError`."""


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


async def left_the_request(verifier: Failing) -> BaseException:
    resolve = resolver_of(BetterAuth(verifiers=[verifier]).current_session())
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


async def left_the_gate(kind: str, error: BaseException) -> BaseException:
    auth = BetterAuth(verifiers=[Failing("verify", RuntimeError("not reached"))])
    try:
        if kind == "predicate":
            await auth.require(raising(error), reason=REASON)(session=SESSION)
        else:
            gate = auth.require_membership("org_id", looking_up(error), reason=REASON)
            await gate(org_id="org_a", session=SESSION)
    except BaseException as caught:  # noqa: BLE001 - the row is about what leaves, whatever it is
        return caught
    raise AssertionError("the gate let the request in")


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
async def test_a_refusal_that_is_also_a_memory_error_keeps_its_own_path_out_of_verify() -> None:
    raised = SessionRevokedOutOfMemory(reason="revoked on purpose")
    with watching([]) as emitted:
        left = await left_the_request(Failing("verify", raised))

    assert left is raised
    assert emitted == []


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["extract", "verify"])
async def test_a_deployment_fault_that_is_also_a_memory_error_keeps_its_own_path(
    method: str,
) -> None:
    raised = ConfigurationOutOfMemory("a fault the deployment must see")
    with watching([]) as emitted:
        left = await left_the_request(Failing(method, raised))

    assert left is raised
    assert emitted == []


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["predicate", "lookup"])
@pytest.mark.parametrize("grouped", [False, True], ids=["bare", "a group's one leaf"])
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
async def test_a_memory_error_as_a_group_s_one_leaf_in_a_verifier_is_logged_as_the_group(
    method: str,
) -> None:
    group = ExceptionGroup("a task group", [MemoryError()])
    with watching([]) as emitted:
        left = await left_the_request(Failing(method, group))

    assert type(left) is InvalidCredential
    assert (left.status_code, getattr(left, "reason", None)) == (
        401,
        f"MemoryError escaped Failing.{method}",
    )
    assert [(seen.message, seen.level, seen.logged) for seen in emitted] == [
        (f"Failing.{method} raised", logging.ERROR, group)
    ]
    assert group.__traceback__ is not None


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("kind", "what"),
    [("predicate", "authorization predicate"), ("lookup", "membership lookup")],
)
async def test_a_memory_error_as_a_group_s_one_leaf_in_a_rule_is_logged_as_the_group(
    kind: str, what: str
) -> None:
    group = ExceptionGroup("a task group", [MemoryError()])
    with watching([]) as emitted:
        left = await left_the_gate(kind, group)

    assert type(left) is NotAuthorized
    assert (left.status_code, getattr(left, "reason", None)) == (
        403,
        f"MemoryError escaped the {what}",
    )
    assert [(seen.message, seen.level, seen.logged) for seen in emitted] == [
        (f"the {what} raised", logging.ERROR, group)
    ]
    assert group.__traceback__ is not None
