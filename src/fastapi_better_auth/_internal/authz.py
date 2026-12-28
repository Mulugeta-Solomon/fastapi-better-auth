"""Authorization: what a session that is already verified is then allowed to do.

Two dependency builders, both composed on `current_session`, so authentication happens first and
exactly once and an unauthenticated request is a 401 that never reaches a rule. Both refuse with
`NotAuthorized` - one 403, one body, no challenge - and put why on the exception rather than on
the wire. A rule that must explain itself raises `AuthorizationRefused` on purpose, and that one -
held again to its own rules as it leaves the rule - reaches the client as built and logs nothing.

The rules themselves are the consumer's: a synchronous predicate over the session, and an
asynchronous membership lookup taking the resource id this request named. That is deliberate -
this library owns no database - and it puts consumer code inside a refusal path, so everything it
can do wrong is contained here: an answer that is not `True`, a missing `async`, an unexpected
`async`, and any exception at all.
"""

from __future__ import annotations

import inspect
import keyword
import logging
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeVar, cast

from fastapi import Depends
from pydantic import TypeAdapter, ValidationError

from .best_effort import best_effort
from .containment import caught_as, starved_leaf, unwrapped
from .errors import (
    AuthorizationRefused,
    BetterAuthError,
    ConfigurationError,
    NotAuthorized,
    SessionError,
    judge_refusal,
)
from .frameless import frameless
from .models import Session, User, UserId
from .own_frames import empty_own_frames
from .reasons import safe_label
from .unavailable import UnavailablePolicy

logger = logging.getLogger("fastapi_better_auth")

UserModelT = TypeVar("UserModelT", bound=User)
GrantT = TypeVar("GrantT")

Dependency = Callable[..., Awaitable[Any]]
Predicate = Callable[[Session[Any]], Any]
Member = Callable[[str, Session[Any]], Any]

SESSION_PARAM = "session"
RESERVED = frozenset({SESSION_PARAM, "connection"})
"""Names this dependency uses itself; binding the resource id to one would shadow the session."""

PREDICATE = "authorization predicate"
LOOKUP = "membership lookup"
HONOURED: tuple[type[BaseException], ...] = (BetterAuthError, SessionError)
ANSWERS: tuple[type[BaseException], ...] = (*HONOURED, AuthorizationRefused)
DROPPED: Any = None
"""What a dependency rebinds the session, the id and the grant to once it is done with them."""

RESOURCE_ID: TypeAdapter[str] = TypeAdapter(UserId)
"""One spelling of the id rules: the same `UserId` a `User.id` is validated against."""

ASYNC_PREDICATE = (
    "require(predicate, ...) was given an async predicate. A coroutine object is truthy but is"
    " never True, so every request would be refused - permanently, and indistinguishably from a"
    " policy that simply says no. Declare it with `def`; work that has to await belongs in"
    " require_membership's lookup."
)
SYNC_LOOKUP = (
    "require_membership(..., member, ...) was given a callable that did not return an awaitable."
    " Declare it with `async def`. A value returned from a plain `def` would reach the route as"
    " the grant, so a missing keyword would decide the authorization answer."
)


@dataclass(frozen=True, slots=True)
class Membership(Generic[UserModelT, GrantT]):
    """What `BetterAuth.require_membership` hands a route once membership is established.

    Three things, and deliberately not just the session: the route almost always needs the grant
    the lookup found - a role, a row, a set of scopes - and re-deriving it inside the handler
    would mean asking the same question twice and risking two different answers.

    Attributes:
        session: The verified session, typed on the user model the gate was built with.
        resource_id: The id this request named, exactly as FastAPI resolved it from the path or
            the query - never a value read back out of the session.
        grant: Whatever the membership lookup answered. `None` and `False` never reach here;
            they are the refusal. Any other value, falsy or not, is a grant.

    Immutable, so a route body cannot edit the authorization answer it was given and pass it on.
    """

    session: Session[UserModelT]
    resource_id: str
    grant: GrantT


def require_dependency(
    current: Dependency, predicate: object, reason: object, unavailable: UnavailablePolicy
) -> Dependency:
    """The dependency `BetterAuth.require` returns: the session, gated on one rule."""
    rule = _validated_predicate(predicate)
    text = _validated_reason(reason, "require")

    async def authorized(session: Session[Any] = Depends(current)) -> Session[Any]:
        starved: MemoryError | None = None
        try:
            try:
                if permitted(rule, session, unavailable):
                    return session
                raise NotAuthorized(reason=f"{text} refused for user {session.user.id}")
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            session = DROPPED
            starved = None

    return authorized


def membership_dependency(
    current: Dependency,
    id_param: object,
    member: object,
    reason: object,
    unavailable: UnavailablePolicy,
) -> Dependency:
    """The dependency `BetterAuth.require_membership` returns.

    The resource id is a parameter of the returned dependency whose *name* is configuration, so
    the binding is written into `__signature__`: FastAPI reads a dependency's parameters through
    `inspect.signature`, which honours it, and then resolves the name from the route's path when
    the path declares one and from the query string when it does not.
    """
    name = _validated_id_param(id_param)
    lookup = _validated_member(member)
    text = _validated_reason(reason, "require_membership")

    async def authorized(**values: Any) -> Membership[Any, Any]:
        starved: MemoryError | None = None
        session = resource_id = grant = DROPPED
        try:
            try:
                session = cast("Session[Any]", values[SESSION_PARAM])
                resource_id = cast("str", values[name])
                if not _usable(resource_id):
                    raise NotAuthorized(reason=_unusable(text, session, name, resource_id))
                grant = await granted(lookup, resource_id, session, unavailable)
                if grant is None or grant is False:
                    raise NotAuthorized(reason=_no_membership(text, session, name, resource_id))
                return Membership(session=session, resource_id=resource_id, grant=grant)
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            values = session = resource_id = grant = DROPPED
            starved = None

    carrier: Any = authorized
    carrier.__signature__ = _binding(name, current)
    return authorized


def permitted(predicate: Predicate, session: Session[Any], unavailable: UnavailablePolicy) -> bool:
    """Ask the rule, and hold it to an answer that is exactly `True`.

    `if predicate(...)` would admit every accidental truthy value a consumer can return - a
    database row, a non-empty error string, the coroutine object an `async def` predicate hands
    back - so the comparison is identity against `True` and everything else refuses.

    An `AuthServiceUnavailable` the rule raises takes the bridge's form (`unavailable`), as one a
    verifier raises does. Every other refusal is re-raised as itself.
    """
    starved: MemoryError | None = None
    try:
        answer = predicate(session)
    except BetterAuthError:
        raise
    except SessionError as refusal:
        failure = unavailable.replacing(refusal)
        if failure is None:
            raise
    except AuthorizationRefused as refusal:
        failure = _resolved(unwrapped(refusal), PREDICATE, unavailable)
    except MemoryError as exc:
        starved = failure = exc  # `failure` bound on every path, for the checker; replaced below
    except Exception as exc:  # noqa: BLE001 - see _contained: a 500 here is the leak
        failure = unwrapped(exc)
        starved = starved_leaf(failure, ANSWERS)
        if starved is None:
            failure = _resolved(failure, PREDICATE, unavailable)
    else:
        return _exactly_true(answer)
    if starved is not None:
        failure = _contained_frameless(starved, PREDICATE)
        starved = None
    # Decided inside the handler (so _contained logs the accident), raised outside it: raised in
    # there, even `from None` keeps the rule's exception - detail, headers - on __context__.
    # Dropped once raised: this frame is on the logged traceback, which would keep the refusal.
    try:
        raise failure from None
    finally:
        del failure


async def granted(
    member: Member, resource_id: str, session: Session[Any], unavailable: UnavailablePolicy
) -> Any:
    """Run the consumer's membership query under the same containment the dispatcher uses.

    The whole call is inside the `try`, not just the `await`: a plain `def` that raises before
    returning its coroutine does that work synchronously, and a containment wrapping only the
    `await` would never see it (D-064). An `AuthServiceUnavailable` takes the bridge's form, as
    in `permitted`.
    """
    starved: MemoryError | None = None
    try:
        answer = member(resource_id, session)
        if not inspect.isawaitable(answer):
            raise ConfigurationError(SYNC_LOOKUP)
        return await answer
    except BetterAuthError:
        raise
    except SessionError as refusal:
        failure = unavailable.replacing(refusal)
        if failure is None:
            raise
    except AuthorizationRefused as refusal:
        failure = _resolved(unwrapped(refusal), LOOKUP, unavailable)
    except MemoryError as exc:
        starved = failure = exc  # `failure` bound on every path, for the checker; replaced below
    except Exception as exc:  # noqa: BLE001 - see _contained: a 500 here is the leak
        failure = unwrapped(exc)
        starved = starved_leaf(failure, ANSWERS)
        if starved is None:
            failure = _resolved(failure, LOOKUP, unavailable)
    if starved is not None:
        failure = _contained_frameless(starved, LOOKUP)
        starved = None
    try:
        raise failure from None  # outside the handler, and dropped once raised, as in `permitted`
    finally:
        del failure


def _exactly_true(answer: object) -> bool:
    if inspect.isawaitable(answer):
        _close(answer)
        raise ConfigurationError(ASYNC_PREDICATE)
    return answer is True


def _resolved(leaf: BaseException, what: str, unavailable: UnavailablePolicy) -> BaseException:
    """Decide whether an escaping exception is an answer or an accident (D-066).

    `leaf` is what `unwrapped` gave for it. The one place an `AuthorizationRefused` is honoured,
    bare or as a group's single leaf - and so the one place it is checked as it now is rather
    than as it was built (D-337).
    """
    if caught_as(leaf, HONOURED):
        return unavailable.replacing(leaf) or leaf
    if caught_as(leaf, AuthorizationRefused):
        return _answered(leaf, what)
    return _contained(leaf, what)


def _answered(refusal: AuthorizationRefused, what: str) -> BaseException:
    """The refusal itself if it still keeps its rules, else the uniform one.

    Logged without a traceback: that would render `str(refusal)`, which carries the `detail`.
    """
    verdict = judge_refusal(refusal.status_code, refusal.headers)
    if verdict.breach is None:
        refusal.headers = verdict.headers
        return refusal
    name = type(refusal).__name__
    with best_effort:
        logger.error(
            "the %s refused with %s, but %s; answered as the uniform refusal",
            what,
            name,
            verdict.breach,
        )
    return NotAuthorized(reason=f"{name} from the {what} was not honoured: {verdict.breach}")


def _contained(exc: BaseException, what: str) -> NotAuthorized:
    """Turn an escaping exception into the uniform refusal, and log the real one.

    A 500 is the one request-time answer a client can tell apart from every other, and under a
    debug handler its body is a traceback out of this request's frames - which hold the session,
    and in cookie mode the raw token with it. Operators still get the whole traceback, through
    the log. The `reason` names the exception's type and not its message: that message is the
    consumer's own text and may hold anything at all.
    """
    accident = sys.exc_info()[1]
    empty_own_frames(accident)
    with best_effort.beside(accident):
        logger.exception("the %s raised", what)
    return NotAuthorized(reason=f"{type(exc).__name__} escaped the {what}")


def _contained_frameless(failure: MemoryError, what: str) -> NotAuthorized:
    """`_contained` for a memory failure, called once the handler that caught it is left.

    Its traceback and its links come off first, so the record carries no traceback and no linked
    error, and nothing is being handled while it is emitted.
    """
    frameless(failure)
    with best_effort:
        logger.error("the %s raised", what, exc_info=failure)
    return NotAuthorized(reason=f"{type(failure).__name__} escaped the {what}")


def _binding(name: str, current: Dependency) -> inspect.Signature:
    return inspect.Signature(
        parameters=[
            inspect.Parameter(name, inspect.Parameter.KEYWORD_ONLY, annotation=str),
            inspect.Parameter(
                SESSION_PARAM,
                inspect.Parameter.KEYWORD_ONLY,
                annotation=Session[Any],
                default=Depends(current),
            ),
        ]
    )


def _close(answer: object) -> None:
    """A coroutine nobody awaits is a warning of its own; close it before refusing."""
    if inspect.iscoroutine(answer):
        answer.close()


def _usable(resource_id: str) -> bool:
    try:
        RESOURCE_ID.validate_python(resource_id)
    except ValidationError:
        return False
    return True


def _no_membership(text: str, session: Session[Any], name: str, resource_id: str) -> str:
    label = safe_label(resource_id)
    return f"{text}: no membership for user {session.user.id} in {name}={label}"


def _unusable(text: str, session: Session[Any], name: str, resource_id: str) -> str:
    label = safe_label(resource_id)
    return f"{text}: unusable {name}={label} for user {session.user.id}; nothing was looked up"


def _validated_predicate(predicate: object) -> Predicate:
    if not callable(predicate):
        raise ConfigurationError(
            "require(predicate, ...) takes a synchronous callable that is handed the Session and"
            " answers True to allow the request; got"
            f" {type(predicate).__name__}, which is not callable."
        )
    return cast("Predicate", predicate)


def _validated_member(member: object) -> Member:
    if not callable(member):
        raise ConfigurationError(
            "require_membership(id_param, member, ...) takes an async callable that is handed the"
            " resource id and the Session and answers the grant, or None for no membership; got"
            f" {type(member).__name__}, which is not callable."
        )
    return cast("Member", member)


def _validated_reason(reason: object, where: str) -> str:
    if not isinstance(reason, str) or not reason.strip():
        raise ConfigurationError(
            f"{where}(..., reason=...) must name the rule in your own words. It is the whole of"
            " what an operator reads when this gate refuses a request - it reaches .reason, a"
            f" registered handler and your logs, and never the client; got {reason!r}."
        )
    return reason


def _validated_id_param(id_param: object) -> str:
    if not isinstance(id_param, str) or not id_param.isidentifier() or keyword.iskeyword(id_param):
        raise ConfigurationError(
            "require_membership(id_param, ...) takes the name FastAPI should bind this request's"
            " resource id to, such as 'org_id'. It becomes a parameter of the dependency, so it"
            f" has to be a Python identifier and not a keyword; got {id_param!r}."
        )
    if id_param in RESERVED:
        raise ConfigurationError(
            f"require_membership(id_param=...) may not be {id_param!r}: this dependency declares"
            f" that name itself, so the resource id would shadow {SESSION_PARAM!r}. Name the"
            " parameter after the resource, such as 'org_id'."
        )
    return id_param
