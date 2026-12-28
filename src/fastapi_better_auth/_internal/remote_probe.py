"""The boot probe: what a get-session deployment can honestly be checked for before it serves.

Mode C's entire outcome mapping rests on one contract - `GET /api/auth/get-session` answers **200
with a literal `null` body** for an unauthenticated request. The probe is one bare GET, no Cookie,
that proves exactly that, and each rung is written knowing what it does and does not prove:

1. **Reachable.** A transport failure is a reachability fact, transient, and does not by itself
   mean the deployment is misconfigured. It does NOT prove the deployment stays reachable.
2. **200.** A 404/405 here is the single most common misconfiguration - the wrong `base_path`. It
   does NOT prove a later request will be 200.
3. **`application/json`.** A proxy serving an HTML login page instead would make Mode C map every
   anonymous request to `AuthServiceUnavailable` forever. It does NOT prove the body is well-formed.
4. **The body is exactly `null`.** This is the load-bearing rung: it is the 200-null contract
   itself. It does NOT prove an *authenticated* request returns a well-shaped document (only a live
   cookie can, and the probe has none).
5. **The dead-jar detector.** A bare request that comes back carrying a *session document* means
   the transport is replaying a retained cookie - a distinct fault naming the transport, not the
   deployment.

Then a second request carries `Authorization: Bearer <a manufactured random token>`, no cookie. A
bearer plugin in the permissive `requireSignature: false` posture signs that token itself, finds no
session and clears the session cookie; in the strict one it ignores the header. So a cookie set by
this answer *and not by the bare one* is the acceptance. The bare answer is the control: what a proxy
adds to every answer is in both. Cookies are told by name, whatever the name - a verifier with the
wrong prefix would otherwise read a permissive server as strict - and no value is read
(`set_cookie.py`). What it does NOT prove: that Mode C is insecure - Mode C forwards a cookie and
never a bearer, and the cookie path always verifies upstream. The hazard is about *other* consumers
of a leaked raw token.

That rung has two settings, and `refuse_unsigned_bearer` picks between them. **Off** (the default)
it is advisory: one `logger.warning` per process, NEVER a refusal, and its own transport failure is
swallowed - the posture is the operator's to set. **On** it is a rung like the four above: an
accepted token is a `ConfigurationError` naming the one-line upstream fix, an answer that shows
neither posture (anything but `200` with `null`) is one too, and its own reachability failure
surfaces as `AuthServiceUnavailable` the way rung 1's does, so a transient outage is retried rather
than remembered as a verdict. Neither setting replays a real credential or acts as a kill switch at
request time.

**No new cookie is evidence only where one would have been seen.** A proxy can remove `set-cookie`,
and the `customSession` plugin of Better Auth before 1.7.8 does not pass on what goes with a `null`.
So on, and with a secret, a third request carries a cookie this library signs for a made-up token.
Better Auth clears that in either posture, and if the answer does not set that name again the server
is refused: its posture cannot be proven. The answer has to be `200` with `null` too. Without a secret
there is no such control, and the pass is logged as one that nothing controlled. The limit: anything
on the way that treats a request with `Authorization` differently from one with a cookie hides the
posture, with `secret=` or without.

The probe raises `ConfigurationError` for a contract failure (permanent: a redirect, a `4xx` other
than the three below, a non-JSON or non-null body, a dead jar) and `AuthServiceUnavailable` for a
reachability failure (transient); the caller decides whether a reachability failure stops startup or
is retried lazily.

**Not every status is an answer.** `408`, `425`, `429` and every `5xx` say the upstream could not
answer *right now* - it is restarting, overloaded or rate-limiting - which proves nothing about the
contract either way. Remembering one as a contract verdict would turn a few seconds of upstream
restart into an outage lasting until the process restarts, so each is a reachability failure like a
timeout: `AuthServiceUnavailable`, retried on the caller's window, never remembered. The same holds
for the bearer rung when it refuses, because there a transient status leaves the posture unproven -
but only for an answer that sets no new cookie. A new cookie on the manufactured-bearer request can
be the permissive posture's evidence whatever status sits beside it, so under
`refuse_unsigned_bearer` it takes precedence: a `503` that sets one is the remembered
`ConfigurationError`, not an outage. Only beside a `200` with `null` does that error say what the
bearer plugin is set to: with any other answer, something else can have set the cookie.
Every other status that is not `200` remains a contract failure, one that is no number
included: a transport that hands one over is a fault of the deployment. The transient line is
logged at most once per `outage` latch the caller passes, naming the status and its class and never
the body.
A probe that got no answer at all is said by the caller's `UpstreamOutage` instead, and only where it
refuses: the advisory rung's own failure refuses nobody.
"""

from __future__ import annotations

import json
import logging
import secrets
import string
from dataclasses import dataclass
from typing import Any, cast

from .best_effort import best_effort
from .errors import AuthServiceUnavailable, BetterAuthError, ConfigurationError, SessionError
from .once import Once, OnceByKey
from .reasons import safe_label, status_label, status_number
from .remote_outage import UpstreamOutage
from .remote_response import JSON_MEDIA_TYPES, is_cacheable_null
from .set_cookie import UNREADABLE, cookie_mark, set_cookie_marks
from .shared_secret import SharedSecret
from .signing import signed_cookie_value
from .stores.session_document import parse_session_document
from .transport import (
    ContentEncodingRejected,
    ResponseTooLarge,
    Transport,
    TransportResponse,
    failure_name,
)

logger = logging.getLogger("fastapi_better_auth")

ACCEPT_JSON = "application/json"
SET_COOKIE = "set-cookie"
AUTHORIZATION = "authorization"
COOKIE = "cookie"
PROBE_MARKER = "probe"
MANUFACTURED_TOKEN_LENGTH = 32
MADE_UP_BEARER = "a manufactured bearer token"
TOKEN_ALPHABET = string.ascii_letters + string.digits
ROUTING_STATUSES = frozenset({404, 405, 415})
TRANSIENT_STATUSES = {408: "request timeout", 425: "too early", 429: "rate limited"}
"""The `4xx` answers that mean "not now" rather than "no": each status, and the class a line names."""
SERVER_ERROR = "server error"
SERVER_ERRORS = range(500, 600)

_advised = Once()
_uncontrolled = OnceByKey()
"""By address: a pass is about one server, and a process can have a verifier for each of two."""


async def run_probe(
    transport: Transport,
    *,
    uri: str,
    max_bytes: int,
    refuse_unsigned_bearer: bool = False,
    keyring: tuple[SharedSecret, ...] = (),
    cookie_name: str = "",
    outage: Once | None = None,
    unreachable: UpstreamOutage | None = None,
) -> None:
    """Prove the deployment honours the 200-null contract, then check `requireSignature`.

    Args:
        transport: The HTTP boundary every request goes out through.
        uri: The pinned get-session URI.
        max_bytes: The largest body any of them will read.
        refuse_unsigned_bearer: Whether the bearer rung refuses a permissive upstream posture
            (`True`) or logs one advisory warning per process and serves (`False`, the default -
            the pre-gate behaviour, so an older caller of this internal entry point is unchanged).
        keyring: The secrets the verifier was given, for the control under
            `refuse_unsigned_bearer`; with none, a pass is logged as not controlled.
        cookie_name: The one cookie name the verifier reads, which the control is sent under.
        outage: The latch that decides whether a transient status is logged. The verifier passes
            one per instance, so an outage spanning many retry windows is one line; `None` (the
            raw one-shot `probe()`) logs nothing and leaves the raised error to its caller.
        unreachable: Told why a probe that refuses got no answer. The verifier passes it when the
            probe runs with a request, whose client learns nothing; `None` (`probe()` and
            `prepare()`, which raise to the application) logs nothing.

    Raises:
        ConfigurationError: A contract failure - a redirect or a `4xx` other than `408`, `425`
            and `429`, a non-JSON body, a body that is not literally `null`, a session document
            from a bare request (the dead-jar detector), or an answer whose status is no `int`,
            which only a `Transport` of your own can give; and, under `refuse_unsigned_bearer`, an
            upstream that accepts an unsigned bearer, or whose answer to one shows neither posture
            (anything but `200` with `null` and the transient statuses), or that does not set the
            control's signed cookie again. Permanent facts about the deployment.
        AuthServiceUnavailable: A reachability failure - a timeout, a refused connection, an
            oversized or content-encoded answer, or a transient status (`408`, `425`, `429`, any
            `5xx`). Transient.
    """
    response = await _probe_get(transport, uri, {"accept": ACCEPT_JSON}, max_bytes, unreachable)
    try:
        _refuse_transient(status_number(response.status_code), uri, outage)
        _assert_null_contract(response, uri, transport)
        bare = _read(response).marks
    finally:
        # D-094: an answer to a bare request can still name a session token (a replayed jar),
        # and both refusals above, or an interrupt while the line is written, leave through here.
        del response
    await _advise(
        transport,
        uri=uri,
        max_bytes=max_bytes,
        bare=bare,
        refuse=refuse_unsigned_bearer,
        outage=outage,
        unreachable=unreachable,
    )
    if not refuse_unsigned_bearer:
        return
    if keyring:
        await _prove_the_control(
            transport,
            uri=uri,
            max_bytes=max_bytes,
            bare=bare,
            keyring=keyring,
            cookie_name=cookie_name,
            outage=outage,
            unreachable=unreachable,
        )
    else:
        _say_that_nothing_controlled_it(uri)


def transient_class(status: int) -> str | None:
    """The class of a status that means the upstream could not answer now, or `None`."""
    if status in SERVER_ERRORS:
        return SERVER_ERROR
    return TRANSIENT_STATUSES.get(status)


@dataclass(frozen=True, slots=True)
class _Reading:
    """What the rungs after the bare request keep of an answer."""

    status: int | None
    null: bool
    """Whether it is `200` with a JSON `null`, the answer to a request that has no session."""
    marks: frozenset[bytes]
    """The cookies it set, by `set_cookie_marks`."""


def _read(response: TransportResponse) -> _Reading:
    try:
        return _Reading(
            status_number(response.status_code),
            _is_null(response),
            set_cookie_marks(response.headers.get(SET_COOKIE)),
        )
    finally:
        del response  # D-094: what upstream answered can name a session token.


def _is_null(response: TransportResponse) -> bool:
    """`is_cacheable_null`, and false for what cannot be read: a `Transport` of the operator's own
    can hand over a content type that is no text or a body that is none, and the advisory half of
    the bearer rung refuses nobody."""
    try:
        return is_cacheable_null(response)
    except MemoryError:
        raise  # It says nothing about the answer, and a verdict is remembered.
    except Exception:  # noqa: BLE001 - whatever it hands over, it is not null
        return False
    finally:
        del response  # D-094: as `_read`


def _refuse_transient(status: int | None, uri: str, outage: Once | None) -> None:
    """Raise `AuthServiceUnavailable` for a transient status, reporting it once per `outage`.

    `None`, a status that was no number, is not transient: the caller judges the answer.
    Only the status and the class this module names reach the reason and the line - never the
    body, which is whatever an overloaded proxy or a crashing server chose to send.
    """
    status_class = None if status is None else transient_class(status)
    if status_class is None:
        return
    if outage is not None and outage.fire():
        with best_effort:
            logger.warning(
                "get-session readiness probe answered %d (%s), so the upstream could not answer now;"
                " every request is refused as AuthServiceUnavailable until a probe passes, and the"
                " probe is retried on its own window. Not repeated for this verifier.",
                status,
                status_class,
            )
    raise AuthServiceUnavailable(
        reason=f"get-session readiness probe answered {status} ({status_class}), a transient"
        f" status; it is retried rather than remembered [{uri}]"
    )


def _assert_null_contract(response: TransportResponse, uri: str, transport: Transport) -> None:
    parsed: Any = None
    try:
        status = status_number(response.status_code)
        if status != 200:
            raise ConfigurationError(_status_message(status, uri))
        media = _media_type(response)
        if media not in JSON_MEDIA_TYPES:
            raise ConfigurationError(
                f"get-session at {uri} answered an anonymous request as {safe_label(media)}, not"
                " JSON; the 200-null contract Mode C rests on is not being honoured."
            )
        parsed = _decoded(response, uri)
        if parsed is None:
            return
        if isinstance(parsed, dict) and parse_session_document(
            cast("dict[str, Any]", parsed), PROBE_MARKER
        ):
            raise ConfigurationError(
                f"get-session at {uri} answered a bare request (no cookie) with a live session"
                f" document, which means {type(transport).__name__} is replaying a retained"
                " upstream cookie. The transport's jar must be shut; build one this library owns,"
                " or pass a dedicated client."
            )
        raise ConfigurationError(
            f"get-session at {uri} answered an anonymous request with a non-null body; the"
            " 200-null contract Mode C rests on is not being honoured."
        )
    finally:
        # D-094: a live document here names the replayed session's token.
        del response
        parsed = None


async def _advise(
    transport: Transport,
    *,
    uri: str,
    max_bytes: int,
    bare: frozenset[bytes],
    refuse: bool,
    outage: Once | None,
    unreachable: UpstreamOutage | None,
) -> None:
    """The bearer posture rung: advisory by default, refusing under `refuse_unsigned_bearer`.

    Advisory, it swallows every failure of its own and warns once per process. Refusing, it is a
    rung like the four before it: its own failures propagate (so a reachability failure or a
    transient status stays an `AuthServiceUnavailable` the caller can retry - an unproven posture
    must not pass the probe) and an accepted token is a `ConfigurationError`, as is an answer that
    shows neither posture. A cookie the answer sets and `bare` does not is judged first, so an answer
    with one is never retried away. Beside a `200` with `null` it is the acceptance.

    Args:
        bare: The marks of the cookies the bare answer set, which are nothing to do with the token.
    """
    token = _made_up_token()
    headers = {"accept": ACCEPT_JSON, AUTHORIZATION: f"Bearer {token}"}
    try:
        answer = _read(
            await _probe_get(transport, uri, headers, max_bytes, unreachable if refuse else None)
        )
    except (BetterAuthError, SessionError):
        if refuse:
            raise
        return
    finally:
        headers.clear()
        token = ""
    if answer.marks <= bare:
        if refuse:
            _refuse_unjudged(answer, uri, outage, sent=MADE_UP_BEARER)
        return
    if refuse and not answer.null:
        raise ConfigurationError(_unknown_posture_message(answer, uri, MADE_UP_BEARER))
    if refuse:
        raise ConfigurationError(_unsigned_bearer_message(uri))
    if _advised.fire():
        with best_effort:
            logger.warning(
                "get-session accepted a manufactured bearer token and set a session cookie, so the"
                " bearer plugin is at its default requireSignature: false. A raw session token is then"
                " a bearer credential, so a token in a log, dump or backup is a credential leak. The"
                " one-line fix upstream is bearer({ requireSignature: true }). Advisory only: Mode C"
                " forwards a cookie, never a bearer."
            )


def _made_up_token() -> str:
    """A token shaped like a session's that is in no database."""
    return "".join([secrets.choice(TOKEN_ALPHABET) for _ in range(MANUFACTURED_TOKEN_LENGTH)])


async def _prove_the_control(
    transport: Transport,
    *,
    uri: str,
    max_bytes: int,
    bare: frozenset[bytes],
    keyring: tuple[SharedSecret, ...],
    cookie_name: str,
    outage: Once | None,
    unreachable: UpstreamOutage | None,
) -> None:
    """Prove that a cookie which Better Auth sets in answer to a cookie would have been seen here.

    The bearer rung passes a server that set no new cookie, and a server whose cookie does not arrive
    looks the same. Better Auth clears a signed cookie of a session that does not exist in either
    posture, so the name it was sent under has to be set again by the answer. The name is all that is
    read, not that its value is empty. Any one secret will do: the others may be on their way in or
    out of a rotation.

    What it sends is signed with the real secret, so it is held to the rules of a real cookie: only
    the header dict has it, which is emptied in `_probe_get` and again here.
    """
    headers: dict[str, str] = {}
    try:
        for secret in keyring:
            headers = {
                "accept": ACCEPT_JSON,
                COOKIE: f"{cookie_name}={signed_cookie_value(secret, _made_up_token())}",
            }
            answer = _read(await _probe_get(transport, uri, headers, max_bytes, unreachable))
            _refuse_unjudged(answer, uri, outage, sent="a signed cookie")
            if cookie_mark(cookie_name) in answer.marks - bare:
                return
        raise ConfigurationError(_unproven_message(uri, cookie_name))
    finally:
        headers.clear()


def _say_that_nothing_controlled_it(uri: str) -> None:
    """Said where the probe passes, so a probe that is refused and tried again does not say it."""
    if _uncontrolled.fire(uri):
        with best_effort:
            logger.warning(
                "RemoteVerifier(refuse_unsigned_bearer=True) passed get-session at %s without a"
                " control: a server that accepts an unsigned bearer token looks the same where its"
                " set-cookie does not arrive, as behind a proxy that removes it or with the"
                " customSession plugin of Better Auth before 1.7.8. Give RemoteVerifier the"
                " server's secret= to have the probe tell them apart.",
                uri,
            )


def _refuse_unjudged(answer: _Reading, uri: str, outage: Once | None, *, sent: str) -> None:
    """Refuse an answer to `sent` from which nothing can be concluded.

    `get-session` answers `200` with `null` to a token or a cookie of no session. Anything else came
    from elsewhere: a proxy, or a plugin of Better Auth that reads the same header, as the API-key
    plugin can. It says nothing about the bearer plugin. A cookie with no name to read cannot be told
    from one the bare answer set too.
    """
    _refuse_transient(answer.status, uri, outage)
    if not answer.null or UNREADABLE in answer.marks:
        raise ConfigurationError(_unknown_posture_message(answer, uri, sent))


def _unsigned_bearer_message(uri: str) -> str:
    return (
        f"get-session at {uri} accepted a manufactured bearer token and set a session cookie, so"
        " the bearer plugin upstream is at its default requireSignature: false. A raw session"
        " token is then a bearer credential, so a token in a log, dump or backup is a credential"
        " leak. RemoteVerifier(refuse_unsigned_bearer=True) makes that a refusal rather than a"
        " warning: fix it upstream with bearer({ requireSignature: true }), or drop the flag to go"
        " back to the advisory warning."
    )


def _unproven_message(uri: str, cookie_name: str) -> str:
    return (
        f"get-session at {uri} was sent a cookie signed with secret= for a session that does not"
        " exist and did not set it again, or sets it on every answer, so"
        " RemoteVerifier(refuse_unsigned_bearer=True) cannot see whether an unsigned bearer token is"
        " accepted. Check that secret= is the server's own"
        f" secret; that the server names its session cookie {cookie_name!r} (cookie_name=,"
        " secure_prefix=, secure_cookies=); that Better Auth is 1.7.8 or later if it runs the"
        " customSession plugin; that no proxy removes set-cookie; and that a Transport of your own"
        " hands over every set-cookie line, joined with commas. Or drop the flag to go back to the"
        " advisory check."
    )


def _unknown_posture_message(answer: _Reading, uri: str, sent: str) -> str:
    if answer.null:
        said = " with a set-cookie in which no cookie name can be read"
    elif answer.status == 200:
        said = " with something other than null as application/json"
    else:
        said = ""
    if answer.null:
        look = (
            "Look for what sets a cookie without a name or, with a Transport of your own, for a"
            " set-cookie that it does not hand over as text."
        )
    else:
        look = (
            "The bare request was answered 200 with null, so look for what treats a request with a"
            " credential differently: something in front of Better Auth, or a plugin of its own that"
            " reads the same header, as the API-key plugin can."
        )
    return (
        f"get-session answered {status_label(answer.status)}{said} at {uri} to {sent}, which"
        " does not show whether an unsigned bearer token is accepted, so"
        f" RemoteVerifier(refuse_unsigned_bearer=True) refuses the server. {look} Or drop the flag to"
        " go back to the advisory check."
    )


async def _probe_get(
    transport: Transport,
    uri: str,
    headers: dict[str, str],
    max_bytes: int,
    unreachable: UpstreamOutage | None,
) -> TransportResponse:
    """Fetch the probe, translating every reachability failure to `AuthServiceUnavailable`.

    Raised `from None`: a transport error may carry the outbound request, and though this request
    holds no real credential the house rule keeps it off the chain uniformly. The header dict is
    scrubbed in `finally` - the advisory rung carries a manufactured bearer token.

    A custom transport's own `AuthServiceUnavailable` is raised again as the same object, and is
    said by its class: its words are not this library's. Nothing is said inside the handler, where a
    log handler would find the transport's exception in flight.
    """
    failure: AuthServiceUnavailable | None = None
    own = False
    try:
        try:
            return await transport.get(uri, headers=headers, max_bytes=max_bytes)
        except AuthServiceUnavailable as refusal:
            own = True
            cause = _could_not_reach(refusal)
            failure = refusal
        except (BetterAuthError, SessionError):
            raise
        except TimeoutError:
            cause = "the readiness probe timed out"
            failure = AuthServiceUnavailable(
                reason=f"get-session readiness probe timed out [{uri}]"
            )
        except ResponseTooLarge:
            cause = "the readiness probe's answer is over the byte cap"
            failure = AuthServiceUnavailable(
                reason=f"get-session readiness probe answered a body over the {max_bytes}-byte cap"
            )
        except ContentEncodingRejected:
            cause = "the readiness probe's answer has a content encoding"
            failure = AuthServiceUnavailable(
                reason="get-session readiness probe answered a content encoding after identity"
            )
        except Exception as exc:  # noqa: BLE001 - a transport failure or a third-party error
            cause = _could_not_reach(exc)
            failure = AuthServiceUnavailable(
                reason=f"get-session readiness probe could not reach [{failure_name(exc)}] {uri}"
            )
        if unreachable is not None:
            unreachable.failed(cause)
        if own:
            raise failure  # with the links the transport gave it
        raise failure from None
    finally:
        failure = None
        headers.clear()


def _could_not_reach(error: Exception) -> str:
    return f"the readiness probe could not reach it ({failure_name(error)})"


def _status_message(status: int | None, uri: str) -> str:
    label = status_label(status)
    if status in ROUTING_STATUSES:
        return (
            f"get-session answered {label} at {uri}; check that base_path= names where Better"
            " Auth is mounted."
        )
    return (
        f"get-session answered {label} at {uri}; an anonymous request must answer 200 with a"
        " null body for Mode C to read it."
    )


def _media_type(response: TransportResponse) -> str:
    declared = response.headers.get("content-type", "")
    return declared.split(";")[0].strip().lower()


def _decoded(response: TransportResponse, uri: str) -> Any:
    # Raised OUTSIDE the except so `__context__` does not chain the JSONDecodeError, whose `.doc`
    # is the raw body (the house pattern, D-181).
    parsed: Any = None
    try:
        parsed = json.loads(response.content)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
        unreadable = True
    else:
        unreadable = False
    finally:
        del response  # D-094: as `remote_response._decoded`
    if unreadable:
        raise ConfigurationError(
            f"get-session at {uri} answered an anonymous request with a body that is not JSON;"
            " the 200-null contract Mode C rests on is not being honoured."
        ) from None
    return parsed
