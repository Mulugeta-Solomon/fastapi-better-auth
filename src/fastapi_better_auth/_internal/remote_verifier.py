"""Mode C: the Better Auth session cookie, verified by asking the Better Auth server itself.

`RemoteVerifier` takes the session cookie off the request and asks upstream whether it names a live
session, through `GET /api/auth/get-session`. It reads no database, no Redis, and - unless the
operator configures a secret for the local signature pre-check - no shared secret. Its whole
dependency is the 200-null contract (upstream answers `200` with a literal `null` for an
unauthenticated request) and the `{session, user}` shape of an authenticated one.

The pipeline order is the design, and every step through the fetch is pinned:

    isinstance -> resolve named cookie -> rung 1 (structural) -> CSRF -> rung 2 (keyring, only
    when a secret is configured) -> negative cache -> 429 latch -> _ready() (probe) -> limiter
    acquire (bounded) -> negative cache and 429 latch, again -> GET get-session -> outcome (Q3) ->
    token compare -> expiry -> ban -> parse_user

CSRF runs before the fetch and before rung 2 so a cross-site attacker cannot tell a 403 from a 401
and use the difference as an oracle. Rung 1 runs before CSRF only because a `SignedDoubleSubmit`
policy binds the CSRF token to the session token, which rung 1 is what extracts. Every step through
the 429 latch makes ZERO outbound calls by construction, so a cache hit, a latched instance, and
every pre-fetch refusal are all answered without touching the network.

The four gates before the fetch each buy one property. The **negative cache** refuses a cookie
upstream has just called dead without asking again. The **429 latch** stops hammering a bucket
upstream said we exhausted. Both are asked before the wait for a slot and again after it, so what
was learned meanwhile counts: of the requests that arrive together with one dead cookie, only those
in a slot before the first null is in make a call. **`_ready()`** runs the boot probe once and fails
closed until it passes - it sits after CSRF and every zero-outbound gate because the probe is itself
outbound. The **limiter** bounds how much of this process one stalled auth service can occupy.

The outbound request is built once at construction and never from anything on an incoming request
(D-010): the URI is `self._uri`, and the headers are a closed set of exactly `cookie` and `accept` -
never the inbound `Authorization`, `Host`, `Origin`, `X-Forwarded-*` or any other header. The
header dict holds a live credential and is scrubbed in `finally` (D-094), and every transport failure
is raised OUTSIDE the `except` with `from None`, because the underlying exception's `.request`
carries the forwarded cookie.

Internal module, public class: `RemoteVerifier` is exported from the package root (WP15), and
`prepare()` makes it a `PreparedVerifier` an operator wires into startup.
"""

from __future__ import annotations

import hmac
import re
import time
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any, TypeVar, cast

import anyio
from pydantic import SecretStr
from starlette.requests import HTTPConnection

from .cookie_parsing import (
    MAX_COOKIE_BYTES,
    MAX_COOKIE_HEADER_BYTES,
    MAX_COOKIE_PAIRS,
    accepted_cookie,
    cookie_pairs,
    parse_signed_value,
    resolve_named_cookie,
    unquoted_strictly,
)
from .cookie_verifier import DEFAULT_COOKIE_NAME, DEFAULT_SECURE_PREFIX
from .csrf import NO_FACTS, CsrfFacts, CsrfPolicy, enforce_policy, validated_policy
from .errors import (
    AuthServiceUnavailable,
    BetterAuthError,
    ConfigurationError,
    InvalidCredential,
    SessionError,
)
from .frameless import frameless
from .labels import cookie_source
from .models import Session, User
from .negative_cache import MAX_REMEMBERED_MISSES, NEGATIVE_TTL, NegativeCache
from .newest_first import NewestThenOldestLock
from .once import Once
from .parsing import parse_user
from .reasons import fingerprint
from .refusal_clock import RefusalClock, check_ban, check_expiry
from .remote_backoff import BackoffLatch
from .remote_config import (
    MAX_OUTBOUND_CONCURRENCY,
    QUEUE_TIMEOUT,
    validated_base_path,
    validated_cap,
    validated_clock,
    validated_concurrency,
    validated_cookie_name,
    validated_max_remembered,
    validated_negative_ttl,
    validated_optional_keyring,
    validated_prefix,
    validated_queue_timeout,
    validated_refuse_unsigned_bearer,
    validated_secure_cookies,
    validated_transport,
)
from .remote_outage import UpstreamOutage
from .remote_probe import run_probe
from .remote_response import is_cacheable_null, null_outcome, session_document_from
from .shared_secret import SharedSecret
from .signing import verify_signature
from .stores.records import StoredSession, StoredUser
from .transport import (
    ContentEncodingRejected,
    ResponseTooLarge,
    Transport,
    TransportResponse,
    failure_name,
)
from .urls import normalize_base_url

UserModelT = TypeVar("UserModelT", bound=User)

COOKIE_HEADER = "cookie"
ACCEPT_JSON = "application/json"
UPSTREAM_SESSION = "the session upstream returned"

DEFAULT_BASE_PATH = "/api/auth"
GET_SESSION_PATH = "/get-session"
GET_SESSION_QUERY = "?disableCookieCache=true&disableRefresh=true"
MAX_SESSION_BYTES = 65536
MAX_TOKEN_BYTES = 4096

PROBE_RETRY_INTERVAL = 10.0

COOKIE_OCTETS = re.compile(r"[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+")
"""RFC 6265 §4.1.1 `cookie-octet`, one or more: printable US-ASCII minus DQUOTE, `,`, `;` and `\\`.
No CTL, no whitespace, nothing above 0x7E - so nothing that could split or extend a header."""


class RemoteCredential:
    """What `extract` hands `verify`: the matched cookie pairs, and the CSRF snapshot.

    Frozen and repr-safe. `pairs` holds live cookie material, so the repr renders a count and never
    a value; `facts` renders itself safely. `verify` resolves the pairs into one value, forwards it,
    and reads the answer - the fetch is deferred to there so `extract` stays a cheap, non-raising
    presence check. Same shape as `CookieCredential`.
    """

    __slots__ = ("facts", "pairs")

    def __init__(self, *, pairs: tuple[tuple[str, str], ...], facts: CsrfFacts) -> None:
        object.__setattr__(self, "pairs", pairs)
        object.__setattr__(self, "facts", facts)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("RemoteCredential is immutable")

    def __repr__(self) -> str:
        return f"RemoteCredential(pairs=<{len(self.pairs)} redacted>, facts={self.facts!r})"


class RemoteVerifier:
    """Verifies a Better Auth session cookie by forwarding it to that server's get-session route.

    The mode to reach for when the FastAPI service can reach the Better Auth server over the network
    but does not share its database, its Redis, or (unless you opt in) its secret. Revocation is
    instant - `disableCookieCache=true` forces the authoritative read - at the cost of one HTTP call
    per verification that misses the local pre-filter.

        auth = BetterAuth(
            verifiers=[
                RemoteVerifier(
                    base_url="https://auth.example.com",
                    csrf=OriginCheck(allowed_origins=["https://app.example.com"]),
                )
            ]
        )

    **`csrf` is required and has no default.** Mode C reads a cookie, so it is a cookie mode, so a
    deployment with no cross-site answer must not be constructible (D-006).

    **The outbound request is pinned at construction (D-010).** The URI is
    `{base_url}{base_path}/get-session?disableCookieCache=true&disableRefresh=true`, and the headers
    are exactly `cookie` (the one the browser sent, under its own name, value verbatim) and `accept:
    application/json`. A value is forwarded only once it is all RFC 6265 cookie-octets, so no CR,
    LF, comma, whitespace or non-ASCII byte a client chose can reach the outbound header; anything
    else is refused like a malformed cookie with no upstream call. That is structure, not
    authenticity: without a secret, a well-formed forged cookie is still forwarded.
    Nothing is ever taken from the incoming request - not the `Authorization`
    header (forwarding it would let a client authenticate a bearer token this verifier never
    extracted), not `Origin`, `Host`, or any `X-Forwarded-*`.

    **The optional secret is a local pre-filter, not a signing key.** With `secret=`/`secrets=`
    configured, a forged or tampered cookie is refused locally with zero upstream calls; without one,
    the upstream verdict is unchanged - only a forged cookie then costs one call to reach `200 null`.
    Both are safe, so neither is legal (unlike `CookieVerifier`, which requires exactly one).

    Args:
        base_url: The Better Auth server's origin, canonicalized at construction; `http` only for
            loopback. Keyword-only, required.
        csrf: The cross-site request forgery policy. Required, keyword-only, no default.
        transport: The HTTP boundary. Defaults to a `HttpxTransport` built here, so a missing
            `httpx` stops the application from starting rather than surfacing on the first request;
            with only `httpx2` installed, pass `Httpx2Transport()`.
        secret: A single `SharedSecret` for the optional local signature pre-check. At most one of
            this and `secrets`; neither is legal.
        secrets: A keyring of `SharedSecret`s for a rotation. At most one of this and `secret`.
        cookie_name: The unprefixed cookie name Better Auth sets. Exactly one name is read - the
            `__Secure-`-prefixed form or this plain one, per `secure_cookies` - and that one name
            is the cookie `/docs` shows an Authorize field for. Better Auth never splits this
            cookie, so `${name}.0` is another cookie: it is neither read nor forwarded.
        secure_prefix: The prefix on the hardened cookie name, used only when `secure_cookies`.
        secure_cookies: Whether the single accepted name is the `__Secure-`-prefixed one. `True` by
            default, matching Better Auth's production default; never both names.
        base_path: The path Better Auth is mounted at, `'/api/auth'` by default, `''` for the root.
        concurrency: How many get-session calls may be in flight at once, 8 by default. A
            blast-radius and connection-pool bound, not the rate control - it keeps one stalled
            auth service from parking every worker task, and is not how fast upstream is asked.
        queue_timeout: Seconds to wait for an outbound slot before refusing, 2.0 by default. Covers
            the acquire only; the whole exchange is bounded by `queue_timeout` plus the transport's
            own deadline.
        negative_ttl: Seconds a `200 + null` verdict is remembered so that repeating a forged
            cookie does not cost an upstream call per request, 30.0 by default. Of copies that
            reach one worker process together, only those in a slot before the first null is in
            make a call. `0.0` disables the cache - safe, never a bypass.
        max_remembered: The most forged-cookie verdicts held at once, 1024 by default.
        max_bytes: The largest get-session body this verifier will read, 64 KiB by default.
        refuse_unsigned_bearer: Whether the boot probe's bearer rung *refuses* a Better Auth server
            whose `bearer` plugin is at its default `requireSignature: false`, `False` by default.
            Off, that rung logs one advisory warning per process and serves. On, it is a contract
            failure: `prepare()` raises `ConfigurationError` naming
            `bearer({ requireSignature: true })`, and a lazily-probed verifier raises on every
            request. With a `secret` or `secrets` as well, the probe signs a cookie of a session that
            does not exist and refuses a server that does not set it again, because there it could
            not have seen a permissive posture; without one, a server that passes is logged as not
            controlled. Only `prepare()` finds a wrong secret this way: on a request the signature
            check comes first, and refuses it. It reads the names of the cookies that come back,
            never a value, and never replays a real credential.
        clock: A monotonic clock, injected so the cache TTL, the backoff latch, the probe-retry
            window and the minute between two log lines about one cause are testable without
            sleeping. It never decides a refusal; `now` does.
        now: The wall clock the expiry and ban checks read, for a test to move; `None`, the
            default, is the real time. Not `clock`: that one counts monotonic seconds for caches
            and back-off, while this one is a date and decides only the two refusals. A callable
            returning an aware `datetime`, read once per check, which can only make this verifier
            stricter: expiry is checked against the later of the real time and `now()`, a ban's
            lapse against the earlier. Moving it forward expires sessions sooner, moving it back
            changes nothing, and it never shortens a ban - so left wired in production, the worst
            it can do is expire sessions early. For the same reason it cannot show a ban lapsing:
            have upstream answer a past `banExpires` for that. A `now()` that raises, or returns
            anything but an aware `datetime`, refuses the request (the uniform 401, with the
            exception logged at ERROR).

    Raises:
        ConfigurationError: For any unusable configuration, at construction: a `base_url` that is
            not an origin, a `csrf` that is `None` or not a `CsrfPolicy`, a `transport` that is not
            one, both of `secret`/`secrets`, a non-`SharedSecret` entry, a blank or illegal
            `cookie_name`/`secure_prefix`, a non-bool `secure_cookies` or `refuse_unsigned_bearer`,
            a malformed `base_path`, a
            `concurrency`/`queue_timeout`/`negative_ttl`/`max_remembered`/`max_bytes` out of range,
            a non-callable `clock`, or a `now` that is neither `None` nor callable.
    """

    def __init__(
        self,
        *,
        base_url: str,
        csrf: CsrfPolicy,
        transport: Transport | None = None,
        secret: SharedSecret | None = None,
        secrets: Sequence[SharedSecret] | None = None,
        cookie_name: str = DEFAULT_COOKIE_NAME,
        secure_prefix: str = DEFAULT_SECURE_PREFIX,
        secure_cookies: bool = True,
        base_path: str = DEFAULT_BASE_PATH,
        concurrency: int = MAX_OUTBOUND_CONCURRENCY,
        queue_timeout: float = QUEUE_TIMEOUT,
        negative_ttl: float = NEGATIVE_TTL,
        max_remembered: int = MAX_REMEMBERED_MISSES,
        max_bytes: int = MAX_SESSION_BYTES,
        refuse_unsigned_bearer: bool = False,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._origin = normalize_base_url(base_url)
        self._csrf = validated_policy(csrf, where="RemoteVerifier(csrf=...)")
        self._transport = validated_transport(transport)
        self._secrets = validated_optional_keyring(secret, secrets)
        self._cookie_name = validated_cookie_name(cookie_name)
        self._secure_prefix = validated_prefix(secure_prefix)
        self._secure_cookies = validated_secure_cookies(secure_cookies)
        self._base = (
            f"{self._secure_prefix}{self._cookie_name}"
            if self._secure_cookies
            else self._cookie_name
        )
        self._base_path = validated_base_path(base_path)
        self._concurrency = validated_concurrency(concurrency)
        self._queue_timeout = validated_queue_timeout(queue_timeout)
        self._max_bytes = validated_cap(max_bytes)
        self._refuse_unsigned_bearer = validated_refuse_unsigned_bearer(refuse_unsigned_bearer)
        self._clock = validated_clock(clock)
        self._refusal_clock = RefusalClock(now, owner="RemoteVerifier")
        self._uri = f"{self._origin}{self._base_path}{GET_SESSION_PATH}{GET_SESSION_QUERY}"
        self.credential_source = cookie_source(self._base)
        self._cache = NegativeCache(
            ttl=validated_negative_ttl(negative_ttl),
            max_remembered=validated_max_remembered(max_remembered),
            clock=self._clock,
        )
        self._backoff = BackoffLatch(clock=self._clock)
        # Built on first use (D-198), so it belongs to the backend that uses it. anyio would allow
        # it here too, but under a running loop it would be tied to that loop's backend at once.
        self._limiter_instance: anyio.CapacityLimiter | None = None
        self._probe_lock = NewestThenOldestLock()
        self._probed_ok = False
        self._contract_failure: str | None = None
        self._probe_attempted_at: float | None = None
        # Per instance, so two verifiers each report their own upstream; never re-armed, because a
        # probe that passes is terminal and nothing after it reads this.
        self._probe_outage = Once()
        self._outage = UpstreamOutage(uri=self._uri, clock=self._clock)

    @property
    def origin(self) -> str:
        """The canonical origin the get-session URI is built from."""
        return self._origin

    @property
    def uri(self) -> str:
        """The pinned get-session URI, built once and the only one this verifier fetches."""
        return self._uri

    @property
    def cookie_name(self) -> str:
        """The unprefixed cookie name this verifier was configured with. The name it reads and
        documents is `credential_source`'s: this one, or it behind `secure_prefix`."""
        return self._cookie_name

    @property
    def secure_prefix(self) -> str:
        """The prefix on the hardened cookie name."""
        return self._secure_prefix

    @property
    def secure_cookies(self) -> bool:
        """Whether the single accepted name is the `__Secure-`-prefixed one (`True`) or the plain."""
        return self._secure_cookies

    @property
    def refuse_unsigned_bearer(self) -> bool:
        """Whether the boot probe refuses an upstream `bearer` plugin at `requireSignature: false`."""
        return self._refuse_unsigned_bearer

    @property
    def csrf(self) -> CsrfPolicy:
        """The cross-site request forgery policy every unsafe request is measured against."""
        return self._csrf

    @property
    def transport(self) -> Transport:
        """The HTTP boundary get-session is fetched through."""
        return self._transport

    @property
    def secrets(self) -> tuple[SharedSecret, ...]:
        """The optional local pre-check keyring; empty when none is configured."""
        return self._secrets

    @property
    def remembered(self) -> int:
        """How many forged-cookie `200 + null` verdicts the negative cache currently holds."""
        return self._cache.remembered

    async def prepare(self) -> None:
        """Run the get-session readiness probe once, at startup, and fail closed if it cannot pass.

        Wire it through a lifespan handler - `FastAPI(lifespan=auth.lifespan)`, or
        `await auth.startup()` - so a deployment whose Better Auth server cannot honour the
        200-null contract, or cannot be reached at boot, stops the application from starting
        instead of refusing its first authenticated request. Idempotent.

        Two failure classes are handled differently. A **contract** failure - a redirect, a `4xx`
        other than `408`/`425`/`429`, a non-JSON or non-null body, a session document from a bare
        request, an answer whose status is no `int`, which only a `Transport` of your own can give,
        and under `refuse_unsigned_bearer=True` an upstream that accepts an unsigned bearer token, or
        that does not show whether it does -
        is a permanent fact about the deployment: it is remembered, and every later `prepare()`
        and `verify()` re-raises it. A **reachability** failure at startup - a
        timeout, a refused connection, or a transient status (`408`, `425`, `429`, any `5xx`) - is
        raised as a `ConfigurationError` too, because an auth service that cannot answer at boot is
        a deployment that should not take traffic; but it is *not* remembered, so a later
        `prepare()` once the retry window has passed probes again, and wiring the probe lazily
        (never calling `prepare()`) instead lets a later request retry it.

        A transient status is also logged, once per verifier.

        Raises:
            ConfigurationError: A contract failure (remembered), or a server that could not answer
                at boot (not remembered).
        """
        starved: MemoryError | None = None
        try:
            try:
                try:
                    await self._ready(to_a_request=False)
                    return
                except AuthServiceUnavailable as unreachable:
                    failure = ConfigurationError(
                        f"RemoteVerifier could not get an answer from get-session at {self._uri}"
                        f" during startup: {unreachable.reason}. An auth service that cannot"
                        " answer at boot is a deployment that should not take traffic. Fix"
                        " reachability, or omit startup()/lifespan to let the probe run lazily on"
                        " the first request instead."
                    )
                raise failure from None  # outside the handler, as in `_acquire`
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            starved = None

    async def probe(self) -> None:
        """Run the get-session readiness probe once, now, without memoizing the outcome.

        One bare GET (no cookie) proves the deployment answers `200` with a literal `null` body -
        the 200-null contract Mode C's whole outcome mapping rests on - and is also the dead-jar
        detector: a session document from a bare request means the transport is replaying a
        retained cookie. A second request checks whether the bearer plugin is in the permissive
        `requireSignature: false` posture: with `refuse_unsigned_bearer=False` it logs one warning
        and never refuses, with `True` it refuses, and then a third request with a cookie signed by
        the configured secret, if there is one, checks that a cookie the server sets arrives here.

        This is the raw one-shot probe. `prepare()` is the memoized, fail-closed version an
        operator wires into startup.

        Raises:
            ConfigurationError: A contract failure - a redirect, a `4xx` other than
                `408`/`425`/`429`, a non-JSON or non-null body, a session document from a bare
                request, an answer whose status is no `int`, which only a `Transport` of your own
                can give, or (under `refuse_unsigned_bearer`) an upstream that accepts an unsigned
                bearer token or does not show whether it does. The reason names the URI.
            AuthServiceUnavailable: A reachability failure - the server could not be reached, or
                answered a transient status (`408`, `425`, `429`, any `5xx`).
        """
        starved: MemoryError | None = None
        try:
            try:
                await run_probe(
                    self._transport,
                    uri=self._uri,
                    max_bytes=self._max_bytes,
                    refuse_unsigned_bearer=self._refuse_unsigned_bearer,
                    keyring=self._secrets,
                    cookie_name=self._base,
                )
                return
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            starved = None

    def extract(self, connection: HTTPConnection) -> RemoteCredential | None:
        """Return this verifier's cookie material and CSRF snapshot, or `None` if it is absent.

        Reads the raw joined Cookie header (never `request.cookies`, which collapses duplicates).
        Presence is the one accepted name carrying a non-blank value; a blank reads as absent. A
        header over the cap, or one parsing into too many pairs, reads as absent and is never walked.

        Synchronous, non-raising, and - unlike Mode A - it observes nothing about `session_data`:
        Mode C never parses that cookie and never forwards it.
        """
        starved: MemoryError | None = None
        failure: BaseException | None = None
        facts = NO_FACTS
        try:
            try:
                header = "; ".join(connection.headers.getlist(COOKIE_HEADER))
                if len(header) > MAX_COOKIE_HEADER_BYTES:
                    return None
                pairs = cookie_pairs(header)
                if len(pairs) > MAX_COOKIE_PAIRS:
                    return None
                matched = tuple(
                    [(name, value) for name, value in pairs if name == self._base and value.strip()]
                )
                if not matched:
                    return None
                facts = CsrfFacts.from_connection(connection, policy=self._csrf)
                try:
                    return RemoteCredential(pairs=matched, facts=facts)
                except BaseException as exc:  # noqa: BLE001 - the same object is raised below
                    failure = exc
                # as `parse_signed_value`: the traceback cleared and the links cut, from this frame
                BaseException.with_traceback(failure, None)
                BaseException.__dict__["__cause__"].__set__(failure, None)
                BaseException.__dict__["__context__"].__set__(failure, None)
                BaseException.__dict__["__suppress_context__"].__set__(failure, False)
                raise failure
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            # The operator's policy can raise: nothing raw rides out on the traceback.
            header = pairs = matched = None
            facts = NO_FACTS
            failure = starved = None

    async def verify(self, credential: Any, user_model: type[UserModelT]) -> Session[UserModelT]:
        """Verify a cookie `extract` found, in the pinned order, and build the session it proves.

        Args:
            credential: Exactly the `RemoteCredential` this verifier's own `extract` returned.
            user_model: The `User` subclass to parse the upstream user into.

        Returns:
            The verified session. `token` is the raw session token, `expires_at` the upstream
            expiry, and `raw` the get-session session payload - so `impersonatedBy` is reachable.
            `id` is the session id upstream returned, `cookie` the `(name, value)` pair forwarded,
            and `origin` the `allowed_origins` entry a shipped CSRF policy matched.

        Raises:
            InvalidCredential: A malformed cookie, a signature that verifies against no configured
                secret, a `200 null` with no verified signature, or a body naming a different token.
            CsrfFailure: A cross-site unsafe request, decided before the fetch.
            SessionExpired: A session whose upstream `expiresAt` has elapsed.
            SessionRevoked: A banned user, or a `200 null` whose signature a keyring verified.
            AuthServiceUnavailable: Every unreachable or unreadable upstream answer, and a full
                outbound queue. Logged at `WARNING`, once per cause until a call completes and at
                most once a minute.
        """
        starved: MemoryError | None = None
        outbound: dict[str, str] | None = None
        material = name = token = decoded = ""
        try:
            try:
                if not isinstance(credential, RemoteCredential):
                    raise InvalidCredential(
                        reason="remote credential snapshot is not this verifier's"
                    )
                name, material = resolve_named_cookie(credential.pairs, self._base)
                token, decoded = _rung_one(material)
                marker = fingerprint(token)
                origin = enforce_policy(self._csrf, credential.facts, token)
                verified = self._rung_two(material, marker)
                self._refuse_if_known(decoded, marker, verified)
                await self._ready()
                outbound = self._outbound(name, material)
                response = await self._fetched(outbound, decoded, marker, verified)
                self._backoff.observe(response)
                record = self._document(response, decoded, marker, verified)
                return self._session(record, token, marker, user_model, (name, material), origin)
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            # `credential`/`record`/`response` carry the forwarded cookie/token as frame locals;
            # every verify() exit - success, the D-094/180/210 refusals, and the WP15 cache/latch/
            # limiter/ready gates - routes through this finally, so all are cleared here (D-210).
            credential = None
            material = name = token = decoded = ""
            record = response = starved = None
            if outbound is not None:
                outbound.clear()

    def _rung_two(self, material: str, marker: str) -> bool:
        """The keyring pre-check, only when a secret is configured. Returns whether it verified.

        A `False` return is "no secret configured", not "verified false" - a bad signature raises.
        The material is scrubbed in `finally`: this frame holds it, and a bad-signature refusal
        from `parse_signed_value` or `verify_signature` is raised through it (D-094).
        """
        if not self._secrets:
            return False
        parsed = None
        try:
            parsed = parse_signed_value(material)
            verify_signature(self._secrets, parsed.token, parsed.signature, marker)
        finally:
            material = ""
            parsed = None
        return True

    def _refuse_if_known(self, decoded: str, marker: str, verified: bool) -> None:
        """The two questions that need no call: is this value remembered as dead, is upstream
        backing us off. Asked before the wait for a slot and again once it is over.

        Raises:
            InvalidCredential: A remembered null, and no secret is configured.
            SessionRevoked: A remembered null for a signature the keyring verified.
            AuthServiceUnavailable: The latch of an earlier 429 still holds.
        """
        try:
            if self._cache.holds(decoded):
                raise null_outcome(verified, marker)
            if self._backoff.latched():
                raise AuthServiceUnavailable(
                    reason=f"get-session is backing off after a recent rate-limit (429) [{marker}]"
                )
        finally:
            decoded = ""

    def _outbound(self, name: str, value: str) -> dict[str, str]:
        """The closed outbound header set: the cookie under the name the browser sent, and accept."""
        return {"cookie": f"{name}={value}", "accept": ACCEPT_JSON}

    async def _ready(self, *, to_a_request: bool = True) -> None:
        """The readiness gate: fail-closed-until-passed, at pipeline step 8 (after every zero-
        outbound gate, because the probe is itself outbound).

        A confirmed probe returns at once. A remembered contract failure re-raises permanently. An
        unconfirmed verifier probes under the lock, and not within `PROBE_RETRY_INTERVAL` of the end
        of an attempt that failed; between attempts every request is `AuthServiceUnavailable` - never
        fail-open. The lock collapses a first-request burst into one probe. A transient status
        (`408`, `425`, `429`, any `5xx`) takes the same window as a timeout: the probe raises it
        as `AuthServiceUnavailable`, so it is never remembered and the stamp spaces the retry.

        A probe whose caller is cancelled is started again by the next holder, so the turn goes to
        the newest waiter and the oldest by turns, as in `JwksClient.key_for`.

        `to_a_request` is false for `prepare()`, which raises to the application what a request's
        probe can only log.
        """
        if self._probed_ok:
            return
        if self._contract_failure is not None:
            raise ConfigurationError(self._contract_failure)
        async with self._probe_lock:
            if self._probed_ok:
                return
            if self._contract_failure is not None:
                raise ConfigurationError(self._contract_failure)
            if not self._may_probe():
                raise AuthServiceUnavailable(
                    reason="get-session readiness has not been confirmed; the boot probe is retrying"
                )
            await self._attempt_probe(to_a_request)

    def _may_probe(self) -> bool:
        """One probe per window, whoever asks - so a request flood cannot become a probe flood."""
        if self._probe_attempted_at is None:
            return True
        return self._clock() - self._probe_attempted_at >= PROBE_RETRY_INTERVAL

    async def _attempt_probe(self, to_a_request: bool) -> None:
        """One probe attempt under the lock. Contract failures are remembered permanently; a
        reachability failure (a transient status included) is stamped again as it ends, which is
        what spaces the next attempt; a cancelled attempt rolls back its stamp so it does not spend
        the retry window (D-196).

        As it ends, because several slow answers can outlast the window: counted from the start, it
        would be over already, and each request that waited for this attempt would make another."""
        previous = self._probe_attempted_at
        self._probe_attempted_at = self._clock()
        cancelled = anyio.get_cancelled_exc_class()
        unavailable: AuthServiceUnavailable | None = None
        try:
            await run_probe(
                self._transport,
                uri=self._uri,
                max_bytes=self._max_bytes,
                refuse_unsigned_bearer=self._refuse_unsigned_bearer,
                keyring=self._secrets,
                cookie_name=self._base,
                outage=self._probe_outage,
                unreachable=self._outage if to_a_request else None,
            )
        except ConfigurationError as contract:
            self._contract_failure = str(contract)
            raise
        except AuthServiceUnavailable as refusal:
            unavailable = refusal
        except cancelled:
            self._probe_attempted_at = previous
            raise
        if unavailable is not None:
            try:
                # Outside the handler, so a clock that raises carries no chain.
                self._probe_attempted_at = self._clock()
                raise unavailable
            finally:
                unavailable = None
        self._probed_ok = True
        self._outage.completed()

    def _limiter(self) -> anyio.CapacityLimiter:
        """The outbound concurrency limiter, built lazily inside the loop (D-198)."""
        limiter = self._limiter_instance
        if limiter is None:
            limiter = anyio.CapacityLimiter(self._concurrency)
            self._limiter_instance = limiter
        return limiter

    async def _fetched(
        self, outbound: dict[str, str], decoded: str, marker: str, verified: bool
    ) -> TransportResponse:
        """Acquire an outbound slot (bounded by `queue_timeout`), then fetch get-session, unless
        what another request learned during the wait already answers this one.

        The slot is held for the whole exchange and released on every path; the header dict and
        the decoded value are dropped in `finally` whether the acquire, the refusal, the fetch or
        the read raised (D-094). `verify` awaits nothing between the release and remembering the
        answer, so the next request to get the slot sees it.
        """
        try:
            limiter = self._limiter()
            await self._acquire(limiter)
            try:
                self._refuse_if_known(decoded, marker, verified)
                return await self._get(outbound)
            finally:
                limiter.release()
        finally:
            decoded = ""
            outbound.clear()

    async def _acquire(self, limiter: anyio.CapacityLimiter) -> None:
        """Wait for a slot, bounded by `queue_timeout`. Saturation is a refusal with a reason
        DISTINCT from the transport timeout's, and the `fail_after` scope covers the acquire only."""
        try:
            with anyio.fail_after(self._queue_timeout):
                await limiter.acquire()
            return
        except TimeoutError:
            failure = AuthServiceUnavailable(
                reason=f"get-session outbound queue saturated after {self._queue_timeout}s"
            )
        self._outage.failed("no outbound slot came free within queue_timeout")
        raise failure from None  # outside the handler, so no __context__ links the TimeoutError

    async def _get(self, outbound: dict[str, str]) -> TransportResponse:
        """The transport GET, with every failure translated so no credential rides out on the chain.

        Every transport failure is raised OUTSIDE the `except` with `from None`: the underlying
        exception's `.request` carries the forwarded cookie, so chaining it would put a live
        credential on `__cause__` and into every error reporter (WP10 A1).

        The line is logged out there too: inside the handler a log handler would find the
        transport's exception in flight, whose traceback leads to the cookie in this frame. A custom
        transport's own `AuthServiceUnavailable` is raised again as the same object, and the line has
        its class, because its words are not this library's.
        """
        failure: AuthServiceUnavailable | None = None
        own = False
        try:
            try:
                return await self._transport.get(
                    self._uri, headers=outbound, max_bytes=self._max_bytes
                )
            except AuthServiceUnavailable as refusal:
                own = True
                cause = f"the fetch failed ({failure_name(refusal)})"
                failure = refusal
            except (BetterAuthError, SessionError):
                raise
            except TimeoutError:
                cause = "it timed out"
                failure = AuthServiceUnavailable(reason=f"get-session timed out [{self._uri}]")
            except ResponseTooLarge:
                cause = "its answer is over the byte cap"
                failure = AuthServiceUnavailable(
                    reason=f"get-session body exceeded the {self._max_bytes}-byte cap"
                )
            except ContentEncodingRejected:
                cause = "its answer has a content encoding"
                failure = AuthServiceUnavailable(
                    reason="get-session applied a content encoding after identity was requested"
                )
            except Exception as exc:  # noqa: BLE001 - TransportFailure or a third-party error
                name = failure_name(exc)
                cause = f"the fetch failed ({name})"
                failure = AuthServiceUnavailable(
                    reason=f"get-session fetch failed [{name}] {self._uri}"
                )
            self._outage.failed(cause)
            if own:
                raise failure  # with the links the transport gave it
            raise failure from None
        finally:
            failure = None
            outbound = {}

    def _document(
        self, response: TransportResponse, decoded: str, marker: str, verified: bool
    ) -> StoredSession:
        """Map the response to a record, caching the one cacheable outcome on the way through.

        Only a `200 + null` is remembered, and only when that is what this response actually is -
        `is_cacheable_null` re-confirms it, so a token mismatch or an unreadable document (also an
        `InvalidCredential`/`SessionRevoked` family, but not 200-null) is never cached. `decoded`
        and `response` are dropped in `finally`: this frame holds the decoded cookie and
        upstream's answer, which names the session token, and every refusal of that answer unwinds
        through it.
        """
        try:
            if is_cacheable_null(response):
                self._cache.remember(decoded)
            return session_document_from(
                response,
                uri=self._uri,
                marker=marker,
                signature_verified=verified,
                outage=self._outage,
            )
        finally:
            decoded = ""
            del response

    def _session(
        self,
        record: StoredSession,
        token: str,
        marker: str,
        user_model: type[UserModelT],
        cookie: tuple[str, str],
        origin: str | None,
    ) -> Session[UserModelT]:
        # parse_session_document guarantees the user is present, so the cast keeps that invariant
        # local. This frame holds the forwarded token, the accepted cookie and the record's copy
        # of the token; all are dropped before any refusal propagates.
        stored = cast("StoredUser", record.user)
        try:
            if not hmac.compare_digest(record.token.encode("utf-8"), token.encode("utf-8")):
                raise InvalidCredential(
                    reason=f"upstream answered a session naming a different token [{marker}]"
                )
            check_expiry(record, marker, self._refusal_clock, subject=UPSTREAM_SESSION)
            check_ban(stored, marker, self._refusal_clock)
            return _build_session(record, stored, token, user_model, cookie, origin)
        finally:
            token = ""
            cookie = ("", "")
            del record, stored


def _rung_one(material: str) -> tuple[str, str]:
    """The always-on structural rung: the loosest rule that still filters garbage, zero outbound.

    Byte cap (cookie mode's `MAX_COOKIE_BYTES`), RFC 6265 cookie-octets, one strict
    percent-decoding (none if an escape is badly formed), a last-dot split into a non-empty token
    and a non-empty signature, and a token byte cap. The 32-alnum token rule is deliberately
    dropped: `advanced.database` makes token shape operator-defined. One frame holds every
    credential local, scrubbed in `finally`. Returns the token and the decoded value it was split
    from, both the caller's to scrub.

    The octet rule reads `material` as it arrived - still percent-encoded, which is exactly the
    form forwarded upstream - so it is a rule about what may enter the outbound `cookie:` header,
    not a token shape: `%0D%0A` is six octets and travels inert, while a raw CR, LF, space, comma,
    DQUOTE, backslash, control byte or non-ASCII character is refused before anything is sent.
    Better Auth's own value is `encodeURIComponent` output, which is always octets.
    """
    marker = fingerprint(material)
    decoded = token = signature = ""
    try:
        length = len(material)
        if length > MAX_COOKIE_BYTES:
            raise InvalidCredential(
                reason=f"cookie value is {length} bytes, over the cap [{marker}]"
            )
        if not COOKIE_OCTETS.fullmatch(material):
            raise InvalidCredential(
                reason=f"cookie value carries a byte outside the RFC 6265 cookie-octet set [{marker}]"
            )
        decoded = unquoted_strictly(material)
        if decoded is None:
            raise InvalidCredential(
                reason=f"cookie value is not valid percent-encoded UTF-8 [{marker}]"
            )
        token, separator, signature = decoded.rpartition(".")
        if not separator:
            raise InvalidCredential(
                reason=f"cookie value carries no signature separator [{marker}]"
            )
        if not token:
            raise InvalidCredential(reason=f"cookie value has an empty token [{marker}]")
        if not signature:
            raise InvalidCredential(reason=f"cookie value has an empty signature [{marker}]")
        length = len(token)
        if length > MAX_TOKEN_BYTES:
            raise InvalidCredential(reason=f"token is {length} bytes, over the cap [{marker}]")
        result = (token, decoded)
    finally:
        material = decoded = token = signature = ""
    return result


def _build_session(
    record: StoredSession,
    user: StoredUser,
    token: str,
    user_model: type[UserModelT],
    cookie: tuple[str, str],
    origin: str | None,
) -> Session[UserModelT]:
    # The forwarded token, the accepted cookie, the record's copy of the token and the payload's
    # own `token` column all live in this frame, and all are gone before it exits, refused or
    # not; so is the user's personal data, `user` and its payload, and so are the session's
    # expiry, its id and the administrator's id of an impersonated one. The last gate,
    # `parse_user`, runs before `accepted_cookie` builds the pair.
    expires_at = record.expires_at
    impersonated_by = record.impersonated_by
    session_id = record.id
    raw = record.payload
    payload = user.payload
    del record, user
    failure: BaseException | None = None
    try:
        # Outside the guard: a user model's own failure is the application's, and keeps its frames.
        parsed = parse_user(user_model, payload)
        try:
            return Session(
                user=parsed,
                expires_at=expires_at,
                token=SecretStr(token),
                impersonated_by=impersonated_by,
                id=session_id,
                cookie=accepted_cookie(*cookie),
                origin=origin,
                raw=raw,
            )
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            failure = exc
        # as `parse_signed_value`: the traceback cleared and the links cut, from this frame
        BaseException.with_traceback(failure, None)
        BaseException.__dict__["__cause__"].__set__(failure, None)
        BaseException.__dict__["__context__"].__set__(failure, None)
        BaseException.__dict__["__suppress_context__"].__set__(failure, False)
        raise failure
    finally:
        token = ""
        cookie = ("", "")
        raw = payload = {}
        parsed = None
        failure = None
        expires_at = impersonated_by = session_id = None
