"""Mode A: a Better Auth session cookie, verified against a keyring and an authoritative store.

The mode to reach for when the browser talks to this service directly with the cookie Better Auth
set on sign-in. It composes the two layers this phase already merged - a `CsrfPolicy` and a
`SessionStore` - into one pinned pipeline, and the ordering of that pipeline is the whole design:

    parse (structure) -> CSRF -> signature -> store -> expiry / user / ban -> parse_user

CSRF runs **before** the signature is checked, so a cross-site attacker cannot tell a CSRF refusal
(403) from a signature refusal (401) and use the difference as an oracle for whether the cookie
their victim is carrying is currently valid. A bad signature is refused before the store is ever
touched, so a forged cookie spends nothing on a lookup. Neither the keyring's `compare_digest` nor
the store is reached on a CSRF failure. These are named invariants, spy-tested, not hopes.
The `user` step refuses a user that a store answered for a session of somebody else.
"""

from __future__ import annotations

import contextlib
import hmac
import logging
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any, TypeVar, cast

import anyio
from pydantic import SecretStr
from starlette.requests import HTTPConnection

from .best_effort import best_effort
from .cookie_parsing import (
    MAX_COOKIE_HEADER_BYTES,
    MAX_COOKIE_PAIRS,
    ParsedCookie,
    accepted_cookie,
    cookie_pairs,
    parse_signed_value,
    resolve_named_cookie,
    session_data_names,
)
from .csrf import NO_FACTS, CsrfFacts, CsrfPolicy, enforce_policy, validated_policy
from .errors import (
    AuthServiceUnavailable,
    BetterAuthError,
    ConfigurationError,
    InvalidCredential,
    SessionError,
    SessionRevoked,
)
from .frameless import frameless
from .labels import cookie_source
from .lookup_deadline import (
    DEFAULT_LOOKUP_TIMEOUT,
    LookupDeadlineExceeded,
    lookup_deadline,
    past,
    validated_lookup_timeout,
)
from .models import Session, User
from .once import Once
from .parsing import parse_user
from .reasons import fingerprint, safe_label
from .refusal_clock import RefusalClock, check_ban, check_expiry
from .shared_secret import SharedSecret
from .signing import verify_signature
from .store_proof import prove
from .stores.diagnostics import bound_not_below_deadline, unusable
from .stores.outage import OutageLatch, report_once
from .stores.protocol import SessionStore
from .stores.records import StoredSession, StoredUser
from .stores.sqlalchemy_store import statement_bound

logger = logging.getLogger("fastapi_better_auth")

UserModelT = TypeVar("UserModelT", bound=User)

DEFAULT_COOKIE_NAME = "better-auth.session_token"
DEFAULT_SECURE_PREFIX = "__Secure-"
COOKIE_HEADER = "cookie"
ILLEGAL_IN_A_COOKIE_NAME = frozenset(" \t\r\n;=,")
STORED_SESSION = "the stored session"


class CookieCredential:
    """What `extract` hands `verify`: the matched cookie pairs, and the CSRF snapshot.

    Frozen and repr-safe. `pairs` holds live cookie material, so the repr renders a count and never
    a value; `facts` renders itself safely. `verify` resolves the pairs into one signed value and
    parses it - the structural work is deferred to there so `extract` stays a cheap, non-raising
    presence check.
    """

    __slots__ = ("facts", "pairs")

    def __init__(self, *, pairs: tuple[tuple[str, str], ...], facts: CsrfFacts) -> None:
        object.__setattr__(self, "pairs", pairs)
        object.__setattr__(self, "facts", facts)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("CookieCredential is immutable")

    def __repr__(self) -> str:
        return f"CookieCredential(pairs=<{len(self.pairs)} redacted>, facts={self.facts!r})"


class CookieVerifier:
    """Verifies the session cookie Better Auth sets, against a shared secret and a session store.

    The cookie is `token + "." + base64(HMAC-SHA256(secret, token))`, URL-encoded. This verifier
    parses that shape, checks the HMAC against a keyring (one or more `SharedSecret`s, so a rotated
    secret still verifies), and then looks the raw token up in the authoritative store the operator
    injected - enforcing expiry and bans itself, because Better Auth's own `findSession()` does not.

        auth = BetterAuth(
            verifiers=[
                CookieVerifier(
                    secret=SharedSecret(os.environ["BETTER_AUTH_SECRET"]),
                    store=SqlAlchemySessionStore(engine=engine),
                    csrf=OriginCheck(allowed_origins=["https://app.example.com"]),
                )
            ]
        )

    **`csrf` is required and has no default.** A cookie-authenticated mode with no cross-site
    request forgery answer is the hole this whole mode has to close, so there is no way to construct
    one without saying what the answer is - `OriginCheck`, `SignedDoubleSubmit`, or, deliberately in
    the source, `CsrfDisabled(reason=...)`.

    The pipeline order is pinned and is a security decision, not an optimization:

    1. **Structural parse** of the cookie - percent-decoded once, or as it arrived if an escape in it
       is badly formed, split at the last dot, a 44-character standard-base64 signature over 32
       bytes. Yields the parsed-but-unverified token.
    2. **CSRF**, before the signature is checked, so a cross-origin unsafe request is a uniform 403
       whether or not the token would have verified.
    3. **Signature**, one `compare_digest` per keyring entry with no early return, accepted iff any
       matched. A bad signature is `InvalidCredential` and the store is never reached.
    4. **Store lookup** of the raw token. A miss after a valid signature is `SessionRevoked` - the
       session was signed out or never existed - never a fall-through to anything else. The
       lookup is bounded by `lookup_timeout`; a store that does not answer in time is
       `AuthServiceUnavailable`, never a miss.
    5. **Expiry, whose session it is, and bans**, which this verifier decides for every store: a
       user whose id is not the session's `user_id` is `SessionRevoked`, with a `WARNING`.
    6. **parse_user** into the requested model, and the `Session` it proves, carrying the raw token.

    Every refusal is a `SessionError`, so the response is the uniform 401 (403 for CSRF) whatever
    went wrong, except a store that cannot answer under `BetterAuth(unavailable_status=503)`,
    and every `reason` carries a fingerprint of the token and never the token itself.

    Args:
        secret: The single `SharedSecret` this deployment signs with. Exactly one of this and
            `secrets`.
        secrets: A keyring of `SharedSecret`s, for a `BETTER_AUTH_SECRETS`-style rotation: every
            one is tried with a `compare_digest` and no early return, and a cookie is accepted if
            any matches. Exactly one of this and `secret`.
        store: The authoritative `SessionStore`. Required. A miss is terminal - there is no
            fall-back, because a store configured against Redis that fell back to a database would
            resurrect exactly the sessions a sign-out revoked.
        csrf: The cross-site request forgery policy. Required, keyword-only, no default.
        cookie_name: The unprefixed cookie name Better Auth sets, `better-auth.session_token` by
            default. Exactly one name is read - the `__Secure-`-prefixed form or this plain one,
            per `secure_cookies` - and that one name is the cookie `/docs` shows an Authorize
            field for. Better Auth never splits this cookie, so `${name}.0` is another cookie
            and is not read.
        secure_prefix: The prefix on the hardened cookie name, `__Secure-` by default, used only
            when `secure_cookies` is `True`. **`__Host-` is the only prefix that stops a sibling
            subdomain from planting a cookie your app will read; `__Secure-` does not** - a sibling
            over TLS can set a `Domain`-scoped `__Secure-` cookie. Set `secure_prefix="__Host-"`
            where you can harden Better Auth to emit `__Host-` cookies, and prefer it.
        secure_cookies: Whether the server sets the `__Secure-`-prefixed cookie. `True` by default,
            matching Better Auth's production `useSecureCookies` default, and then the *only* name
            read is `{secure_prefix}{cookie_name}`. Set it `False` for a dev/HTTP deployment on the
            plain name, and then the *only* name read is `{cookie_name}`. Never both: accepting the
            plain and the prefixed name at once let a sibling subdomain plant the other name and be
            authenticated as itself (a cross-name session fixation).
        now: The clock the expiry and ban checks read, for a test to move; `None`, the default, is
            the real time. A callable returning an aware `datetime`, read once per check, which
            can only make this verifier stricter: expiry is checked against the later of the real
            time and `now()`, a ban's lapse against the earlier. Moving it forward expires
            sessions sooner, moving it back changes nothing, and it never shortens a ban - so left
            wired in production, the worst it can do is expire sessions early. For the same
            reason it cannot show a ban lapsing: store a past `ban_expires` for that. A `now()`
            that raises, or returns anything but an aware `datetime`, refuses the request (the
            uniform 401, with the exception logged at ERROR).
        lookup_timeout: Seconds one request's store lookups may take, together, before the
            request is refused - 5.0 by default. It is one budget per request, not per call: the
            session lookup and, for a store that does not embed the user, the user lookup share
            it, and so does a store's own first-use work inside them (the SQL stores' schema
            discovery). A lookup that overruns is cancelled and answered exactly as a store that
            raised is: `AuthServiceUnavailable`, the uniform refusal, never a session and never a
            verdict on the credential, logged once as a WARNING of the kind
            `LookupDeadlineExceeded` until a lookup completes again. A store that cannot be
            interrupted and answers after the deadline anyway is refused the same way: a late
            answer is never honoured, nor is a refusal the store raises late. A cancellation
            from outside (a client gone, a server shutting down, a deadline of your own) stays a
            cancellation. `None` disables it, for a caller that enforces its own deadline. A
            store that blocks a worker thread (`SyncStoreAdapter`) is released from the request
            at the deadline, but the thread cannot be interrupted: its call runs on, holding its
            connection, until the database answers or, with the adapter's `statement_timeout`
            set, the server ends it. Building a verifier whose `SqlAlchemySessionStore` or
            `SyncStoreAdapter` has a `statement_timeout` that is not below this deadline logs one
            WARNING, and builds as before.

    Raises:
        ConfigurationError: For any unusable configuration, at construction: neither or both of
            `secret`/`secrets`, an empty keyring, a keyring entry or `secret` that is not a
            `SharedSecret`, a `store` that is not a `SessionStore`, a `csrf` that is `None` (which
            points at `CsrfDisabled`) or not a `CsrfPolicy`, a `cookie_name` that is blank or
            carries a character illegal in a cookie name, a `now` that is neither `None` nor
            callable, or a `lookup_timeout` that is neither `None` nor a positive, finite number
            of seconds.
    """

    def __init__(
        self,
        *,
        secret: SharedSecret | None = None,
        secrets: Sequence[SharedSecret] | None = None,
        store: SessionStore,
        csrf: CsrfPolicy,
        cookie_name: str = DEFAULT_COOKIE_NAME,
        secure_prefix: str = DEFAULT_SECURE_PREFIX,
        secure_cookies: bool = True,
        now: Callable[[], datetime] | None = None,
        lookup_timeout: float | None = DEFAULT_LOOKUP_TIMEOUT,
    ) -> None:
        self._secrets = _validated_keyring(secret, secrets)
        self._store = _validated_store(store)
        self._csrf = validated_policy(csrf, where="CookieVerifier(csrf=...)")
        self._cookie_name = _validated_cookie_name(cookie_name)
        self._secure_prefix = _validated_prefix(secure_prefix)
        self._secure_cookies = _validated_secure_cookies(secure_cookies)
        self._refusal_clock = RefusalClock(now, owner="CookieVerifier")
        self._lookup_timeout = validated_lookup_timeout(lookup_timeout)
        # Exactly one accepted base, never both: the `__Secure-`-prefixed name when the server
        # sets secure cookies (better-auth's production default), or the plain name when it does
        # not. Accepting both is the cross-name fixation D-189 closes.
        self._base = (
            f"{self._secure_prefix}{self._cookie_name}"
            if self._secure_cookies
            else self._cookie_name
        )
        self._data_names = session_data_names(
            self._cookie_name, self._secure_prefix, self._secure_cookies
        )
        # Per-instance, not process-wide: two verifiers in one process each warn once on their
        # own first session_data cookie, so a second deployment's CVE-2026-67337 warning is not
        # eaten by the first (D-197).
        self._session_data_once = Once()
        # One latch per lookup: a session lookup that succeeds before a failing user lookup would
        # otherwise re-arm a shared one and log on every request (R47a, D-378).
        self._session_outage = OutageLatch()
        self._user_outage = OutageLatch()
        self.credential_source = cookie_source(self._base)
        # Last, so a configuration that is refused says nothing first.
        _warn_of_a_late_bound(self._store, self._lookup_timeout)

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
    def csrf(self) -> CsrfPolicy:
        """The cross-site request forgery policy every unsafe request is measured against."""
        return self._csrf

    @property
    def store(self) -> SessionStore:
        """The authoritative session store this verifier looks a token up in."""
        return self._store

    @property
    def lookup_timeout(self) -> float | None:
        """Seconds one request's store lookups may take together, or `None` for no deadline."""
        return self._lookup_timeout

    async def prepare(self) -> None:
        """Look a made-up session up, at startup, and fail closed if the store cannot answer.

        Wire it through a lifespan handler - `FastAPI(lifespan=auth.lifespan)`, or
        `await auth.startup()` - so that a missing table, a role without the grant or a store that
        cannot be reached stops the application from starting, instead of refusing its first
        signed-in user. The token is 32 random characters. On a SQL store the lookup reads the
        schema first, as `connect()` does, and proves the grants on both tables; on
        `RedisSessionStore` a second `GET` proves the key of a user's revocation time. A store of
        your own gets the one lookup, and whatever it answers is fine: a record, a miss, or a
        `SessionError` for a token it does not know. The shared secret and the cookie name are not
        proven, and neither is that a real session is there or that a lookup is faster than
        `lookup_timeout`. It runs outside any request.

        Every call makes the lookup again; nothing is remembered, a failure included. It counts in
        no `auth.outages()` and writes no outage line. It is given 30 seconds, or `lookup_timeout`
        where that is longer: a new connection and a schema read may take more than a lookup.
        `lookup_timeout=None` does not lift that limit.

        Raises:
            ConfigurationError: What the store raises itself, such as for a missing table, or that
                the store could not answer, or not in time, whatever it answers after that. The
                message names the store's class, the driver's error class and its SQLSTATE, and
                nothing of the driver's text.
        """
        starved: MemoryError | None = None
        try:
            try:
                await prove(self._store, self._lookup_timeout)
                return
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            starved = None

    def extract(self, connection: HTTPConnection) -> CookieCredential | None:
        """Return this verifier's cookie material and CSRF snapshot, or `None` if it is absent.

        Reads the raw Cookie header (never `request.cookies`, which collapses duplicates) - and all
        of them, joined, because HTTP/2 may split cookies across header lines. Presence is the
        one accepted name carrying a NON-BLANK value; a blank or whitespace-only value reads as
        absent (the Verifier Protocol contract), or a planted empty cookie from a sibling subdomain would
        make every composed request `AmbiguousCredentials` before any verify runs - dispatch counts
        presence, and a blank carries no credential. Dropping blanks is safe for the duplicate
        defence: a real cookie beside a planted blank of the same name resolves to the real one,
        while two non-blank same-name cookies still reach the duplicate rejection in `verify`.

        A Cookie header over `MAX_COOKIE_HEADER_BYTES`, or one that parses into more than
        `MAX_COOKIE_PAIRS` pairs, reads as absent and is never parsed further: a request that
        malformed carries no credential this library will spend CPU on, and capping here makes the
        parse bound the library's own guarantee rather than the ASGI server's header cap (D-193).

        Synchronous and non-raising. The one side effect is a single, once-only warning if the
        out-of-scope `session_data` cookie is seen (CVE-2026-67337); its value is never read.
        """
        starved: MemoryError | None = None
        failure: BaseException | None = None
        facts = NO_FACTS
        try:
            try:
                header = _joined_cookie_header(connection)
                if len(header) > MAX_COOKIE_HEADER_BYTES:
                    return None
                pairs = cookie_pairs(header)
                if len(pairs) > MAX_COOKIE_PAIRS:
                    return None
                self._observe_session_data(tuple([name for name, _value in pairs]))
                matched = tuple(
                    [(name, value) for name, value in pairs if name == self._base and value.strip()]
                )
                if not matched:
                    return None
                facts = CsrfFacts.from_connection(connection, policy=self._csrf)
                try:
                    return CookieCredential(pairs=matched, facts=facts)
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
            # The operator's policy can raise, and an interrupt can end the log call above: nothing
            # raw rides out.
            header = pairs = matched = None
            facts = NO_FACTS
            failure = starved = None

    async def verify(self, credential: Any, user_model: type[UserModelT]) -> Session[UserModelT]:
        """Verify a cookie `extract` found, in the pinned order, and build the session it proves.

        Args:
            credential: Exactly the `CookieCredential` this verifier's own `extract` returned.
            user_model: The `User` subclass to parse the stored user into.

        Returns:
            The verified session. `token` is the raw session token, `expires_at` is the stored
            expiry, and `raw` is the stored session payload - so `impersonatedBy` and the rest are
            reachable there. `id` is the stored session's id, `cookie` the `(name, value)` pair
            accepted, and `origin` the `allowed_origins` entry a shipped CSRF policy matched.

        Raises:
            InvalidCredential: For a malformed cookie or a signature that verifies against no key.
            CsrfFailure: For a cross-site unsafe request, decided before the signature.
            SessionRevoked: For a valid signature whose session or user is not in the store, or
                whose user, as the store answered it, is not the session's.
            SessionExpired: For a session past its expiry.
            AuthServiceUnavailable: When the store could not be reached, or did not answer
                within `lookup_timeout`. A failure the store did not translate itself is logged
                once, as a WARNING naming its class and SQLSTATE, per kind of failure until a call
                of that lookup returns again; an overrun is the kind `LookupDeadlineExceeded`.
        """
        starved: MemoryError | None = None
        material = name = token = signature = ""
        parsed: ParsedCookie | None = None
        try:
            try:
                if not isinstance(credential, CookieCredential):
                    raise InvalidCredential(
                        reason="cookie credential snapshot is not this verifier's"
                    )
                name, material = resolve_named_cookie(credential.pairs, self._base)
                parsed = parse_signed_value(material)
                token = parsed.token
                signature = parsed.signature
                marker = fingerprint(token)
                origin = enforce_policy(self._csrf, credential.facts, token)
                verify_signature(self._secrets, token, signature, marker)
                return await self._resolved(token, marker, user_model, (name, material), origin)
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            # `credential` is a parameter, and a parameter is a frame local like any other
            # (D-094, D-180): it carries the whole cookie value, signature included.
            credential = None
            material = name = token = signature = ""
            parsed = starved = None

    async def _resolved(
        self,
        token: str,
        marker: str,
        user_model: type[UserModelT],
        cookie: tuple[str, str],
        origin: str | None,
    ) -> Session[UserModelT]:
        # This frame holds the raw token and the accepted cookie across the store/expiry/ban
        # refusals, and `record` holds the token too (D-181). Scrub all of them (D-094).
        record: StoredSession | None = None
        stored: StoredUser | None = None
        try:
            # One budget for the whole lookup phase, read once: every store call below runs
            # against this same absolute deadline, so a slow session lookup leaves the user lookup
            # only what is left of it rather than a fresh allowance.
            deadline = lookup_deadline(self._lookup_timeout)
            record = await self._looked_up(token, marker, deadline)
            if record is None:
                raise SessionRevoked(reason=f"no stored session for this token [{marker}]")
            check_expiry(record, marker, self._refusal_clock, subject=STORED_SESSION)
            stored = record.user
            if stored is None:
                stored = await self._looked_up_user(record.user_id, marker, deadline)
                if stored is None:
                    raise SessionRevoked(reason=f"the session's user is absent [{marker}]")
            # The library's stores have compared these already; a store of the application's own may
            # not, and `stored` is who the request is signed in as.
            if not _is_the_user(record.user_id, stored):
                unusable(
                    "session",
                    "the store answered a user whose id is not the session's user id",
                    token,
                )
                raise SessionRevoked(
                    reason=f"the session and its user have two different user ids [{marker}]"
                )
            check_ban(stored, marker, self._refusal_clock)
            return _session(record, stored, token, user_model, cookie, origin)
        finally:
            token = ""
            cookie = ("", "")
            record = stored = None

    async def _looked_up(self, token: str, marker: str, deadline: float) -> StoredSession | None:
        found: StoredSession | None = None
        failed: Exception | None = None
        late = False
        try:
            # A scope of our own rather than `fail_after`: only *its* deadline is caught, so a
            # store's own `TimeoutError` stays a store error, and a cancellation from outside
            # passes through it untouched.
            with anyio.CancelScope(deadline=deadline) as scope:
                try:
                    found = await self._store.fetch_session_by_token(token)
                except SessionError:
                    # A store's typed refusal is its verdict only if it came in time (`past`).
                    late = past(deadline)
                    if not late:
                        raise
                except BetterAuthError:
                    raise
                except Exception as exc:  # noqa: BLE001 - a raw store failure: the uniform refusal
                    late = past(deadline)
                    if not late:
                        failed = exc
                else:
                    late = past(deadline)
                    if not late:
                        self._session_outage.rearm()
                        return found
            if late or scope.cancelled_caught:
                raise self._overrun(self._session_outage, marker, marker) from None
            # Said and raised outside the handler: a log handler finds no exception in flight, no
            # __context__ links to the store's (it can embed the token), and `from None` clears
            # __cause__ (WP10 A1).
            if failed is not None:
                report_once(self._session_outage, failed, marker)
            raise _store_unavailable(marker) from None
        finally:
            token = ""
            found = failed = None

    async def _looked_up_user(
        self, user_id: str, marker: str, deadline: float
    ) -> StoredUser | None:
        # No token here. What the store answers is the user's personal data, and a late answer is
        # refused while this frame holds it, so `found` is dropped as `_looked_up` drops its
        # record, and `user_id` with it.
        failed: Exception | None = None
        late = False
        found: StoredUser | None = None
        try:
            subject = _named_by_its_text(user_id)
            with anyio.CancelScope(deadline=deadline) as scope:
                try:
                    found = await self._store.fetch_user_by_id(user_id)
                except SessionError:
                    late = past(deadline)
                    if not late:
                        raise
                except BetterAuthError:
                    raise
                except Exception as exc:  # noqa: BLE001 - as _looked_up
                    late = past(deadline)
                    if not late:
                        failed = exc
                else:
                    late = past(deadline)
                    if not late:
                        self._user_outage.rearm()
                        return found
            if late or scope.cancelled_caught:
                raise self._overrun(self._user_outage, subject, marker) from None
            if failed is not None:  # as `_looked_up`
                report_once(self._user_outage, failed, subject)
            raise _store_unavailable(marker) from None
        finally:
            user_id = ""
            found = failed = None

    def _overrun(self, latch: OutageLatch, subject: str, marker: str) -> AuthServiceUnavailable:
        """The refusal for a lookup that ran past this request's deadline, reported once.

        Only reached when the scope caught its *own* deadline, or the store ended after it. A
        cancellation from outside never gets here: anyio's scope does not absorb a cancellation
        while an enclosing one is pending, even when both fall due at the same checkpoint
        (`test_an_outer_cancel_landing_with_the_deadline_is_still_a_cancellation`).
        """
        # Not raised, and not inside a handler: it only names the kind on the shared latch, so
        # a hung store is one line per outage, like any other failure, until a lookup completes.
        report_once(latch, LookupDeadlineExceeded(), subject)
        return _store_timed_out(marker, self._lookup_timeout)

    def _observe_session_data(self, names: tuple[str, ...]) -> None:
        # Names only: an interrupt while the line is written leaves with this frame on it, and a
        # cookie value held here would ride that traceback out.
        observed = next((name for name in names if name in self._data_names), None)
        if observed is not None and self._session_data_once.fire():
            with best_effort:
                logger.warning(
                    "a %s cookie was observed; the session-data cookie cache is out of scope in this"
                    " version (CVE-2026-67337, a 2FA bypass through exactly that cache) and is never"
                    " parsed",
                    safe_label(observed),
                )


def _is_the_user(session_user: object, user: StoredUser) -> bool:
    """Whether a session's `user_id` names `user`, by its `id` and by the `id` in its payload.

    The payload is what the user model is made of. Its own value is compared, because an
    application's model may make another id of it, and a payload with none, or a null, is the
    model's to judge.
    """
    own: object = None
    try:
        if not _is_one_id(session_user, user.id):
            return False
        own = user.payload.get("id")
        return own is None or _is_one_id(session_user, own)
    finally:
        del user
        session_user = own = None


def _is_one_id(session_user: object, user: object) -> bool:
    """Whether two ids are the same text, compared in constant time. `None` is no id and
    never the same as another.

    Annotated `str` on the records, but a store of the application's own may hand over bytes, a
    number or a `uuid.UUID` on either side: bytes are the text they hold, and anything else the text
    it writes itself as.
    """
    try:
        if session_user is None or user is None:
            return False
        return hmac.compare_digest(_octets(session_user), _octets(user))
    finally:
        # An id of the application's own type can raise when it is written as text.
        session_user = user = None


def _octets(identifier: object) -> bytes:
    """`surrogatepass`, because the error of a strict encoding holds the id. It gives no two texts
    the same bytes, and none of them has the 0xFF that marks bytes which are no text."""
    text: str | None = None
    held = b""
    try:
        if isinstance(identifier, (bytes, bytearray)):
            held = bytes(identifier)
            text = held.decode("utf-8", "ignore")
            return held if text.encode() == held else b"\xff" + held
        text = identifier if isinstance(identifier, str) else str(identifier)
        return text.encode("utf-8", "surrogatepass")
    finally:
        identifier = text = None
        held = b""


def _named_by_its_text(identifier: object) -> str:
    """The fingerprint of an id of any type: of text its own, else of the text it is compared as."""
    try:
        if isinstance(identifier, str):
            return fingerprint(identifier)
        return fingerprint(_octets(identifier).decode("utf-8", "replace"))
    finally:
        identifier = None


def _joined_cookie_header(connection: HTTPConnection) -> str:
    return "; ".join(connection.headers.getlist(COOKIE_HEADER))


def _store_unavailable(marker: str) -> AuthServiceUnavailable:
    return AuthServiceUnavailable(reason=f"session store lookup could not complete [{marker}]")


def _store_timed_out(marker: str, lookup_timeout: float | None) -> AuthServiceUnavailable:
    return AuthServiceUnavailable(
        reason=f"session store lookup did not answer within {lookup_timeout}s [{marker}]"
    )


def _session(
    record: StoredSession,
    user: StoredUser,
    token: str,
    user_model: type[UserModelT],
    cookie: tuple[str, str],
    origin: str | None,
) -> Session[UserModelT]:
    # The raw token is in this frame four times - `token`, `record`, `cookie` and the payload's
    # own `token` column - and all are gone before it exits, refused or not (D-181). So is the
    # user's personal data, `user` and its payload, and so are the session's expiry, its id and
    # the administrator's id of an impersonated one. The last gate, `parse_user`, runs before
    # `accepted_cookie` builds the pair.
    expires_at = record.expires_at
    impersonated_by = record.impersonated_by
    session_id = record.id
    raw: Mapping[str, Any] = record.payload
    payload: Mapping[str, Any] = user.payload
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


def _warn_of_a_late_bound(store: object, lookup_timeout: float | None) -> None:
    """Say once that a SQL store's statement bound is not below the lookup deadline.

    A warning and never a reason not to start: neither a store that will not be read nor a log
    filter of the application's that raises is allowed to make it one.
    """
    if lookup_timeout is None:
        return
    with contextlib.suppress(Exception):
        bound = statement_bound(store)
        if bound is not None and bound >= lookup_timeout:
            bound_not_below_deadline(bound, lookup_timeout)


def _validated_keyring(
    secret: SharedSecret | None, secrets: Sequence[SharedSecret] | None
) -> tuple[SharedSecret, ...]:
    if (secret is None) == (secrets is None):
        raise ConfigurationError(
            "CookieVerifier needs exactly one of secret= or secrets=. Pass secret=SharedSecret(...)"
            " for a single secret, or secrets=[SharedSecret(...), ...] for a rotation keyring - not"
            " neither, and not both."
        )
    if secret is not None:
        entries: tuple[object, ...] = (secret,)
    else:
        if isinstance(secrets, (str, bytes, bytearray)) or not isinstance(secrets, Sequence):
            raise ConfigurationError(
                "CookieVerifier(secrets=...) takes a sequence of SharedSecret; got"
                f" {type(secrets).__name__}. A bare string would be iterated one character at a time."
            )
        entries = tuple(cast("Sequence[object]", secrets))
        if not entries:
            raise ConfigurationError(
                "CookieVerifier(secrets=...) is empty, so no signature could ever verify. Pass at"
                " least one SharedSecret."
            )
    for entry in entries:
        if not isinstance(entry, SharedSecret):
            raise ConfigurationError(
                "CookieVerifier signs with SharedSecret, not"
                f" {type(entry).__name__}: SharedSecret is what refuses a weak or placeholder value"
                " at boot and keeps it out of every rendering. Write"
                " SharedSecret(os.environ['BETTER_AUTH_SECRET'])."
            )
    return cast("tuple[SharedSecret, ...]", entries)


def _validated_store(store: object) -> SessionStore:
    if not isinstance(store, SessionStore):
        raise ConfigurationError(
            f"CookieVerifier(store=...) is a {type(store).__name__}, which does not implement the"
            " SessionStore protocol: it needs async fetch_session_by_token(token) and"
            " fetch_user_by_id(user_id) methods."
        )
    for method in ("fetch_session_by_token", "fetch_user_by_id"):
        if not callable(getattr(store, method)):
            raise ConfigurationError(
                f"CookieVerifier(store=...) has a {method} that is not callable."
            )
    return store


def _validated_cookie_name(cookie_name: object) -> str:
    if not isinstance(cookie_name, str) or not cookie_name.strip():
        raise ConfigurationError(
            "CookieVerifier(cookie_name=...) must be a non-empty string, such as"
            f" 'better-auth.session_token'; got {cookie_name!r}."
        )
    if ILLEGAL_IN_A_COOKIE_NAME.intersection(cookie_name):
        raise ConfigurationError(
            "CookieVerifier(cookie_name=...) must be a bare cookie name with no whitespace,"
            f" ';', '=' or ','; got {cookie_name!r}."
        )
    return cookie_name


def _validated_secure_cookies(secure_cookies: object) -> bool:
    if not isinstance(secure_cookies, bool):
        raise ConfigurationError(
            "CookieVerifier(secure_cookies=...) must be a bool: True to read only the"
            f" secure-prefixed cookie name, False to read only the plain one; got"
            f" {type(secure_cookies).__name__}."
        )
    return secure_cookies


def _validated_prefix(secure_prefix: object) -> str:
    if not isinstance(secure_prefix, str):
        raise ConfigurationError(
            "CookieVerifier(secure_prefix=...) must be a string, empty to read only the plain"
            f" cookie name; got {type(secure_prefix).__name__}."
        )
    if secure_prefix and ILLEGAL_IN_A_COOKIE_NAME.intersection(secure_prefix):
        raise ConfigurationError(
            "CookieVerifier(secure_prefix=...) must carry no whitespace, ';', '=' or ','; got"
            f" {secure_prefix!r}."
        )
    return secure_prefix
