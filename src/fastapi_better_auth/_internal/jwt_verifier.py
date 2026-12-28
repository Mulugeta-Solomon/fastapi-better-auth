"""Mode B: a Better Auth JWT, verified against the key set its own server publishes."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, TypeVar, cast

import jwt
from starlette.requests import HTTPConnection

from .errors import ConfigurationError, InvalidCredential, SessionExpired
from .frameless import frameless
from .httpx_transports import default_transport, usable_default
from .jwks import CACHE_TTL, MAX_STALE, SUPPORTED_ALGORITHMS, Jwk, JwksClient
from .models import Session, User
from .parsing import parse_user
from .reasons import fingerprint, safe_label
from .transport import Transport
from .urls import normalize_base_url

UserModelT = TypeVar("UserModelT", bound=User)

CREDENTIAL_SOURCE = "header:authorization-bearer"
DEFAULT_ALGORITHMS: tuple[str, ...] = ("EdDSA",)
REQUIRED_CLAIMS: tuple[str, ...] = ("exp", "iat", "iss", "aud", "sub")
SCHEME = "bearer"

DEFAULT_LIFETIME = 900.0
MAX_LEEWAY = 60.0
MAX_LIFETIME = 86400.0
MAX_TOKEN_BYTES = 8192
DOT_SEPARATORS = 2
AUTHORIZATION = "authorization"
VERIFIER = "JwtVerifier"


class _AmbiguousBearer:
    """What `extract` returns when more than one `Authorization` header arrived.

    `Authorization` is a single-credential header, not a comma-list one (RFC 7230 3.2.2), so two
    of them is a request no client should send. Returning `None` would silently drop the
    credential and let the request through as anonymous; returning this marker instead makes
    dispatch count it as one present credential that `verify` refuses (a terminal 401), the same
    shape the cookie side uses for a present-but-malformed cookie (D-192).
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "<ambiguous bearer: more than one Authorization header>"


_AMBIGUOUS_BEARER = _AmbiguousBearer()


class JwtVerifier:
    """Verifies the JWT Better Auth's `jwt` plugin issues, against that server's JWKS.

    The mode to reach for when the FastAPI service is a *different* origin from the Better
    Auth server: the client asks upstream for a token, sends it as a bearer credential, and
    this verifier checks it offline against a cached key set. There is no session lookup and
    no call to upstream on the request path - which is the point, and also the limit: a token
    stays valid until it expires, so a sign-out is not visible here until then. Upstream mints
    fifteen-minute tokens, which is what makes that acceptable.

        auth = BetterAuth(verifiers=[JwtVerifier(base_url="https://auth.example.com")])

    **`base_url` is the whole of the trust configuration.** Canonicalized once
    (`normalize_base_url`), it is the required `iss`, the required `aud`, and the origin the
    key set is fetched from - all three, because that is what upstream sets them to. Nothing
    is ever derived from the incoming request: a Host header is attacker-controlled, and an
    issuer taken from one would be an issuer an attacker chose (D-010).

    What is refused, and why each one is here rather than left to the JWT library:

    - **An algorithm outside the allowlist**, checked against the token header before any key
      is looked at. The allowlist is asymmetric-only and validated at construction, so `HS256`
      - the attack that signs a token with the *published* public key as an HMAC secret - is
      not configurable at all, and `none` never reaches a decode.
    - **A `crit` header declaring critical extensions**, refused right after the header is read
      and with no fetch. RFC 7515 4.1.11: a recipient must understand every extension a `crit`
      names, or reject - Better Auth emits none and this library implements none, so any
      declaration is a no, an empty list and a non-list included. Left to PyJWT the answer is
      version-dependent (it honours the one extension it implements, `b64`, and older versions
      honoured every name), which is exactly why it is decided here instead.
    - **A missing or unusable `kid`.** Every published key is never tried in turn: one weak
      key in a rotated set would otherwise verify anything.
    - **A missing `exp`, `iat`, `iss`, `aud` or `sub`.** PyJWT requires no claim by default,
      so a token with no `exp` verifies and never expires unless the requirement is spelled
      out - it is, on every decode.
    - **A token whose lifetime exceeds `max_token_lifetime`**, even when every signature and
      claim is good. Upstream issues fifteen minutes; a token claiming a year means the Node
      side was misconfigured or replaced, and this is the only place that would notice.

    Every refusal is a `SessionError`, so the response is the uniform 401 whatever went wrong,
    except a key set that cannot be had under `BetterAuth(unavailable_status=503)`.
    The `reason` carries a fingerprint of the credential and never the credential, because
    error reporters serialize exception attributes and capture frame locals (D-018).

    **On timing.** The responses are byte-identical, but a refusal decided locally returns
    faster than one that had to fetch a key set, so the *latency* of an answer says something
    the body does not. Two things bound it rather than hide it: everything an attacker can
    control locally - the algorithm, the `kid`, the shape of the token - is refused with no
    fetch at all, and a fetch that does happen is bounded by the transport's timeout budget
    and, for an unknown `kid`, by the refetch window. No artificial delay is added: padding a
    security answer to a fixed time would make every legitimate request pay for it, and would
    still be visible under load.

    Args:
        base_url: The Better Auth server's origin, exactly as its own `baseURL` is set.
            Keyword-only, required, canonicalized at construction; `http` is accepted only
            for a loopback host.
        transport: The HTTP client used for the key set. Defaults to a `HttpxTransport`
            built here - so a missing `httpx` stops the application from starting rather
            than surfacing on the first request; with only `httpx2` installed, pass
            `Httpx2Transport()`. An injected one is used as it is, and its lifetime stays
            with whoever built it.
        algorithms: The signature algorithms this deployment accepts, defaulting to
            `("EdDSA",)`, which is what better-auth's `jwt` plugin issues. Every entry must
            be one this library can verify asymmetrically.
        leeway: Seconds of clock skew allowed on `exp` and `nbf`, at most 60. More than that
            is a policy decision this library will not make quietly.
        max_token_lifetime: The largest `exp - iat` a token may declare, in seconds.
            Defaults to 900 plus `leeway`, which is upstream's own token lifetime.
        cache_ttl: How long a fetched key set stays fresh, in seconds; at least 60.
        max_stale: How long past its last successful fetch a key set is still honoured while
            refetching it fails, in seconds; 86400 (a day) by default, and never below
            `cache_ttl`. Past it the key set is not honoured - a key upstream withdrew during
            the outage would otherwise keep verifying - and every token is answered
            `AuthServiceUnavailable` until a refetch succeeds. There is no way to switch the
            bound off; pass a longer explicit duration if a day does not cover your outages.

    Raises:
        ConfigurationError: For any unusable configuration, at construction: a `base_url`
            that is not an origin, an algorithm this library will not verify, a leeway or
            lifetime outside its bounds, a `cache_ttl` below its floor, a `max_stale` that is
            not a finite number of seconds at least `cache_ttl`, a transport that is not one,
            or a missing `httpx`.
    """

    def __init__(
        self,
        *,
        base_url: str,
        transport: Transport | None = None,
        algorithms: Sequence[str] = DEFAULT_ALGORITHMS,
        leeway: float = 0.0,
        max_token_lifetime: float | None = None,
        cache_ttl: float = CACHE_TTL,
        max_stale: float = MAX_STALE,
    ) -> None:
        self.credential_source = CREDENTIAL_SOURCE
        self._origin = normalize_base_url(base_url)
        self._algorithms = _validated_algorithms(algorithms)
        self._leeway = _validated_leeway(leeway)
        self._max_token_lifetime = _validated_lifetime(max_token_lifetime, self._leeway)
        self._transport = (
            usable_default(default_transport(VERIFIER), VERIFIER)
            if transport is None
            else transport
        )
        self._keys = JwksClient(
            base_url=self._origin,
            transport=self._transport,
            algorithms=self._algorithms,
            cache_ttl=cache_ttl,
            max_stale=max_stale,
        )

    @property
    def origin(self) -> str:
        """The canonical origin: the required `iss`, the required `aud`, and the JWKS host."""
        return self._origin

    @property
    def jwks_uri(self) -> str:
        """The pinned key-set URL this verifier fetches from, and the only one it will."""
        return self._keys.uri

    @property
    def algorithms(self) -> tuple[str, ...]:
        """The accepted signature algorithms, as validated at construction."""
        return self._algorithms

    @property
    def leeway(self) -> float:
        """Seconds of clock skew allowed on `exp` and `nbf`."""
        return self._leeway

    @property
    def max_token_lifetime(self) -> float:
        """The largest `exp - iat` this verifier will accept, in seconds."""
        return self._max_token_lifetime

    @property
    def transport(self) -> Transport:
        """The HTTP boundary the key set is fetched through."""
        return self._transport

    async def prepare(self) -> None:
        """Fetch the key set once, at startup, and fail closed on an answer that is no key set.

        Wire it through a lifespan handler - `FastAPI(lifespan=auth.lifespan)`, or
        `await auth.startup()`. The first token then finds the set this fetched. Idempotent: while
        the set is fresh a second call fetches nothing.

        A **wrong answer** stops the application from starting: a status other than `200`, a
        redirect included, an answer that is not JSON or not a key set, or a set that holds keys
        and none this verifier can use, such as one for another algorithm than `algorithms=`
        accepts. A server that **cannot answer now** does not, because this mode outlives the auth
        server: no connection, a timeout, a `408`, `425`, `429` or any `5xx`, and an answer the
        transport refuses unread. Nor does a set of no keys. The application then starts, with the
        `WARNING` a failed fetch always writes, and the next fetch is a token's. A wrong answer is
        no reason to stop either while a key set fetched before is still honoured.

        One call waits for the auth server as long as its transport does, and is cancelled after 30
        seconds. It spends the window of ten seconds between two fetches, as any fetch does.

        Raises:
            ConfigurationError: A wrong answer. The message names the address and what was wrong.
                One that a transport raises itself leaves as it is, and so does a `SessionError`,
                such as `InvalidCredential`; an `AuthServiceUnavailable` does not, it is the
                `WARNING` and a start. A second call in the ten seconds after such an error raises
                this one, with the first one's class.
        """
        starved: MemoryError | None = None
        try:
            try:
                fault = await self._keys.prove()
                if fault is None:
                    return
                raise ConfigurationError(
                    f"JwtVerifier got no key set it can use during startup: {fault}. Every bearer"
                    " token would be refused. Unless the fault itself says what to change, check"
                    " base_url=, that Better Auth's jwt plugin is mounted there, and algorithms=;"
                    " or omit startup()/lifespan to let the first token fetch the key set instead."
                )
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            starved = None

    def extract(self, connection: HTTPConnection) -> str | _AmbiguousBearer | None:
        """Return the bearer token on this request, or `None` if there is not one.

        Structural only: the `Authorization` header, the `Bearer` scheme matched
        case-insensitively as RFC 7235 requires, and whatever follows it. Nothing is decoded
        and nothing is fetched - this runs on every verifier on every request.

        A blank token is *absent*, not present: an empty `Authorization: Bearer` header would
        otherwise be a credential, and an anonymous request carrying one would be refused by
        `current_session` and made ambiguous for anyone composing two verifiers.

        More than one `Authorization` header is a request no client should send (the header
        carries a single credential, not a comma-list), so it is a present-but-malformed
        credential: a marker `verify` turns into a refusal, rather than the first of the two
        being taken silently.
        """
        starved: MemoryError | None = None
        try:
            try:
                headers = connection.headers.getlist(AUTHORIZATION)
                if len(headers) > 1:
                    return _AMBIGUOUS_BEARER
                header = headers[0] if headers else None
                if not header:
                    return None
                scheme, separator, rest = header.partition(" ")
                if not separator or scheme.lower() != SCHEME:
                    return None
                return rest.strip() or None
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            # A request's own header lines, the bearer token among them.
            headers = header = scheme = separator = rest = starved = None

    async def verify(
        self, credential: str | _AmbiguousBearer, user_model: type[UserModelT]
    ) -> Session[UserModelT]:
        """Verify a bearer token and build the session it proves.

        Args:
            credential: The token this verifier's own `extract` returned, or the marker it
                returns for a request carrying more than one `Authorization` header.
            user_model: The `User` subclass to parse the claims into.

        Returns:
            The verified session. `expires_at` is the `exp` claim as an aware UTC datetime,
            `token` is `None` - JWT mode has no server-side session token to hand back - and
            `raw` is the decoded claims exactly as they arrived.

        Raises:
            InvalidCredential: For anything structurally or cryptographically wrong, and for a
                request that carried more than one `Authorization` header.
            SessionExpired: When `exp` has elapsed beyond `leeway`.
            AuthServiceUnavailable: When the key set could not be fetched or trusted. Still a
                refusal: a session this library cannot verify is one it must not honour. Each
                fetch that fails is logged at `WARNING`, and the next starts no sooner than ten
                seconds after the start of that one.
        """
        starved: MemoryError | None = None
        token = ""
        try:
            try:
                if isinstance(credential, _AmbiguousBearer):
                    raise InvalidCredential(
                        reason="more than one Authorization header on one request; a bearer"
                        " credential is carried by exactly one"
                    )
                token = credential
                marker = _checked_shape(token)
                header = _unverified_header(token, marker)
                _no_critical_extensions(header, marker)
                kid = _usable_kid(header, marker)
                algorithm = _allowed_algorithm(header, self._algorithms, marker)
                key = await self._key_for(kid, algorithm, marker)
                claims = _decoded(token, key, self, marker)
                _check_subject(claims, marker)
                _check_not_before(claims, marker)
                _check_lifetime(claims, self._max_token_lifetime, marker)
                return _session(claims, user_model)
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            # Reporters capture frame locals; this frame is the one they would blame us for. The
            # decoded claims are the user's personal data, as the token is a credential.
            credential = ""
            token = ""
            claims = None
            starved = None

    async def _key_for(self, kid: str, algorithm: str, marker: str) -> Jwk:
        found = await self._keys.key_for(kid)
        if found is None:
            raise InvalidCredential(reason=f"no published key for kid={safe_label(kid)} {marker}")
        if found.algorithm != algorithm:
            raise InvalidCredential(
                reason=f"header says alg={algorithm}, key {safe_label(kid)} is"
                f" {safe_label(found.algorithm)} {marker}"
            )
        return found


def _checked_shape(credential: object) -> str:
    """The cheap refusals, before a parser sees anything: a marker for the reasons, or a no.

    Every path drops the credential from its own frame before raising: a reporter that
    captures frame locals would otherwise lift the raw token straight out of this frame's
    traceback (D-018/D-094), the channel the deep-path helpers already close.
    """
    if not isinstance(credential, str) or not credential:
        kind = type(credential).__name__
        credential = ""
        raise InvalidCredential(reason=f"credential is not a token: {kind}")
    marker = fingerprint(credential)
    length = len(credential)
    separators = credential.count(".")
    credential = ""
    if length > MAX_TOKEN_BYTES:
        raise InvalidCredential(reason=f"token is {length} bytes, over the cap {marker}")
    if separators != DOT_SEPARATORS:
        raise InvalidCredential(reason=f"token is not three dot-separated segments {marker}")
    return marker


def _unverified_header(token: str, marker: str) -> Mapping[str, Any]:
    """The JOSE header, read *before* anything is verified, and used for nothing else.

    Only two values are taken from it, and both are checked against configuration rather than
    trusted: the `kid` to look up, and the `alg` to match against the key's own.
    """
    try:
        try:
            return jwt.get_unverified_header(token)
        except (jwt.PyJWTError, ValueError, TypeError, RecursionError) as exc:
            failure = type(exc).__name__
    finally:
        token = ""  # whatever the library raises, uncaught types included
    raise InvalidCredential(reason=f"unreadable token header [{failure}] {marker}") from None


def _no_critical_extensions(header: Mapping[str, Any], marker: str) -> None:
    """RFC 7515 4.1.11: `crit` names extensions a recipient must understand, or refuse.

    Upstream emits none and this library implements none, so any declaration is a refusal -
    an empty list and a non-list included, because both are still a declaration. Left to the
    JWT library the answer would depend on which version is installed: `b64` (RFC 7797) is
    understood there and would be honoured, and older versions honoured every extension name.
    """
    if "crit" in header:
        raise InvalidCredential(
            reason=f"token declares critical header extensions; none are supported {marker}"
        )


def _usable_kid(header: Mapping[str, Any], marker: str) -> str:
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise InvalidCredential(reason=f"token names no key id {marker}")
    return kid


def _allowed_algorithm(header: Mapping[str, Any], allowed: Sequence[str], marker: str) -> str:
    """The header may only *choose among* algorithms configuration already permitted."""
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in allowed:
        raise InvalidCredential(reason=f"alg={safe_label(algorithm)} is not allowed {marker}")
    return algorithm


def _decoded(token: str, key: Jwk, verifier: JwtVerifier, marker: str) -> Mapping[str, Any]:
    """Signature, issuer, audience, expiry and the required claims, in one PyJWT call.

    `algorithms` is the configured allowlist and never the token's own header (RFC 8725 2.1),
    `require` is spelled out because PyJWT requires nothing by default, and `issuer` and
    `audience` are the canonical origin.
    """
    try:
        try:
            return jwt.decode(
                token,
                key=key.key,
                algorithms=list(verifier.algorithms),
                options={"require": list(REQUIRED_CLAIMS)},
                issuer=verifier.origin,
                audience=verifier.origin,
                leeway=verifier.leeway,
            )
        except jwt.ExpiredSignatureError:
            expired, failure = True, "ExpiredSignatureError"
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError, RecursionError) as exc:
            # OverflowError: a date claim's int() conversion inside PyJWT, should a version not
            # catch it itself - the claim is the token's, so it is the token that is refused.
            expired, failure = False, type(exc).__name__
    finally:
        token = ""  # whatever the library raises, uncaught types included
    if expired:
        raise SessionExpired(reason=f"token expired [{failure}] {marker}") from None
    raise InvalidCredential(reason=f"token rejected [{failure}] {marker}") from None


def _check_subject(claims: Mapping[str, Any], marker: str) -> None:
    """`sub` is the identity every authorization decision downstream keys on.

    This and the two checks below read what they need and drop the claims, which carry the
    user's personal data, before their refusal can put the frame on a traceback.
    """
    subject = claims.get("sub")
    del claims
    if not isinstance(subject, str) or not subject.strip():
        raise InvalidCredential(reason=f"sub identifies nobody {marker}")


def _check_not_before(claims: Mapping[str, Any], marker: str) -> None:
    """An `nbf` that is present must be a NumericDate, as `iat` and `exp` must.

    PyJWT checks `nbf` against the clock through `int()`, which accepts `true`, `"1"` and an
    integer far past any representable time, so its check passing says nothing about the shape.
    """
    present = "nbf" in claims
    not_before = claims.get("nbf")
    del claims
    if present and _numeric_date(not_before) is None:
        raise InvalidCredential(reason=f"nbf is not a usable number {marker}")


def _check_lifetime(claims: Mapping[str, Any], ceiling: float, marker: str) -> None:
    """A token upstream would never have minted, however well it is signed."""
    issued = _numeric_date(claims.get("iat"))
    expires = _numeric_date(claims.get("exp"))
    del claims
    if issued is None or expires is None:
        raise InvalidCredential(reason=f"iat or exp is not a number {marker}")
    lifetime = expires - issued
    if lifetime <= 0:
        raise InvalidCredential(reason=f"token lifetime {lifetime:.0f}s is not positive {marker}")
    if lifetime > ceiling:
        raise InvalidCredential(
            reason=f"token lifetime {lifetime:.0f}s exceeds the {ceiling:.0f}s ceiling {marker}"
        )


def _session(claims: Mapping[str, Any], user_model: type[UserModelT]) -> Session[UserModelT]:
    # The claims are the user's personal data. `parse_user` is the last gate and runs before
    # `_expiry`, as it always has, so a refused payload is the 401 it always was; whatever either
    # raises, this frame no longer holds the claims, and neither do theirs.
    raw = claims
    del claims
    failure: BaseException | None = None
    try:
        identified = _identified(raw)
        # Both outside the guard, in their old order: each fails as it did, frames and all.
        parsed = parse_user(user_model, identified)
        expires_at = _expiry(raw)
        try:
            return Session(user=parsed, expires_at=expires_at, token=None, raw=raw)
        except BaseException as exc:  # noqa: BLE001 - the same object is raised below
            failure = exc
        # as `parse_signed_value`: the traceback cleared and the links cut, from this frame
        BaseException.with_traceback(failure, None)
        BaseException.__dict__["__cause__"].__set__(failure, None)
        BaseException.__dict__["__context__"].__set__(failure, None)
        BaseException.__dict__["__suppress_context__"].__set__(failure, False)
        raise failure
    finally:
        identified = raw = {}
        parsed = None
        failure = None


def _expiry(claims: Mapping[str, Any]) -> datetime:
    """`exp` is already proven a number, and bounded by the lifetime ceiling above.

    Read, then the claims dropped, before `fromtimestamp` can raise for a number no date holds.
    """
    try:
        expires = _numeric_date(claims.get("exp"))
    finally:
        claims = {}
    assert expires is not None, "the lifetime check runs first"
    return datetime.fromtimestamp(expires, tz=timezone.utc)


def _identified(claims: Mapping[str, Any]) -> Mapping[str, Any]:
    """`sub` stands in when a payload carries no `id`, and never replaces one that does.

    Upstream's default payload is the whole user, so `id` is normally there - but
    `definePayload` lets an operator ship a slimmer token, and `sub` is the same value.
    Refusing an authentic, signed token because a field was renamed would be refusing the
    deployment, not the credential. `raw` still carries the claims exactly as they arrived.
    """
    try:
        if claims.get("id") is not None:
            return claims
        return {**claims, "id": claims.get("sub")}
    finally:
        claims = {}  # the answer is already computed; this frame keeps no copy (as `_expiry`)


def _numeric_date(value: object) -> float | None:
    """A claim as an RFC 7519 NumericDate in seconds, or `None` when it is not a usable one.

    `bool` is an `int`, and a claim of `true` is not a time. A JSON integer has no size limit,
    so one past the float range is refused here rather than allowed to raise `OverflowError`
    out of the verifier, and a non-finite float (JSON `Infinity`/`NaN`, which Python's parser
    accepts) is no time either.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _validated_algorithms(algorithms: object) -> tuple[str, ...]:
    """Annotated `Sequence[str]`; a bare string is a sequence of one-letter algorithms."""
    if isinstance(algorithms, (str, bytes, bytearray)) or not isinstance(algorithms, Sequence):
        raise ConfigurationError(
            "algorithms must be a sequence of algorithm names, such as ('EdDSA',); got"
            f" {type(algorithms).__name__}. A bare string is a sequence of its own letters."
        )
    entries = cast("Sequence[object]", algorithms)
    if not entries:
        raise ConfigurationError(
            "algorithms is empty, so no signature could ever verify. Pass at least one of"
            f" {list(SUPPORTED_ALGORITHMS)}."
        )
    checked: list[str] = []
    for entry in entries:
        if not isinstance(entry, str) or entry not in SUPPORTED_ALGORITHMS:
            raise ConfigurationError(
                f"algorithms lists {entry!r}, which this library will not verify. Accepted:"
                f" {list(SUPPORTED_ALGORITHMS)} - asymmetric only, and spelled exactly as JWA"
                " spells them. An HS* entry would let a key set's *public* key be used as a"
                " signing secret, and 'none' is not an algorithm."
            )
        if entry not in checked:
            checked.append(entry)
    return tuple(checked)


def _validated_leeway(leeway: object) -> float:
    if isinstance(leeway, bool) or not isinstance(leeway, (int, float)):
        raise ConfigurationError(
            f"leeway must be a number of seconds; got {type(leeway).__name__}."
        )
    if not math.isfinite(leeway) or leeway < 0 or leeway > MAX_LEEWAY:
        raise ConfigurationError(
            f"leeway must be between 0 and {int(MAX_LEEWAY)} seconds; got {leeway!r}. It is"
            " there for clock skew, and every second of it is a second of extra session life"
            " for an expired token. If you need more, verify the token yourself."
        )
    return float(leeway)


def _validated_lifetime(max_token_lifetime: object, leeway: float) -> float:
    if max_token_lifetime is None:
        return DEFAULT_LIFETIME + leeway
    if isinstance(max_token_lifetime, bool) or not isinstance(max_token_lifetime, (int, float)):
        raise ConfigurationError(
            "max_token_lifetime must be a number of seconds;"
            f" got {type(max_token_lifetime).__name__}."
        )
    if not math.isfinite(max_token_lifetime) or not 0 < max_token_lifetime <= MAX_LIFETIME:
        raise ConfigurationError(
            f"max_token_lifetime must be above 0 and at most {int(MAX_LIFETIME)} seconds; got"
            f" {max_token_lifetime!r}. It is the ceiling that catches a Node side minting"
            " long-lived tokens, so a ceiling of a day already accepts far more than upstream"
            " issues."
        )
    return float(max_token_lifetime)
