"""The key set: fetched once, capped everywhere, and never asked for twice at the same time."""

from __future__ import annotations

import contextlib
import json
import logging
import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

import anyio
from jwt.algorithms import Algorithm, ECAlgorithm, OKPAlgorithm, RSAAlgorithm

from .best_effort import best_effort
from .errors import AuthServiceUnavailable, BetterAuthError, ConfigurationError, SessionError
from .newest_first import NewestThenOldestLock
from .reasons import safe_label, status_label, status_number
from .remote_probe import transient_class
from .start_up import START_UP_LIMIT
from .transport import Transport, TransportResponse, failure_name

logger = logging.getLogger("fastapi_better_auth")

JWKS_PATH = "/api/auth/jwks"
MAX_JWKS_BYTES = 64 * 1024
MAX_KEYS = 32
CACHE_TTL = 300.0
MIN_CACHE_TTL = 60.0
MAX_STALE = 86400.0
MIN_RSA_KEY_BITS = 2048
NEGATIVE_TTL = 60.0
REFETCH_INTERVAL = 10.0
MAX_REMEMBERED_MISSES = 256
MAX_NAMED_ALGORITHMS = 8
JSON_MEDIA_TYPES = frozenset({"application/json", "application/jwk-set+json"})

# The map is the second barrier against HS*: a symmetric algorithm has no entry, so no
# amount of configuration can put a shared secret on the path a signature is checked with.
LOADERS: Mapping[str, type[Algorithm]] = {
    "EdDSA": OKPAlgorithm,
    "ES256": ECAlgorithm,
    "ES512": ECAlgorithm,
    "PS256": RSAAlgorithm,
    "RS256": RSAAlgorithm,
}
SUPPORTED_ALGORITHMS: tuple[str, ...] = tuple(LOADERS)


def monotonic_clock() -> float:
    """The clock a `JwksClient` built without `clock=` reads: monotonic seconds.

    Monotonic rather than the wall clock, because every rule it times is an age - the cache's
    freshness, the refetch window, the negative cache - and an age read off the wall clock is
    stretched or cut by whoever sets that clock. Looked up on every read rather than bound at
    construction, so a test can wind it for a `JwtVerifier` it built through the public
    constructor (`tests/jwks_fixtures.py`), and the event loop's own clock is never touched.
    """
    return time.monotonic()


@dataclass(frozen=True)
class Jwk:
    """One published key, already loaded into the object a signature check needs.

    Attributes:
        kid: The key id exactly as upstream published it, which is what a token is matched on.
        algorithm: The key's own declared `alg`. A token's header must agree with it.
        key: The `cryptography` public key. Always asymmetric - see `LOADERS`.
        jwk: The entry as it arrived, kept for diagnosis.
    """

    kid: str
    algorithm: str
    key: Any
    jwk: Mapping[str, Any]


class JwksClient:
    """The key set behind one origin, and the policy that keeps fetching it from being a lever.

    A JWKS client is a network call whose *timing* an unauthenticated client controls, through
    a `kid` it chose. Every rule here follows from that: the URL is pinned to the operator's
    origin and never rebuilt from anything on a request, the body is capped and must be JSON
    or it is refused unread, concurrent misses collapse into one fetch, a `kid` that a fetch
    did not contain is remembered as unknown until the next fetch may start, and a fetch that
    succeeds or fails holds off the next until `refetch_interval` seconds after it started,
    however many new `kid`s arrive. A fetch whose own caller was cancelled does not count: the
    next caller may start another at once.

    Availability is bought exactly once, and for a bounded time: when a refetch fails, keys
    already fetched keep verifying tokens they signed for at most `max_stale` seconds past the
    last successful fetch. Past that, the set on hand may carry a key upstream has since
    withdrawn - after a compromise, say - so it is no longer honoured and every lookup is
    unavailable until a refetch succeeds. It buys nothing else - a `kid` that is not in the
    key set on hand is never accepted, and when the set is stale the honest answer is that it
    cannot be confirmed rather than that it is unknown.

    Every fetch refused as `AuthServiceUnavailable` is logged, whether or not a key set is left to
    serve. The refetch window bounds that, so there is no latch; a cancelled fetch logs nothing
    because it gives its window back.

    Internal. Nothing here is public API; `JwtVerifier` owns the one instance there is.

    Args:
        base_url: The canonical origin, already through `normalize_base_url`.
        transport: The HTTP boundary. Redirects are not followed, so a 3xx arrives as an
            answer and is refused like any other non-200.
        algorithms: The verifier's allowlist. A published key outside it is ignored rather
            than refused, because upstream may rotate through an algorithm we do not accept.
        cache_ttl: Seconds a fetched key set stays fresh. At least `MIN_CACHE_TTL`.
        max_stale: Seconds past its last successful fetch a key set is still honoured while
            refetches fail; at exactly that age it still is, a moment later it is not. At
            least `cache_ttl`, finite, and never `None`: there is no way to switch the bound off.
        negative_ttl: Seconds an unknown `kid` is remembered for.
        refetch_interval: Seconds from the start of a fetch that succeeded or failed until the
            next may start.
        max_bytes: The body cap handed to the transport.
        max_keys: The most keys a key set may carry.
        clock: A monotonic clock, replaceable so that cache policy can be tested without
            waiting for it. `None`, the default, reads `monotonic_clock`.

    Raises:
        ConfigurationError: If the transport is not one, `cache_ttl` is below the floor, or
            `max_stale` is not a finite number of seconds at least `cache_ttl`.
    """

    def __init__(
        self,
        *,
        base_url: str,
        transport: Transport,
        algorithms: Sequence[str],
        cache_ttl: float = CACHE_TTL,
        max_stale: float = MAX_STALE,
        negative_ttl: float = NEGATIVE_TTL,
        refetch_interval: float = REFETCH_INTERVAL,
        max_bytes: int = MAX_JWKS_BYTES,
        max_keys: int = MAX_KEYS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._uri = f"{base_url}{JWKS_PATH}"
        self._transport = _validated_transport(transport)
        self._algorithms = tuple(algorithms)
        self._cache_ttl = _validated_ttl(cache_ttl)
        self._max_stale = _validated_max_stale(max_stale, self._cache_ttl)
        self._negative_ttl = float(negative_ttl)
        self._refetch_interval = float(refetch_interval)
        self._max_bytes = max_bytes
        self._max_keys = max_keys
        self._clock = clock
        self._lock = NewestThenOldestLock()
        self._keys: Mapping[str, Jwk] | None = None
        self._fetched_at: float | None = None
        self._attempted_at: float | None = None
        self._cause: str | None = None
        # What was wrong with the last answer, when it was one no later fetch is likely to mend.
        self._fault: str | None = None
        # The class of an error that left the last fetch as itself. Nothing was logged of it.
        self._raised: str | None = None
        self._missing: dict[str, float] = {}

    @property
    def uri(self) -> str:
        """The pinned key-set URL, built once from the canonical origin."""
        return self._uri

    @property
    def waiting(self) -> int:
        """How many callers are queued behind the in-flight fetch. Observability for tests."""
        return self._lock.waiting

    @property
    def remembered(self) -> int:
        """How many unknown key ids are currently remembered. Bounded by construction."""
        return len(self._missing)

    async def key_for(self, kid: str) -> Jwk | None:
        """The key published under `kid`, or `None` when a key set we trust does not carry it.

        A `kid` the honoured-but-stale set carries never waits for the network: one such lookup
        refreshes and the rest are answered from the set on hand (`_stale_hit`). Every other
        miss queues behind the lock, where concurrent misses collapse into one fetch. A fetch whose
        caller is cancelled is started again by the next holder, so the turn goes to the newest
        waiter and the oldest by turns, not always to the one with the least time left
        (`newest_first`).

        Raises:
            AuthServiceUnavailable: When there is no key set to answer from - the first fetch
                failed, the one on hand is past `max_stale`, or it is stale and does not carry
                this `kid`.
        """
        hit = self._fresh_hit(kid)
        if hit is not None:
            return hit
        held = self._honoured()
        stale = None if held is None else held.get(kid)
        if stale is not None:
            return await self._stale_hit(kid, stale)
        async with self._lock:
            # Re-checked inside the lock: whoever held it may have fetched the answer already.
            hit = self._fresh_hit(kid)
            if hit is not None:
                return hit
            # The window wins over the negative cache (D-095): once it opens, a cached-absent
            # kid is re-fetched (a rotation resolves in refetch_interval, not negative_ttl);
            # inside the window the negative cache still short-circuits, so a flood is bounded.
            if self._may_fetch():
                await self._refresh()
            elif self._honoured() is not None and self._is_remembered(kid):
                return None
            return self._answer(kid)

    async def prove(self) -> str | None:
        """Fetch the key set for a start-up, as a token would, and say what is wrong with it.

        Under the same lock and the same window as `key_for`, so two calls make one fetch, and one
        inside the window of a wrong answer gives that answer's fault again. No `kid` is asked for,
        so none is remembered.

        Returns:
            What the auth server's answer lacks, for an operator, while no key is on hand that a
            token could be verified with. `None` otherwise, also when the server cannot answer now
            or answers a set of no keys: `_report` has then said so. Upstream answers that set when
            every key is past its grace period, until it signs the next token.

        Raises:
            ConfigurationError: One that the transport raises, as it is; so does any other error
                `_refresh` lets through. Inside the window of such a fetch, one that names
                its class: nothing else would say why there is no key.
        """
        fault: str | None = None
        raised: str | None = None
        with anyio.move_on_after(START_UP_LIMIT) as scope:
            async with self._lock:
                # A set no token can be verified with is not kept for `cache_ttl` here either.
                if self._may_fetch() and not (self._keys and self._is_fresh()):
                    with contextlib.suppress(AuthServiceUnavailable):  # `_refresh` has said it
                        await self._refresh()
                    if self._is_fresh() and not self._keys and self._fault is None:
                        self._report("it holds no key", serving=False)
                if not self._honoured():
                    fault, raised = self._fault, self._raised
        if scope.cancelled_caught:
            # Given back by `_refresh`, as any cancelled fetch: the first token may fetch at once.
            self._report(TimeoutError.__name__, serving=bool(self._honoured()))
        if raised is not None:
            raise ConfigurationError(
                f"JwtVerifier has no key set: the last fetch of {self._uri} raised {raised}, and"
                f" the next may start {self._refetch_interval:g} seconds after it. That error says"
                " why there is no key set."
            )
        return fault

    async def _stale_hit(self, kid: str, held: Jwk) -> Jwk | None:
        """A `kid` the stale, still-honoured set carries: refresh it once, never queue for it.

        The lock is taken without blocking. Whoever gets it refreshes - inside the refetch
        window like any fetch - and is answered by the set as it stands afterwards, so a key
        that refresh withdrew is refused. Whoever finds it held is answered from the set on
        hand at once, rather than waiting on a fetch that may hang until the transport's
        timeout. No task is spawned, so asyncio and trio behave the same.
        """
        if not self._may_fetch():
            return held
        try:
            self._lock.acquire_nowait()
        except anyio.WouldBlock:
            return held
        try:
            # Re-checked under the lock: a fetch may have finished between the two reads.
            if self._may_fetch() and not self._is_fresh():
                await self._refresh()
            return self._answer(kid)
        finally:
            self._lock.release()

    def _now(self) -> float:
        return monotonic_clock() if self._clock is None else self._clock()

    def _fresh_hit(self, kid: str) -> Jwk | None:
        keys = self._keys
        if keys is None or not self._is_fresh():
            return None
        return keys.get(kid)

    def _is_fresh(self) -> bool:
        return self._fetched_at is not None and self._now() - self._fetched_at < self._cache_ttl

    def _honoured(self) -> Mapping[str, Jwk] | None:
        """The key set on hand, while it is young enough to answer from; `None` once it is not.

        Every read that answers a lookup goes through here, so no path can serve a set past
        `max_stale`. The age is measured on the monotonic clock from the last *successful*
        fetch: a failed refetch confirms nothing about which keys upstream still publishes.
        """
        keys, fetched_at = self._keys, self._fetched_at
        if keys is None or fetched_at is None or self._now() - fetched_at > self._max_stale:
            return None
        return keys

    def _may_fetch(self) -> bool:
        """Whether the window of the last fetch that was not cancelled has passed, whoever asks. A
        generated `kid` is not a fetch trigger."""
        if self._attempted_at is None:
            return True
        return self._now() - self._attempted_at >= self._refetch_interval

    async def _refresh(self) -> None:
        """Attempt a fetch. A failure is survivable while the set on hand is honoured, not after."""
        # A cancelled attempt produced no answer, so it must not spend the window a bystander is
        # gated behind; a COMPLETED refusal keeps the stamp so a failing upstream stays rate-
        # limited (D-084/D-196). Only the cancellation exception rolls back - never a refusal.
        previous = self._attempted_at
        self._attempted_at = self._now()
        self._cause = self._fault = self._raised = None
        cancelled = anyio.get_cancelled_exc_class()
        failure: AuthServiceUnavailable | None = None
        try:
            try:
                keys = await self._fetched()
            except AuthServiceUnavailable as refusal:
                failure = refusal
            except cancelled:
                self._attempted_at = previous
                raise
            except Exception as own:
                self._raised = failure_name(own)  # for a start-up inside the window (`prove`)
                raise
            else:
                self._keys = keys
                self._fetched_at = self._now()
                self._missing.clear()
                return
            # Said outside the handler, where a log handler finds no exception in flight. `None` is
            # a custom transport's own refusal, whose words are not this library's.
            cause = failure_name(failure) if self._cause is None else self._cause
            serving = self._honoured() is not None
            self._report(cause, serving=serving)
            if serving:
                return
            raise failure  # the same object, with the links it came with
        finally:
            failure = None

    def _report(self, cause: str, *, serving: bool) -> None:
        """Say that a fetch failed."""
        with best_effort:
            if serving:
                logger.warning(
                    "jwks refresh failed for %s; serving the key set on hand (%s)", self._uri, cause
                )
            else:
                logger.warning(
                    "jwks fetch failed for %s (%s) and no usable key set is on hand; every token"
                    " is refused until a fetch succeeds",
                    self._uri,
                    cause,
                )

    def _failed(self, cause: str, reason: str, *, wrong: bool = False) -> AuthServiceUnavailable:
        """The refusal of a fetch, with the cause `_refresh` logs kept beside it.

        `reason` can hold a label the key set's publisher chose, and `cause` never does. `wrong`
        says that the server did answer, and not with a key set: what stops a start-up (`prove`).
        """
        self._cause = cause
        self._fault = reason if wrong else None
        return AuthServiceUnavailable(reason=reason)

    def _answer(self, kid: str) -> Jwk | None:
        keys = self._honoured()
        found = None if keys is None else keys.get(kid)
        if found is not None:
            return found
        if keys is not None and self._is_fresh():
            self._remember(kid)
            return None
        if keys is None and self._keys is not None:
            raise AuthServiceUnavailable(
                reason=f"the key set for {self._uri} is past max_stale={self._max_stale:g}s"
                f" since its last successful fetch; kid={safe_label(kid)} unconfirmed"
            )
        raise AuthServiceUnavailable(
            reason=f"no fresh key set for {self._uri}; kid={safe_label(kid)} unconfirmed"
        )

    def _is_remembered(self, kid: str) -> bool:
        at = self._missing.get(kid)
        if at is None:
            return False
        if self._now() - at >= self._negative_ttl:
            del self._missing[kid]
            return False
        return True

    def _remember(self, kid: str) -> None:
        """Bounded, because remembering every `kid` a generator invents is the flood again.

        Eviction is oldest-first, which a dict gives for free through insertion order, and
        which is also the right order: the oldest entry is the one closest to expiring.
        """
        while len(self._missing) >= MAX_REMEMBERED_MISSES:
            self._missing.pop(next(iter(self._missing)))
        self._missing[kid] = self._now()

    async def _fetched(self) -> Mapping[str, Jwk]:
        try:
            response = await self._transport.get(self._uri, max_bytes=self._max_bytes)
        except (BetterAuthError, SessionError):
            raise
        except Exception as exc:  # noqa: BLE001 - a Transport's error may carry the request
            name = failure_name(exc)
            failure = self._failed(name, f"jwks fetch failed [{name}] {self._uri}")
        else:
            return self._parsed(response)
        # Raised outside the handler: in there, even `from None` would keep a third-party
        # Transport's exception - and what it failed on - on __context__.
        raise failure from None

    def _parsed(self, response: TransportResponse) -> Mapping[str, Jwk]:
        self._check_answer(response)
        document = self._document(response)
        published: object = document.get("keys")
        if not isinstance(published, list):
            raise self._unusable("its 'keys' member is not a list")
        entries = cast("Sequence[object]", published)
        if len(entries) > self._max_keys:
            raise self._unusable(f"it carries {len(entries)} keys, over the {self._max_keys} cap")
        keys: dict[str, Jwk] = {}
        unloadable = sum(0 if self._collect(entry, keys) else 1 for entry in entries)
        if unloadable and not keys:
            # Every key that should have loaded did not: a corrupt set, not an empty one, and
            # answering "unknown kid" would send the operator hunting for a rotation instead.
            raise self._unusable(f"no key loaded; {unloadable} did not load")
        if entries and not keys:
            self._fault = self._none_usable(entries)
        return keys

    def _none_usable(self, entries: Sequence[object]) -> str:
        """The fault of a set that holds keys, and none a token could be verified with. Every entry
        has been through `_collect`, so each is an object with an `alg`."""
        offered = [cast("Mapping[str, Any]", entry)["alg"] for entry in entries]
        labels = list(dict.fromkeys([safe_label(each) for each in offered]))
        skipped = [each for each in offered if each in self._algorithms]
        return (
            f"jwks at {self._uri} holds no key this verifier can use: it offers"
            f" {', '.join(labels[:MAX_NAMED_ALGORITHMS])}, and algorithms= accepts"
            f" {', '.join(self._algorithms)}"
            + ("; each key it accepts was skipped, and a WARNING says why" if skipped else "")
        )

    def _check_answer(self, response: TransportResponse) -> None:
        status = status_number(response.status_code)
        if status != 200:
            label = status_label(status)
            raise self._failed(
                f"it answered {label}",
                f"jwks answered {label} from {self._uri}",
                wrong=status is None or transient_class(status) is None,
            )
        declared = response.headers.get("content-type", "")
        media = declared.split(";")[0].strip().lower()
        if media not in JSON_MEDIA_TYPES:
            raise self._unusable(
                f"it is served as {safe_label(media)}, not JSON", cause="it is not served as JSON"
            )

    def _document(self, response: TransportResponse) -> Mapping[str, Any]:
        # The refusal is raised OUTSIDE the except so `__context__` does not chain the
        # `JSONDecodeError` out - its `.doc` is the raw body (the house pattern, D-181).
        parsed: object = None
        try:
            parsed = json.loads(response.content)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
            unparseable = True
        else:
            unparseable = False
        if unparseable:
            raise self._unusable("it is not JSON") from None
        if not isinstance(parsed, dict):
            raise self._unusable("it is not a JSON object")
        return cast("Mapping[str, Any]", parsed)

    def _collect(self, entry: object, keys: dict[str, Jwk]) -> bool:
        """Add one published entry to `keys` if it is usable; `False` only if it would not load.

        An entry under an allowed `alg` whose material will not load is skipped, not refused:
        one key upstream mispublished - or published for a curve this library does not
        verify - costs the tokens that key signed, never the whole set. Its kid then answers
        as unknown. An entry that is not even shaped like a key still refuses the document.
        """
        if not isinstance(entry, dict):
            raise self._unusable("one of its keys is not an object")
        published = cast("Mapping[str, Any]", entry)
        kid = published.get("kid")
        algorithm = published.get("alg")
        if not isinstance(kid, str) or not kid.strip():
            raise self._unusable("one of its keys has no usable 'kid'")
        if not isinstance(algorithm, str) or not algorithm:
            raise self._unusable(
                f"key {safe_label(kid)} declares no 'alg'",
                cause="one of its keys declares no 'alg'",
            )
        loader = LOADERS.get(algorithm)
        if loader is None or algorithm not in self._algorithms or kid in keys:
            return True
        declared = _not_for_verifying(published)
        if declared is not None:
            self._skipped(kid, declared)
            return True
        key = _loaded(loader, published)
        if key is None:
            self._skipped(kid, "load")
            return False
        if loader is RSAAlgorithm and _rsa_bits(key) < MIN_RSA_KEY_BITS:
            self._skipped(kid, "size")
            return True
        keys[kid] = Jwk(kid=kid, algorithm=algorithm, key=key, jwk=published)
        return True

    def _skipped(self, kid: str, why: str) -> None:
        """One key dropped from an otherwise usable set - the correct blast radius.

        Refusing the whole document would be an outage for every token; dropping this key is
        an outage only for the tokens it signed, which then answer as an unknown `kid`.
        """
        with best_effort:
            logger.warning(
                "jwks key %s is not usable for signature verification (%s); it is skipped",
                safe_label(kid),
                why,
            )

    def _unusable(self, why: str, *, cause: str | None = None) -> AuthServiceUnavailable:
        """`cause` is given where `why` holds a label from the key set."""
        return self._failed(
            why if cause is None else cause, f"jwks at {self._uri} is unusable: {why}", wrong=True
        )


def _loaded(loader: type[Algorithm], published: Mapping[str, Any]) -> Any | None:
    """The loaded public key, or `None` when this entry's material will not load.

    Nothing of the failure is kept: the library's exception can quote the material it choked
    on, and the caller's warning names the key by a sanitized `kid` and one reason word only.
    """
    try:
        return loader.from_jwk(dict(published))
    except Exception:  # noqa: BLE001 - every library failure here means the same thing
        return None


def _not_for_verifying(published: Mapping[str, Any]) -> str | None:
    """Which of the JWK's own declarations says this key does not check signatures, if either.

    RFC 7517 4.2/4.3: `use` and `key_ops` are both optional, and absent means unrestricted -
    upstream publishes neither, so absence has to stay usable. Present and pointing elsewhere
    is the publisher saying so, and verifying with an encryption key anyway is using a key for
    what its owner said it is not for. A `key_ops` that is not a list is refused rather than
    searched: `"verify" in "verify"` is `True` for a string.
    """
    if "use" in published and published["use"] != "sig":
        return "use"
    if "key_ops" in published:
        operations = published["key_ops"]
        if not isinstance(operations, list) or "verify" not in cast("Sequence[object]", operations):
            return "key_ops"
    return None


def _rsa_bits(key: Any) -> int:
    """The modulus size of a loaded RSA key; 0 when the object cannot say, which skips it.

    Only asked of keys an RSA loader produced - an EC key carries a `key_size` too, and it is
    a curve size, so comparing it against an RSA floor would refuse every EC key published.
    """
    size: object = getattr(key, "key_size", 0)
    return size if isinstance(size, int) else 0


def _validated_transport(transport: object) -> Transport:
    """Annotated `Transport`; the object was built by someone else, at startup, from config."""
    if not isinstance(transport, Transport):
        raise ConfigurationError(
            f"transport must implement the Transport protocol - an async get(url, *,"
            f" headers, max_bytes) and post(...); got {type(transport).__name__}. Pass"
            " HttpxTransport(), Httpx2Transport(), or an adapter of your own."
        )
    return transport


def _validated_ttl(cache_ttl: object) -> float:
    if isinstance(cache_ttl, bool) or not isinstance(cache_ttl, (int, float)):
        raise ConfigurationError(
            f"cache_ttl must be a number of seconds; got {type(cache_ttl).__name__}."
        )
    if not math.isfinite(cache_ttl) or cache_ttl < MIN_CACHE_TTL:
        raise ConfigurationError(
            f"cache_ttl must be at least {int(MIN_CACHE_TTL)} seconds; got {cache_ttl!r}. Below"
            " that a key set is refetched often enough to be a fetch per request wearing a"
            " cache's name, and upstream's rate limit is then part of your auth path."
        )
    return float(cache_ttl)


def _validated_max_stale(max_stale: object, cache_ttl: float) -> float:
    """A finite bound no shorter than the cache TTL. There is deliberately no "off" value."""
    if isinstance(max_stale, bool) or not isinstance(max_stale, (int, float)):
        raise ConfigurationError(
            f"max_stale must be a number of seconds; got {type(max_stale).__name__}. There is no"
            " way to switch the bound off: a key set honoured forever keeps a key upstream"
            " withdrew verifying tokens for as long as the key set cannot be refetched. Pass a"
            " long explicit duration if a day is too short for your outages."
        )
    if not math.isfinite(max_stale) or max_stale < cache_ttl:
        raise ConfigurationError(
            f"max_stale must be a finite number of seconds no shorter than cache_ttl"
            f" ({cache_ttl:g}); got {max_stale!r}. It bounds how long a key set is honoured past"
            " its last successful fetch, and a set is honoured for cache_ttl without a refetch"
            " at all, so a shorter bound would refuse fresh keys."
        )
    return float(max_stale)
