"""One remembered outcome, and nothing else: upstream answered a dead cookie with 200 + null.

A `RemoteVerifier` with no local secret pays one upstream call to learn that a forged cookie names
no session. `NegativeCache` is what keeps a flood of the same forged cookie from paying that call
every time: the "200 + null" verdict is remembered for a short window, and a hit refuses locally
with zero outbound.

Three properties make the remembered verdict safe to trust:

- **The key is what upstream reads, and as much of it as somebody has checked.** Upstream
  percent-decodes the cookie before it reads it, so the entry is made from the decoded value and
  every encoding of one value is one entry. With `verified`, the keyring has checked the signature,
  and the entry is the token's. Without it nobody here has, and the entry is the whole decoded
  value's, signature included: the null may be the signature's fault, so it must not answer for the
  same token under another one. A better-auth session token is minted once from a CSPRNG and never
  revived, so one whose session has ended does not later name a live one. The two kinds are hashed
  under different labels, so an entry of one is never found as the other. The key is a 32-byte
  sha256, internal and never rendered; the 8-hex fingerprint would drive a denial off a 32-bit key
  (a false 401 for a real user on a birthday collision).
- **Exactly one outcome is cached.** Never `AuthServiceUnavailable` (caching a blip would amplify
  an outage into `ttl` seconds of refusals), never a structural refusal (free to redo), never
  expired/banned/mismatch (those are real sessions whose state can change).
- **The window is how long a flood is absorbed, not a correctness bound.** Nothing can revive the
  key, so a longer TTL only holds the flood longer; `0.0` disables the cache entirely - a
  representable "no cache" that costs one call per forged cookie and is never a bypass.

Every method is synchronous and holds no `await`, so under a single-threaded event loop there is no
preemption point to protect and no `anyio.Lock` (a lock with no await inside it is decoration).
Request coalescing is deliberately not done: the `CapacityLimiter` bounds concurrency, this bounds
repetition, and a waiter map whose failure mode delivers one caller's exception to another is worse
than one extra upstream call. `JwksClient` is deliberately not refactored onto this: its negative
cache is entangled with a refetch-window rule this has no analogue for.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable

NEGATIVE_TTL = 30.0
MIN_NEGATIVE_TTL = 0.0
MAX_NEGATIVE_TTL = 300.0
MAX_REMEMBERED_MISSES = 1024
MIN_REMEMBERED = 1
MAX_REMEMBERED = 65536
VERIFIED_TOKEN = b"token\0"
DECODED_VALUE = b"value\0"


class NegativeCache:
    """A bounded, expiring set of what upstream has answered `200 + null` about.

    An entry is made from a `subject` and `verified`: the token when the keyring verified its
    signature, the whole decoded cookie value when no secret is configured.

    Args:
        ttl: Seconds a remembered verdict stays live. `0.0` disables the cache: every method then
            no-ops, so a forged cookie always costs its one upstream call and the cache never holds
            anything. Validated by the verifier that builds this.
        max_remembered: The most verdicts held at once. Oldest-first eviction, correct because the
            oldest entry is the one closest to expiring.
        clock: A monotonic clock, injected so TTL boundaries are tested without sleeping.
    """

    __slots__ = ("_clock", "_entries", "_max", "_ttl")

    def __init__(self, *, ttl: float, max_remembered: int, clock: Callable[[], float]) -> None:
        self._ttl = ttl
        self._max = max_remembered
        self._clock = clock
        self._entries: dict[bytes, float] = {}

    @property
    def remembered(self) -> int:
        """How many verdicts are currently held. Bounded by `max_remembered` at all times."""
        return len(self._entries)

    def holds(self, subject: str, *, verified: bool) -> bool:
        """Whether this subject has a live `200 + null` verdict, expiring it lazily if not."""
        try:
            if self._ttl <= MIN_NEGATIVE_TTL:
                return False
            key = _key(subject, verified=verified)
            remembered_at = self._entries.get(key)
            if remembered_at is None:
                return False
            if self._clock() - remembered_at >= self._ttl:
                del self._entries[key]
                return False
            return True
        finally:
            # D-094: the clock is the caller's (`RemoteVerifier(clock=...)`), and what it raises
            # is logged with this frame on its traceback.
            subject = ""

    def remember(self, subject: str, *, verified: bool) -> None:
        """Record that upstream answered `200 + null` for this subject.

        Oldest-first eviction keeps the set bounded; a garbage-cookie space is the attacker's
        imagination, so the bound is what makes remembering it safe. A disabled cache (`ttl <= 0`)
        remembers nothing.
        """
        try:
            if self._ttl <= MIN_NEGATIVE_TTL:
                return
            key = _key(subject, verified=verified)
            while key not in self._entries and len(self._entries) >= self._max:
                self._entries.pop(next(iter(self._entries)))
            self._entries[key] = self._clock()
        finally:
            subject = ""  # as `holds`


def _key(subject: str, *, verified: bool) -> bytes:
    """The 32-byte sha256 of the subject under its kind's label. Never rendered, retains nothing."""
    label = VERIFIED_TOKEN if verified else DECODED_VALUE
    return hashlib.sha256(label + subject.encode("utf-8", "replace")).digest()
