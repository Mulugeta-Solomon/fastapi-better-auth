"""`BetterAuth.outages()` over the shipped verifiers, each with its own dependency failing.

The stores and transports are fakes; the verifiers, their retry windows and their caches are real,
and run on the same hand-wound clock as the state.
"""

from __future__ import annotations

from typing import Any

import anyio
import pytest

from fastapi_better_auth import (
    AuthServiceUnavailable,
    CsrfDisabled,
    JwtVerifier,
    RemoteVerifier,
    SessionExpired,
    SessionRevoked,
    StoredSession,
)
from tests import remote_fixtures as remote
from tests.cookies import (
    CAPTURED_TOKEN,
    COOKIE,
    DOTTED_TOKEN,
    FAR_PAST,
    FakeStore,
    http,
    seeded_store,
    sign,
    stored_session,
    stored_user,
)
from tests.cookies import verifier as cookie_verifier
from tests.jwks_fixtures import wind_jwks_clock
from tests.outage_support import START, Asked, entry, wind_outage_clocks
from tests.remote_outage import NULL, SESSION, Upstream
from tests.tokens import ORIGIN, Clock, claims, ed25519_signer, key_set
from tests.transports import Reply, ScriptedTransport, json_reply

COOKIE_SOURCE = f"cookie:{COOKIE}"
BEARER = "header:authorization-bearer"
LOOKUP_TIMEOUT = 0.05
SIGNER = ed25519_signer("kid-cached")
STRANGER = ed25519_signer("kid-not-cached")


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return wind_outage_clocks(monkeypatch)


def with_token(token: str) -> Any:
    return http(cookie=f"{COOKIE}={sign(token)}")


SIGNED_IN = with_token(CAPTURED_TOKEN)
SIGNED_OUT = with_token("Unseeded0Token0Of0Thirty0Two0Chr")


# ---------------------------------------------------------------- Mode A


@pytest.mark.anyio
async def test_mode_a_a_store_that_is_down_is_listed_until_it_answers(clock: Clock) -> None:
    store = seeded_store()
    asked = Asked(clock, cookie_verifier(store=store))
    store.session_error = OSError("connection refused")

    await asked.down_for(0, 15, 30, request=SIGNED_IN)
    assert asked.listed == (entry(0, 30, 3, COOKIE_SOURCE),)

    store.session_error = None
    assert await asked.ask(SIGNED_IN) is None
    assert asked.listed == ()


@pytest.mark.anyio
async def test_mode_a_a_signed_out_cookie_does_not_hide_a_user_lookup_that_is_down(
    clock: Clock,
) -> None:
    """The session lookup completes, with a miss: that is no session, so it ends nothing."""
    store = seeded_store()
    store.sessions[CAPTURED_TOKEN] = stored_session(CAPTURED_TOKEN, user=None)
    store.user_error = OSError("connection refused")
    asked = Asked(clock, cookie_verifier(store=store))

    for moment in (0, 15, 30):
        await asked.down_for(moment, request=SIGNED_IN)
        assert await asked.ask(SIGNED_OUT) is not None

    assert asked.listed == (entry(0, 30, 3, COOKIE_SOURCE),)


@pytest.mark.anyio
@pytest.mark.parametrize("case", ["a miss", "a ban", "an expiry"])
async def test_mode_a_no_refusal_of_a_store_that_answers_ends_an_entry(
    clock: Clock, case: str
) -> None:
    store = seeded_store()
    if case == "a ban":
        store.sessions[DOTTED_TOKEN] = stored_session(DOTTED_TOKEN, user=stored_user(banned=True))
    if case == "an expiry":
        store.sessions[DOTTED_TOKEN] = stored_session(DOTTED_TOKEN, expires_at=FAR_PAST)
    asked = Asked(clock, cookie_verifier(store=store))
    store.session_error = OSError("connection refused")
    await asked.down_for(0, 15, 30, request=SIGNED_IN)
    before = asked.state().version

    store.session_error = None
    refused = await asked.ask(SIGNED_OUT if case == "a miss" else with_token(DOTTED_TOKEN))

    kinds = {"a ban": SessionRevoked, "an expiry": SessionExpired}
    assert refused is not None and not isinstance(refused, AuthServiceUnavailable)
    assert isinstance(refused, kinds.get(case, BaseException))
    assert asked.state().version == before
    assert asked.listed == (entry(0, 30, 3, COOKIE_SOURCE),)


class StalledStore(FakeStore):
    """A store whose session lookup never returns."""

    async def fetch_session_by_token(self, token: str) -> StoredSession | None:
        self.session_calls.append(token)
        await anyio.sleep_forever()
        raise AssertionError("unreachable")  # pragma: no cover


@pytest.mark.anyio
async def test_mode_a_lookups_that_time_out_together_count_once(clock: Clock) -> None:
    store = StalledStore()
    asked = Asked(clock, cookie_verifier(store=store, lookup_timeout=LOOKUP_TIMEOUT))

    async with anyio.create_task_group() as group:
        for _ in range(20):
            group.start_soon(asked.ask, SIGNED_IN)

    assert len(store.session_calls) == 20
    assert asked.state().version == 1


@pytest.mark.anyio
async def test_mode_a_callers_that_give_up_before_the_deadline_refuse_nobody(clock: Clock) -> None:
    """A deadline of the caller's own, shorter than `lookup_timeout`: the lookup is cancelled."""
    store = StalledStore()
    asked = Asked(clock, cookie_verifier(store=store, lookup_timeout=60.0))

    for moment in (0, 15, 30):
        asked.at(moment)
        async with anyio.create_task_group() as group:
            group.start_soon(asked.ask, SIGNED_IN)
            while len(store.session_calls) * 15 <= moment:
                await anyio.lowlevel.checkpoint()
            group.cancel_scope.cancel()

    assert len(store.session_calls) == 3
    assert asked.state().version == 0


# ---------------------------------------------------------------- Mode B


def bearer(signer: Any) -> Any:
    return http(authorization=f"Bearer {signer.sign(claims())}")


@pytest.mark.anyio
async def test_mode_b_a_key_set_that_was_never_fetched_is_listed_until_a_token_verifies(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = wind_jwks_clock(monkeypatch, start=START)
    transport = ScriptedTransport(OSError("connection refused"))
    asked = Asked(clock, JwtVerifier(base_url=ORIGIN, transport=transport))

    for moment in (0, 15, 30):
        keys.now = START + moment
        await asked.down_for(moment, request=bearer(SIGNER))
    assert asked.listed == (entry(0, 30, 3, BEARER),)

    transport.answers[:] = [json_reply(key_set(SIGNER))]
    keys.now = START + 45
    assert await asked.at(45).ask(bearer(SIGNER)) is None
    assert asked.listed == ()


@pytest.mark.anyio
async def test_mode_b_a_cached_key_that_still_verifies_ends_the_stretch_each_time(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The page says so: with a key set on hand, an outage of its endpoint stays unlisted."""
    keys = wind_jwks_clock(monkeypatch, start=START)
    transport = ScriptedTransport(json_reply(key_set(SIGNER)), OSError("connection refused"))
    asked = Asked(clock, JwtVerifier(base_url=ORIGIN, transport=transport))
    assert await asked.ask(bearer(SIGNER)) is None

    for moment in (400, 420, 440, 460):
        keys.now = START + moment
        await asked.down_for(moment, request=bearer(STRANGER))
        assert await asked.ask(bearer(SIGNER)) is None

    assert asked.listed == ()


# ---------------------------------------------------------------- Mode C


REMOTE_SOURCE = f"cookie:{remote.COOKIE_NAME}"


def remote_mode(upstream: Upstream, clock: Clock) -> RemoteVerifier:
    return RemoteVerifier(
        base_url=remote.ORIGIN,
        transport=upstream,
        csrf=CsrfDisabled(reason="these rows are about outages, not cross-site requests"),
        secure_cookies=False,
        clock=clock,
    )


@pytest.mark.anyio
async def test_mode_c_a_probe_that_never_passed_is_listed(clock: Clock) -> None:
    """The auth server answers 503 from the first probe on, so no call is ever made. Between two
    probes a request is refused without asking anybody, and that counts as well."""
    upstream = Upstream(probe=Reply(b"", status=503))
    asked = Asked(clock, remote_mode(upstream, clock))

    await asked.down_for(*range(31), request=remote.with_cookie())
    assert asked.listed == (entry(0, 30, 31, REMOTE_SOURCE),)
    assert upstream.calls == 0
    assert 1 < upstream.probes < 31

    upstream.probe = NULL
    assert await asked.at(45).ask(remote.with_cookie()) is None
    assert asked.listed == ()


@pytest.mark.anyio
async def test_mode_c_one_429_can_refuse_long_enough_to_be_listed(clock: Clock) -> None:
    limited = Reply(b"", status=429, headers=(("retry-after", "60"),))
    upstream = Upstream(limited)
    asked = Asked(clock, remote_mode(upstream, clock))

    await asked.down_for(0, 15, 30, request=remote.with_cookie())

    assert upstream.calls == 1
    assert asked.listed == (entry(0, 30, 3, REMOTE_SOURCE),)
    upstream.answer = SESSION
    assert await asked.at(61).ask(remote.with_cookie()) is None
    assert asked.listed == ()


@pytest.mark.anyio
async def test_mode_c_a_null_for_a_signed_out_user_ends_nothing(clock: Clock) -> None:
    upstream = Upstream(OSError("connection refused"))
    asked = Asked(clock, remote_mode(upstream, clock))
    await asked.down_for(0, 15, 30, request=remote.with_cookie())

    upstream.answer = NULL
    refused = await asked.at(40).ask(remote.with_cookie())

    assert refused is not None and not isinstance(refused, AuthServiceUnavailable)
    assert asked.listed == (entry(0, 30, 3, REMOTE_SOURCE),)
