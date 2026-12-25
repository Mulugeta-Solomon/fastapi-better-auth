"""Shared pieces for the `BetterAuth.outages()` suites: the two clocks wound by hand, a verifier
that answers what a row tells it to, and one bridge asked the way FastAPI asks it."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from typing import Any, TypeVar

import anyio
import pytest
from starlette.requests import HTTPConnection

from fastapi_better_auth import AuthServiceUnavailable, BetterAuth, Outage, Session, User
from fastapi_better_auth._internal import outages
from fastapi_better_auth._internal.outages import OutageState
from tests.fakes import EXPIRES_AT, connection, resolver_of
from tests.tokens import Clock

UserModelT = TypeVar("UserModelT", bound=User)

EPOCH = datetime(2026, 12, 25, 9, 0, tzinfo=timezone.utc)
START = 1000.0
"""What the monotonic clock says at `EPOCH`."""

HEADER = "x-cred"
SOURCE = f"header:{HEADER}"
CREDENTIAL = "outage-credential-5d1c0b7e"
REASON = "the session store did not answer"


def wall(seconds: float) -> datetime:
    """The wall time `seconds` after the clocks were wound."""
    return EPOCH + timedelta(seconds=seconds)


def wind_outage_clocks(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """The two clocks a counted refusal reads, wound by hand and moving together.

    Where they are read is `outages.py`'s business alone, so no suite names the patch point.
    """
    clock = Clock(START)
    monkeypatch.setattr(outages, "monotonic_clock", clock)
    monkeypatch.setattr(outages, "wall_clock", lambda: wall(clock.now - START))
    return clock


def unavailable() -> AuthServiceUnavailable:
    return AuthServiceUnavailable(reason=REASON)


def entry(since: float, last: float, refusals: int, source: str = SOURCE) -> Outage:
    """The entry of a stretch whose first and last refusals were made at these seconds."""
    return Outage(credential_source=source, since=wall(since), last=wall(last), refusals=refusals)


class Answering:
    """Reads one header; `error` says what its next `verify` raises, and `None` is a session.

    With `gate` set, `verify` first says it is inside, and waits.
    """

    def __init__(self, header: str = HEADER) -> None:
        self.header = header
        self.credential_source = f"header:{header}"
        self.error: Callable[[], BaseException] | None = None
        self.gate: anyio.Event | None = None
        self.inside = 0

    def extract(self, connection: HTTPConnection) -> str | None:
        return connection.headers.get(self.header)

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        del credential
        error = self.error
        if self.gate is not None:
            self.inside += 1
            await self.gate.wait()
        if error is not None:
            raise error()
        return Session(user=user_model(id="u1"), expires_at=EXPIRES_AT, raw={})


class Asked:
    """One bridge over `verifiers`, its clocks wound, asked through the resolver FastAPI awaits."""

    def __init__(self, clock: Clock, *verifiers: Any, **settings: Any) -> None:
        self._ask_through(clock, BetterAuth(verifiers=list(verifiers), **settings))

    def _ask_through(self, clock: Clock, auth: BetterAuth) -> None:
        self.clock = clock
        self.auth = auth
        self._resolve = self.resolver_for(User)

    @classmethod
    def over(cls, clock: Clock, auth: BetterAuth) -> Asked:
        """The same, over a bridge the row built itself."""
        asked = cls.__new__(cls)
        asked._ask_through(clock, auth)
        return asked

    def resolver_for(
        self, user_model: type[User]
    ) -> Callable[[HTTPConnection], Awaitable[Session[Any] | None]]:
        return resolver_of(self.auth.current_session(user_model=user_model))

    def at(self, seconds: float) -> Asked:
        """The same bridge, with the clocks `seconds` after they were wound."""
        self.clock.now = START + seconds
        return self

    async def ask(self, request: HTTPConnection | None = None) -> BaseException | None:
        """What one request raised, or `None` for one that was let through."""
        try:
            await self._resolve(connection(x_cred=CREDENTIAL) if request is None else request)
        except Exception as raised:  # noqa: BLE001 - the row looks at what it was
            return raised
        return None

    async def down_for(self, *moments: float, request: HTTPConnection | None = None) -> None:
        """One request at each of `moments`, every one refused as unavailable."""
        for moment in moments:
            assert isinstance(await self.at(moment).ask(request), AuthServiceUnavailable)

    @property
    def listed(self) -> tuple[Outage, ...]:
        return self.auth.outages()

    def state(self, index: int = 0) -> OutageState:
        return self.auth._watched[index][1]  # pyright: ignore[reportPrivateUsage]
