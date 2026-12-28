"""The Redis store's line, and the cookie verifier's about a store, are written with no error in
flight. `test_store_lookup_warning.py` holds the SQL stores to the same.

A log handler that reads `sys.exc_info()` by itself finds nothing there. What the line says, how
often it comes and what the caller is answered are held by the suites of each store; here the line
only has to be written once.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from typing import Any

import pytest

from fastapi_better_auth import (
    AuthServiceUnavailable,
    RedisSessionStore,
)
from tests.cookies import (
    CAPTURED_TOKEN,
    COOKIE,
    FakeStore,
    http,
    run,
    sign,
    stored_session,
    verifier,
)
from tests.log_hygiene import LIBRARY_LOGGER, capturing, errors_in_flight
from tests.stores import TOKEN, RecordingRedis


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def heads(records: list[logging.LogRecord]) -> list[str]:
    return [str(each.msg)[:20] for each in records if each.name == LIBRARY_LOGGER]


FAILING = {
    "the session's lookup": lambda: FakeStore(session_error=ValueError("the store broke")),
    "the user's lookup": lambda: FakeStore(
        sessions={CAPTURED_TOKEN: stored_session(CAPTURED_TOKEN, user=None)},
        user_error=ValueError("the store broke"),
    ),
}


@pytest.mark.anyio
@pytest.mark.parametrize("store", FAILING.values(), ids=list(FAILING))
async def test_the_verifier_s_line_about_a_store_that_raised(
    store: Any, records: list[logging.LogRecord]
) -> None:
    with errors_in_flight() as seen, pytest.raises(AuthServiceUnavailable) as caught:
        await run(verifier(store=store()), http(cookie=f"{COOKIE}={sign(CAPTURED_TOKEN)}"))

    assert heads(records) == ["session store lookup"]
    assert seen == [None]
    assert (caught.value.__cause__, caught.value.__context__) == (None, None)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "value", ["not json", b"\xff", "[" * 40_000], ids=["text", "bytes", "deep"]
)
async def test_the_redis_store_s_line_about_a_value_that_is_not_json(
    value: str | bytes, records: list[logging.LogRecord]
) -> None:
    store = RedisSessionStore(client=RecordingRedis({TOKEN: value}))

    with errors_in_flight() as seen:
        assert await store.fetch_session_by_token(TOKEN) is None

    assert heads(records) == ["stored %s is unusabl"]
    assert "it is not JSON" in records[-1].getMessage()
    assert seen == [None]
