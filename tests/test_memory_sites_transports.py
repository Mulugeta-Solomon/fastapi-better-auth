"""The shipped transports: a memory failure beneath `get` or `post` leaves with nothing beneath it.

Planted on the cap check, which runs outside the exchange: inside it, every failure becomes a
`TransportFailure`, which the transports' own suites pin. `HttpxTransport` and `Httpx2Transport`
share these two methods. `tests/memory_sites.py` has the plant and the checks.
"""

from __future__ import annotations

import pytest

from fastapi_better_auth import HttpxTransport
from fastapi_better_auth._internal import httpx_transports
from tests.memory_sites import (
    ERRORS,
    OTHER_ERRORS,
    Plant,
    covers,
    frameless_from,
    left_by,
    stack_kept,
)

URL = "https://auth.example.com/api/auth/get-session"
COOKIE = "better-auth.session_token=memory-transport-credential-55c0e1"
LIMIT = 4096


@covers(
    ("httpx_transports.py", "_HttpxFamilyTransport.get"),
    ("httpx_transports.py", "_HttpxFamilyTransport.post"),
)
@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(ERRORS))
@pytest.mark.parametrize("method", ["get", "post"])
async def test_a_request(kind: str, method: str, monkeypatch: pytest.MonkeyPatch) -> None:
    plant = Plant(kind)
    monkeypatch.setattr(httpx_transports, "_validate_cap", plant.function())
    site = f"httpx_transports.py:{method}"

    async with HttpxTransport() as transport:
        if method == "get":
            left = await left_by(
                lambda: transport.get(URL, headers={"cookie": COOKIE}, max_bytes=LIMIT)
            )
        else:
            left = await left_by(
                lambda: transport.post(
                    URL, headers={"cookie": COOKIE}, content=COOKIE.encode(), max_bytes=LIMIT
                )
            )

    if kind in OTHER_ERRORS:
        assert stack_kept(plant, site) == []
    else:
        assert frameless_from(left, plant, site, [COOKIE], ignore=[transport]) == []
