"""A fetch that fails below the response is named by the HTTP client's own error class.

The shipped adapters translate every such error into one internal class, so that nothing of the
request rides out on it, and record beside its text the class of the error they translated. That
class, never the text, is what a `reason` and a log line name. A custom `Transport` can raise the
same internal class with any text it likes, which is why the text is not read.
"""

from __future__ import annotations

import logging
import pickle
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import httpx2
import pytest

from fastapi_better_auth import (
    AuthServiceUnavailable,
    Httpx2Transport,
    HttpxTransport,
    JwtVerifier,
    User,
)
from fastapi_better_auth._internal.reasons import REDACTED, UNNAMED
from fastapi_better_auth._internal.transport import TransportFailure, failure_name
from tests.jwt_fixtures import SIGNER
from tests.log_hygiene import capturing
from tests.remote_fixtures import COOKIE_VALUE, URI
from tests.remote_outage import LINE, NEEDLES, Deployment, lines
from tests.tokens import ORIGIN, claims

LIBRARIES: dict[str, tuple[Any, Callable[..., Any]]] = {
    "httpx": (httpx, HttpxTransport),
    "httpx2": (httpx2, Httpx2Transport),
}
ERRORS = ["ConnectError", "RemoteProtocolError", "ReadError"]
TIMEOUTS = ["ConnectTimeout", "ReadTimeout"]


def null_answer(module: Any) -> Any:
    """`null`, still to be read, as a client's answer to a stream is."""

    class Body(module.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"null"

    return module.Response(200, headers={"content-type": "application/json"}, stream=Body())


def unreachable(library: str, error: str, *, after: int = 0) -> tuple[Any, Any]:
    """A shipped adapter whose client answers `null` `after` times, then raises `error`, whose
    text and request both carry the cookie. The client comes with it, to be closed."""
    module, adapter = LIBRARIES[library]
    asked: list[object] = []

    def answer(request: Any) -> Any:
        asked.append(request)
        if len(asked) > after:
            raise getattr(module, error)(f"cookie: {COOKIE_VALUE}", request=request)
        return null_answer(module)

    client = module.AsyncClient(transport=module.MockTransport(answer))
    return client, adapter(client=client)


@pytest.mark.anyio
@pytest.mark.parametrize("error", ERRORS)
@pytest.mark.parametrize("library", list(LIBRARIES))
async def test_the_probe_names_the_clients_error(library: str, error: str) -> None:
    client, transport = unreachable(library, error)
    async with client:
        with capturing() as records:
            refusal = await Deployment(transport).refused()

    assert refusal.reason == f"get-session readiness probe could not reach [{error}] {URI}"
    assert lines(records) == [LINE % f"the readiness probe could not reach it ({error})"]


@pytest.mark.anyio
@pytest.mark.parametrize("error", ERRORS)
@pytest.mark.parametrize("library", list(LIBRARIES))
async def test_the_call_names_the_clients_error(library: str, error: str) -> None:
    client, transport = unreachable(library, error, after=2)
    async with client:
        with capturing() as records:
            refusal = await Deployment(transport).refused()

    assert refusal.reason == f"get-session fetch failed [{error}] {URI}"
    assert lines(records) == [LINE % f"the fetch failed ({error})"]
    assert not any(needle in line for needle in NEEDLES for line in lines(records))


@pytest.mark.anyio
@pytest.mark.parametrize("error", ERRORS)
@pytest.mark.parametrize("library", list(LIBRARIES))
async def test_the_key_set_fetch_names_the_clients_error(library: str, error: str) -> None:
    client, transport = unreachable(library, error)
    async with client:
        verifier = JwtVerifier(base_url=ORIGIN, transport=transport)
        with capturing() as records, pytest.raises(AuthServiceUnavailable) as caught:
            await verifier.verify(SIGNER.sign(claims()), User)

    assert caught.value.reason == f"jwks fetch failed [{error}] {ORIGIN}/api/auth/jwks"
    [line] = lines(records)
    assert f"({error})" in line


@pytest.mark.anyio
@pytest.mark.parametrize("error", TIMEOUTS)
@pytest.mark.parametrize("library", list(LIBRARIES))
async def test_a_clients_timeout_stays_the_builtin_one(library: str, error: str) -> None:
    """The adapters raise a plain `TimeoutError` for it, so its reasons are as they were."""
    client, transport = unreachable(library, error)
    async with client:
        refusal = await Deployment(transport).refused()
        with pytest.raises(AuthServiceUnavailable) as caught:
            await JwtVerifier(base_url=ORIGIN, transport=transport).verify(
                SIGNER.sign(claims()), User
            )

    assert refusal.reason == f"get-session readiness probe timed out [{URI}]"
    assert caught.value.reason == f"jwks fetch failed [TimeoutError] {ORIGIN}/api/auth/jwks"


class _Nameless(type):
    @property
    def __name__(cls) -> str:  # type: ignore[override]
        raise RuntimeError("no name")


class NamelessError(Exception, metaclass=_Nameless):
    """A class whose name cannot be read."""


class Derived(TransportFailure):
    """A custom transport's own subclass: its name is what it raised."""


def with_class(client_error: Any) -> TransportFailure:
    failure = TransportFailure(reason="[Planted] text")
    failure.client_error = client_error
    return failure


@pytest.mark.parametrize(
    ("error", "name"),
    [
        (TransportFailure(reason="x", client_error=ConnectionResetError), "ConnectionResetError"),
        (TransportFailure(reason="[ConnectError] x"), "TransportFailure"),
        (with_class("ConnectError"), "TransportFailure"),
        (with_class(ConnectionResetError()), "TransportFailure"),
        (with_class(str), "TransportFailure"),
        (with_class(type("forged\nline", (OSError,), {})), REDACTED),
        (Derived(reason="x", client_error=ConnectionResetError), "Derived"),
        (OSError("text"), "OSError"),
        (NamelessError("text"), UNNAMED),
    ],
    ids=[
        "the class an adapter recorded",
        "text alone",
        "text for the class",
        "an error for the class",
        "a class that is no error",
        "a class whose name is no plain label",
        "a subclass",
        "any other error",
        "no name to read",
    ],
)
def test_only_a_recorded_error_class_takes_the_place_of_the_errors_own(
    error: Exception, name: str
) -> None:
    assert failure_name(error) == name


def test_a_pickled_failure_keeps_its_text_and_not_the_class() -> None:
    """A client library's class may not be importable where the pickle is read."""
    failure = TransportFailure(reason="[ConnectError] x", client_error=httpx.ConnectError)

    restored = pickle.loads(pickle.dumps(failure))

    assert (restored.reason, restored.client_error) == ("[ConnectError] x", None)


def test_the_module_under_test_logs_nothing_itself() -> None:
    with capturing() as records:
        failure_name(TransportFailure(reason="x"))

    assert [record for record in records if record.levelno >= logging.WARNING] == []
