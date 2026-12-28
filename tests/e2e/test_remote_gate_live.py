"""The Mode C bearer gate against two live Better Auth servers, one in each posture.

`refuse_unsigned_bearer=True` turns the probe's advisory bearer rung into a refusing one, and the
whole point of the flag is that a deployment stops rather than starts. That is a claim about a
*live* server's configuration, so a scripted double cannot settle it: the unit lane proves the
mapping, this lane proves the two postures a real `bearer()` plugin actually produces.

`:3100` is the permissive default (`requireSignature: false`) and must refuse `prepare()`;
`:3102` is the same image with `requireSignature: true` and must pass it. The discriminator either
way is whether the answer to one manufactured random token sets a cookie that the bare answer does
not — its name, never its value, never a real credential — which
`test_conformance.py::TestBearerPosture` pins on the wire independently of this library.

With `secret=` the pass is controlled by a signed cookie of no session, which has to come back
cleared; `test_unknown_session_live.py` pins that on the wire. `:3108` runs `customSession` over the
permissive default. It passes on the cleared cookie from one version on and not before, so the
control refuses it on the versions where the bearer rung alone has nothing to see.

Its own module, not a leg of `test_remote_live.py`: `refuse_unsigned_bearer` is a post-0.3.0
keyword, and a module that mentions it must skip on the published wheel rather than raise.

Asyncio only. The gate adds no concurrency of its own; the probe lock it runs under is proven on
both backends in the unit lane.
"""

from __future__ import annotations

import importlib.util
import inspect
import logging
from typing import Any

import pytest

from fastapi_better_auth import ConfigurationError, HttpxTransport, SharedSecret
from tests.skips import build_predates, build_predates_if, unimportable

from .conftest import HARNESS_SECRET

try:
    # Every name Mode C added after 0.1.0 belongs in here, not above: the canary's
    # published-wheel leg installs the last release, and one unguarded post-release import
    # raises before this guard is reached, killing the lane it exists to keep green.
    from fastapi_better_auth import CsrfDisabled, RemoteVerifier

    from .kept_sessions import server_version
    from .test_unknown_session_live import PASSED_ON_FROM
except ImportError as exc:
    unimportable(
        exc,
        predates="this build of fastapi-better-auth-bridge publishes no remote mode",
    )

if "refuse_unsigned_bearer" not in inspect.signature(RemoteVerifier.__init__).parameters:
    # Added after 0.3.0. A wheel whose RemoteVerifier predates the keyword cannot run this module;
    # the honest answer is the same skip as a missing name, not a TypeError (D-256).
    build_predates(
        "this build of fastapi-better-auth-bridge predates refuse_unsigned_bearer"
        " (added after 0.3.0)"
    )

pytestmark = [pytest.mark.e2e, pytest.mark.anyio]

CSRF_REASON = "the probe carries no request at all; the rung is unit-tested"
UPSTREAM_FIX = "bearer({ requireSignature: true })"
UNCONTROLLED = "without a control"
UNPROVEN = "did not clear a cookie signed with secret="
ANOTHER_SECRET = "a-secret-no-harness-server-was-given"
CONTROLS = importlib.util.find_spec("fastapi_better_auth._internal.set_cookie") is not None
"""Whether the build under test controls the gate with `secret=` and says when nothing did."""
needs_the_control = build_predates_if(
    not CONTROLS, reason="this build of fastapi-better-auth-bridge does not control the bearer gate"
)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(autouse=True)
def nothing_said_yet(monkeypatch: pytest.MonkeyPatch) -> None:
    """The line about a pass that nothing controlled comes once for each address in a process."""
    if CONTROLS:
        from fastapi_better_auth._internal import remote_probe
        from fastapi_better_auth._internal.once import OnceByKey

        monkeypatch.setattr(remote_probe, "_uncontrolled", OnceByKey())


def gated(base: str, transport: HttpxTransport, **options: Any) -> RemoteVerifier:
    """The live verifier every leg uses, with the gate on."""
    options.setdefault("secure_cookies", False)
    return RemoteVerifier(
        base_url=base,
        csrf=CsrfDisabled(reason=CSRF_REASON),
        transport=transport,
        refuse_unsigned_bearer=True,
        **options,
    )


async def refusal_of(base: str, **options: Any) -> str | None:
    """What `prepare()` refuses the server at `base` with, or `None` where it passes."""
    async with HttpxTransport() as transport:
        try:
            await gated(base, transport, **options).prepare()
        except ConfigurationError as refusal:
            return str(refusal)
    return None


async def test_the_gate_refuses_a_permissive_server_at_startup(
    harness: str, caplog: pytest.LogCaptureFixture
) -> None:
    """`:3100` mounts `bearer({ requireSignature: false })`, so startup must not complete."""
    with caplog.at_level(logging.WARNING, logger="fastapi_better_auth"):
        async with HttpxTransport() as transport:
            verifier = gated(harness, transport)
            with pytest.raises(ConfigurationError) as refusal:
                await verifier.prepare()

    message = str(refusal.value)
    assert UPSTREAM_FIX in message, "the refusal must name the one-line upstream fix"
    assert verifier.uri in message
    assert not [r for r in caplog.records if "requireSignature" in r.getMessage()], (
        "the gate refuses; it does not also emit the advisory warning"
    )


async def test_the_gate_passes_a_strict_server(
    strict_harness: str, caplog: pytest.LogCaptureFixture
) -> None:
    """`:3102` is the same image with `requireSignature: true`: `prepare()` returns, and a build
    that has the control says it had no secret for it. The anti-vacuum control for the leg above —
    the refusal there is the posture and not the flag, because the flag alone refuses nothing
    here."""
    with caplog.at_level(logging.WARNING, logger="fastapi_better_auth"):
        async with HttpxTransport() as transport:
            verifier = gated(strict_harness, transport)
            await verifier.prepare()

    assert verifier.refuse_unsigned_bearer is True
    said = [UNCONTROLLED in record.getMessage() for record in caplog.records]
    assert said == ([True] if CONTROLS else [])


@needs_the_control
async def test_with_the_secret_a_strict_server_passes_and_nothing_is_said(
    strict_harness: str, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="fastapi_better_auth"):
        refused = await refusal_of(strict_harness, secret=SharedSecret(HARNESS_SECRET))

    assert refused is None
    assert not caplog.records


@needs_the_control
async def test_one_of_two_secrets_is_enough(strict_harness: str) -> None:
    both = [SharedSecret(ANOTHER_SECRET), SharedSecret(HARNESS_SECRET)]

    assert await refusal_of(strict_harness, secrets=both) is None


@needs_the_control
@pytest.mark.parametrize(
    "options",
    [
        {"secret": SharedSecret(ANOTHER_SECRET)},
        {"secret": SharedSecret(HARNESS_SECRET), "cookie_name": "harness.session_token"},
        {"secret": SharedSecret(HARNESS_SECRET), "secure_cookies": True},
    ],
    ids=["another-secret", "another-prefix", "the-secure-name"],
)
async def test_a_strict_server_that_does_not_know_the_signed_cookie_is_refused(
    strict_harness: str, options: dict[str, Any]
) -> None:
    refused = await refusal_of(strict_harness, **options)

    assert refused is not None
    assert UNPROVEN in refused


@needs_the_control
async def test_with_the_secret_a_permissive_server_is_refused_for_its_posture(
    harness: str,
) -> None:
    refused = await refusal_of(harness, secret=SharedSecret(HARNESS_SECRET))

    assert refused is not None
    assert UPSTREAM_FIX in refused


@needs_the_control
async def test_a_permissive_server_with_a_prefix_and_the_secure_name_is_refused(
    cookies_harness: str,
) -> None:
    """Whatever the verifier takes the cookie's name to be: here it is the wrong one."""
    refused = await refusal_of(cookies_harness)

    assert refused is not None
    assert UPSTREAM_FIX in refused


@needs_the_control
async def test_the_custom_session_server_is_refused_on_every_version_with_the_secret(
    custom_session_harness: str,
) -> None:
    version = server_version(custom_session_harness)

    refused = await refusal_of(custom_session_harness, secret=SharedSecret(HARNESS_SECRET))

    assert refused is not None, version
    assert (UPSTREAM_FIX if version >= PASSED_ON_FROM else UNPROVEN) in refused, version


@needs_the_control
async def test_without_the_secret_the_custom_session_server_is_refused_or_said_to_be_unproven(
    custom_session_harness: str, caplog: pytest.LogCaptureFixture
) -> None:
    version = server_version(custom_session_harness)

    with caplog.at_level(logging.WARNING, logger="fastapi_better_auth"):
        refused = await refusal_of(custom_session_harness)

    said = [UNCONTROLLED in record.getMessage() for record in caplog.records]
    if version >= PASSED_ON_FROM:
        assert refused is not None, version
        assert UPSTREAM_FIX in refused
        assert said == []
    else:
        assert refused is None, version
        assert said == [True]
