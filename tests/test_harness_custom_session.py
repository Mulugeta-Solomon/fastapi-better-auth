"""The server that runs the `customSession` plugin, held as text.

`auth-custom-session` is the default server with one plugin more, which replaces the answer of
`get-session`. A live case that reached a server without it would hold the default answer to what is
said of the plugin's, and every other server has to stay without it.

Read as text, like `test_ci_guardrails.py`: there is no YAML parser in the locked dependencies.
"""

from __future__ import annotations

import pathlib

from tests.test_ci_guardrails import compose_services

ROOT = pathlib.Path(__file__).resolve().parents[1]
AUTH_MJS = ROOT / "harness" / "auth-server" / "src" / "auth.mjs"
SERVICE = "auth-custom-session"
VARIABLE = "CUSTOM_SESSION"
OTHER_SWITCHES = ("BEARER_REQUIRE_SIGNATURE", "REDIS_URL", "USE_SECURE_COOKIES", "COOKIE_PREFIX")
"""What would make it differ from the default server by more than the plugin."""


def test_the_server_is_the_default_one_with_the_plugin_on() -> None:
    text = compose_services()[SERVICE]

    assert 'profiles: ["postures"]' in text
    assert "DATABASE_URL: postgres://harness:harness@postgres:5432/harness\n" in text
    assert f'      {VARIABLE}: "1"\n' in text
    for variable in OTHER_SWITCHES:
        assert variable not in text, variable
    for waited_on in ("postgres", "auth"):
        assert f"      {waited_on}:\n        condition: service_healthy\n" in text, waited_on


def test_no_other_server_runs_the_plugin() -> None:
    others = {name: text for name, text in compose_services().items() if name != SERVICE}

    assert "auth" in others
    for service, text in others.items():
        assert VARIABLE not in text, service


def test_the_variable_adds_the_plugin_and_nothing_when_it_is_unset() -> None:
    source = AUTH_MJS.read_text(encoding="utf-8")

    assert f'const customised = switchSetting("{VARIABLE}")' in source
    assert "plugins: [jwt(), bearer({ requireSignature }), admin(), ...customised]," in source
