"""The server that keeps the rows of ended sessions, held as text.

`auth-preserve` is the Redis topology with `storeSessionInDatabase` and `preserveSessionInDatabase`
on. A live case that reached a server without them would find no row, or a row Better Auth deletes,
and every other server has to stay without them, since the rest of the live lane reads their rows.

Read as text, like `test_ci_guardrails.py`: there is no YAML parser in the locked dependencies.
"""

from __future__ import annotations

import pathlib
import re

from tests.test_ci_guardrails import compose_services

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVER = ROOT / "harness" / "auth-server" / "src"
AUTH_MJS = SERVER / "auth.mjs"
INDEX_MJS = SERVER / "index.mjs"
ECHO = ROOT / ".github" / "scripts" / "harness_better_auth_version.py"
SERVICE = "auth-preserve"
OPTIONS = {
    "STORE_SESSION_IN_DATABASE": "storeSessionInDatabase",
    "PRESERVE_SESSION_IN_DATABASE": "preserveSessionInDatabase",
}
"""Each variable the server reads, and the `session` option of Better Auth it sets."""


def test_the_server_runs_the_redis_topology_with_both_options_on() -> None:
    text = compose_services()[SERVICE]

    assert 'profiles: ["redis"]' in text
    assert "REDIS_URL: redis://redis:6379\n" in text
    assert "DATABASE_URL: postgres://harness:harness@postgres:5432/harness\n" in text
    for variable in OPTIONS:
        assert f'      {variable}: "1"\n' in text, variable
    for waited_on in ("postgres", "auth", "redis"):
        assert f"      {waited_on}:\n        condition: service_healthy\n" in text, waited_on


def test_no_other_server_keeps_the_rows() -> None:
    others = {name: text for name, text in compose_services().items() if name != SERVICE}

    assert "auth" in others
    for service, text in others.items():
        for variable in OPTIONS:
            assert variable not in text, service


def test_each_variable_sets_its_option_and_no_session_key_is_sent_when_unset() -> None:
    source = AUTH_MJS.read_text(encoding="utf-8")

    for variable, option in OPTIONS.items():
        assert f'const {option} = switchSetting("{variable}");' in source, variable
        assert f"...({option} !== undefined && {{ {option} }})," in source, option
    assert "...(Object.keys(session).length > 0 && { session })," in source


def test_the_server_answers_the_version_of_the_better_auth_it_imports() -> None:
    """The same file the canary's echo reads, resolved from the server's own folder."""
    source = INDEX_MJS.read_text(encoding="utf-8")
    echo = ECHO.read_text(encoding="utf-8")
    read = re.search(r'new URL\("(?P<path>[^"]+)", import\.meta\.url\)', source)

    assert read, "index.mjs reads no file beside itself"
    assert read["path"] == "../node_modules/better-auth/package.json"
    assert "/app/node_modules/better-auth/package.json" in echo
    assert 'app.get("/version", (c) => c.json({ betterAuth }));' in source
