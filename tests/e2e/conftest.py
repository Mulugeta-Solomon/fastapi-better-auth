"""Fixtures for the conformance lane. Requires the harness: docker compose -f harness/docker-compose.yml up -d"""

import functools
import os
import pathlib
import secrets
import subprocess
import urllib.parse
from collections.abc import Generator, Mapping
from dataclasses import dataclass, field
from typing import cast

import httpx
import pytest

from tests.skips import ci_enabled, environment_gap

from .response_note import response_note


def harness_port(variable: str, default: str) -> str:
    """A host port from its HARNESS_*_PORT variable, unset or empty meaning the default.

    This is what Compose's `${VAR:-default}` does in harness/docker-compose.yml, so the fixtures
    and the published ports agree whether the variable is absent or set to nothing.
    """
    return os.environ.get(variable, "").strip() or default


# Host ports follow harness/docker-compose.yml: one HARNESS_*_PORT variable moves both the
# published port and these defaults; a full URL variable still overrides everything.
AUTH_PORT = harness_port("HARNESS_AUTH_PORT", "3100")
AUTH_REDIS_PORT = harness_port("HARNESS_AUTH_REDIS_PORT", "3101")
AUTH_STRICT_PORT = harness_port("HARNESS_AUTH_STRICT_PORT", "3102")
AUTH_THROTTLED_PORT = harness_port("HARNESS_AUTH_THROTTLED_PORT", "3103")
AUTH_COOKIES_PORT = harness_port("HARNESS_AUTH_COOKIES_PORT", "3104")
AUTH_SERIAL_PORT = harness_port("HARNESS_AUTH_SERIAL_PORT", "3105")
AUTH_UUID_PORT = harness_port("HARNESS_AUTH_UUID_PORT", "3106")
AUTH_PRESERVE_PORT = harness_port("HARNESS_AUTH_PRESERVE_PORT", "3107")
AUTH_CUSTOM_SESSION_PORT = harness_port("HARNESS_AUTH_CUSTOM_SESSION_PORT", "3108")
POSTGRES_PORT = harness_port("HARNESS_POSTGRES_PORT", "15432")
REDIS_PORT = harness_port("HARNESS_REDIS_PORT", "16379")
# harness/mysql/docker-compose.yml, which the tests marked `mysql` run against.
MYSQL_PORT = harness_port("HARNESS_MYSQL_PORT", "13306")
AUTH_MYSQL_PORT = harness_port("HARNESS_AUTH_MYSQL_PORT", "3110")
AUTH_MYSQL_SERIAL_PORT = harness_port("HARNESS_AUTH_MYSQL_SERIAL_PORT", "3111")

HARNESS_URL = os.environ.get("HARNESS_URL", f"http://localhost:{AUTH_PORT}")
REDIS_HARNESS_URL = os.environ.get("REDIS_HARNESS_URL", f"http://localhost:{AUTH_REDIS_PORT}")
STRICT_HARNESS_URL = os.environ.get("STRICT_HARNESS_URL", f"http://localhost:{AUTH_STRICT_PORT}")
THROTTLED_HARNESS_URL = os.environ.get(
    "THROTTLED_HARNESS_URL", f"http://localhost:{AUTH_THROTTLED_PORT}"
)
COOKIES_HARNESS_URL = os.environ.get("COOKIES_HARNESS_URL", f"http://localhost:{AUTH_COOKIES_PORT}")
SERIAL_HARNESS_URL = os.environ.get("SERIAL_HARNESS_URL", f"http://localhost:{AUTH_SERIAL_PORT}")
UUID_HARNESS_URL = os.environ.get("UUID_HARNESS_URL", f"http://localhost:{AUTH_UUID_PORT}")
PRESERVE_HARNESS_URL = os.environ.get(
    "PRESERVE_HARNESS_URL", f"http://localhost:{AUTH_PRESERVE_PORT}"
)
CUSTOM_SESSION_HARNESS_URL = os.environ.get(
    "CUSTOM_SESSION_HARNESS_URL", f"http://localhost:{AUTH_CUSTOM_SESSION_PORT}"
)
HARNESS_SECRET = os.environ.get("HARNESS_SECRET", "harness-secret-do-not-use-in-production")
SEED_EMAIL = os.environ.get("SEED_EMAIL", "seed@example.com")
SEED_PASSWORD = os.environ.get("SEED_PASSWORD", "seed-password-123")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@example.com")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin-password-123")


def postgres_url(database: str) -> str:
    """The asyncpg URL of one database on the harness's Postgres, at its published port."""
    return f"postgresql+asyncpg://harness:harness@localhost:{POSTGRES_PORT}/{database}"


DEFAULT_DATABASE = "harness"
ID_MODE_DATABASES = {"serial": "harness_serial", "uuid": "harness_uuid"}
"""The database each id-mode server migrates: `harness/postgres/databases.sql` creates them."""

POSTGRES_URL = os.environ.get("HARNESS_POSTGRES_URL", postgres_url(DEFAULT_DATABASE))
SERIAL_POSTGRES_URL = os.environ.get(
    "HARNESS_SERIAL_POSTGRES_URL", postgres_url(ID_MODE_DATABASES["serial"])
)
UUID_POSTGRES_URL = os.environ.get(
    "HARNESS_UUID_POSTGRES_URL", postgres_url(ID_MODE_DATABASES["uuid"])
)
REDIS_URL = os.environ.get("HARNESS_REDIS_URL", f"redis://localhost:{REDIS_PORT}/0")

SESSION_COOKIE = "better-auth.session_token"
PASSWORD = "conformance-password-123"

COMPOSE_FILE = pathlib.Path(__file__).resolve().parents[2] / "harness" / "docker-compose.yml"

# The throttled service's /get-session rule, mirrored from RATE_LIMIT_GET_SESSION_MAX in
# harness/docker-compose.yml. Upstream keys the bucket on the last request it ALLOWED (a refused
# one leaves it untouched), so a window only clears after that many seconds without one.
THROTTLE_WINDOW_SECONDS = 10
THROTTLE_MAX = 3


PSQL_SCRIPT_ERROR = 3
"""psql's exit status for a script statement that failed with `ON_ERROR_STOP` set: `EXIT_USER`
(`src/bin/psql/mainloop.c:589-590` at REL_17_12, REL_18_7 and REL_19_0, the psql of each backend
line's Postgres image). It reached the database and refused the test's own SQL. Only a script gets
it: a failed `-c` statement exits 1 (`startup.c:377-385` at REL_17_12, `:382-390` at REL_18_7,
`:386-394` at REL_19_0), and a connection psql cannot make or keep exits 2 (`startup.c:306`,
`:311`, `:312`), so the statement goes in on standard input. psql's documentation states the same
exit statuses for 17, 18 and 19."""
HARNESS_DATABASES = frozenset({DEFAULT_DATABASE, *ID_MODE_DATABASES.values()})
"""Every database on the harness's Postgres: the one `POSTGRES_DB` creates, and the init file's."""


def psql_on_stdin(database: str = DEFAULT_DATABASE) -> tuple[str, ...]:
    """psql in the harness's Postgres container, in `database`, reading its script from standard
    input (`-f -`). `-T` keeps Compose from allocating a terminal, which would not pass standard
    input through."""
    return (
        "docker",
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "exec",
        "-T",
        "postgres",
        "psql",
        "-U",
        "harness",
        "-d",
        database,
        "-v",
        "ON_ERROR_STOP=1",
        "-f",
        "-",
    )


PSQL_ON_STDIN = psql_on_stdin()
"""The command for the default `harness` database."""
STDERR_EXCERPT_CHARS = 200
"""How much of the first stderr line a harness_sql message carries."""
START_THE_HARNESS = (
    "start it with docker compose -f harness/docker-compose.yml up -d --wait, with the docker CLI"
    " on PATH"
)


PRINTS_VALUES = frozenset({"auto", "long"})
"""The traceback styles that print the arguments of a frame. `short`, `line`, `native` and `no`
print none."""


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    """Under `CI`, render a failing live test without argument values or locals.

    Live fixtures and helpers hold session cookies and tokens, and a CI log is public: pytest's
    default style prints the arguments of a failing test's first and last frame, `-l` prints every
    local, `--full-trace` prints the arguments of every frame whatever `--tb` says, and each would
    carry one. The three options are set for the moment the report is built and put back after, so
    a test outside `tests/e2e/` in the same run and a developer's terminal are untouched. This
    conftest only reaches tests under `tests/e2e/`. `tests/test_live_tracebacks.py` and
    `tests/e2e/test_traceback_hygiene.py` prove it, on the pinned pytest and on the canary's.

    It does NOT cover assertion operand lines, assertion messages, exception text or captured log
    sections. Those stay the test's own job: bind a verdict to a bare bool before asserting, and
    describe a response with `response_note`. `CI` is read as each report is built, so a live test
    must not unset it. Nothing here may use more than pytest 8.0 has: the declared-floors unit job
    runs the proof on it.
    """
    option = item.config.option
    style, showlocals, fulltrace = option.tbstyle, option.showlocals, option.fulltrace
    if ci_enabled():
        if style in PRINTS_VALUES:
            option.tbstyle = "short"
        option.showlocals = False
        option.fulltrace = False
    try:
        return (yield)
    finally:
        option.tbstyle, option.showlocals, option.fulltrace = style, showlocals, fulltrace


def first_stderr_line(stderr: bytes) -> str:
    """The first line of a process's stderr, cut short. Never the command line or the SQL."""
    lines = stderr.decode(errors="replace").strip().splitlines()
    return lines[0][:STDERR_EXCERPT_CHARS] if lines else "(no stderr)"


def harness_sql(sql: str, *, database: str = DEFAULT_DATABASE) -> None:
    """Run one statement in a harness database through `docker compose exec psql`.

    `database` is one of `HARNESS_DATABASES`, `harness` unless named. Any other name raises
    `ValueError` before anything runs: psql would exit 2 on it, the status an unreachable harness
    gets, and a typo would skip locally as if the harness were down.

    The default harness is asked first, as the `harness` fixture asks it, whatever the database: a
    caller with no harness fixture in front of it must not start Docker on a machine where the
    harness is down.

    The statement goes in on standard input, never on the command line: psql then tells a refused
    statement (exit 3) from an unreachable database, and a session token in it stays out of the
    process list. Each call site passes one statement, so no transaction spans two.

    An unreachable database is an environment gap (fails under `CI`, skips elsewhere); a
    statement psql refused is a defect in the test and fails everywhere. Neither message carries
    the command line or the statement, which can name a session token.

    Session expiry and a database-direct ban cannot be manufactured through the API - upstream
    offers no endpoint that backdates `expiresAt`, and the admin ban route also deletes the
    user's sessions, which would make a ban leg pass for the wrong reason.
    """
    if database not in HARNESS_DATABASES:
        raise ValueError(f"{database!r} is not a harness database: {sorted(HARNESS_DATABASES)}")
    default_harness_up(HARNESS_URL)
    label = f"the {database} database"
    try:
        completed = subprocess.run(
            psql_on_stdin(database), input=sql.encode(), check=False, capture_output=True
        )
    except FileNotFoundError:
        environment_gap(
            f"{label} is not reachable: no docker CLI on PATH", provide=START_THE_HARNESS
        )
    code = completed.returncode
    if code == PSQL_SCRIPT_ERROR:
        pytest.fail(
            f"psql refused this test's statement against {label} (exit {code}):"
            f" {first_stderr_line(completed.stderr)}",
            pytrace=False,
        )
    if code != 0:
        environment_gap(
            f"{label} is not reachable through docker compose (exit {code}):"
            f" {first_stderr_line(completed.stderr)}",
            provide=START_THE_HARNESS,
        )


BASE_COMPOSE = "harness/docker-compose.yml"
MYSQL_COMPOSE = "harness/mysql/docker-compose.yml"


def _reachable(
    url: str,
    *,
    label: str,
    profile: str | None = None,
    note: str = "",
    compose: str = BASE_COMPOSE,
) -> str:
    """Skip locally when a harness posture is down; fail in CI, where a silent skip is worse.

    The message names the posture and the exception's type, never the URL, which an operator
    may have set to one carrying credentials. `note` follows the posture, in the local skip and in
    the CI failure alike: `environment_gap` puts nothing of `provide` in a skip, and a note is for
    a developer's machine."""
    try:
        resp = httpx.get(f"{url}/healthz", timeout=5)
        resp.raise_for_status()
    except Exception as exc:  # noqa: BLE001 - any failure means that posture is down
        flag = "" if profile is None else f" --profile {profile}"
        gap = f"{label} harness not reachable at its /healthz ({type(exc).__name__})"
        environment_gap(
            f"{gap}; {note}" if note else gap,
            provide=f"start it with docker compose -f {compose}{flag} up -d --wait",
        )
    return url


@functools.cache
def default_harness_up(url: str) -> str:
    """`url`, once the default harness there has answered its /healthz: asked once per session.

    Only an answer is cached. A harness that is down raises the environment gap on every call, so
    a test that points the URL elsewhere never meets a stale verdict."""
    return _reachable(url, label="default")


@pytest.fixture(scope="session")
def harness() -> str:
    """The default topology: sessions in Postgres, no profile needed."""
    return _reachable(HARNESS_URL, label="default")


@pytest.fixture(scope="session")
def redis_harness() -> str:
    """The secondary-storage topology: `docker compose --profile redis up -d --wait`."""
    return _reachable(REDIS_HARNESS_URL, label="redis-profile", profile="redis")


@pytest.fixture(scope="session")
def preserve_harness() -> str:
    """The Redis topology that keeps ended sessions' rows: `docker compose --profile redis up`.

    `secondaryStorage`, `storeSessionInDatabase: true` and `preserveSessionInDatabase: true`.
    """
    return _reachable(PRESERVE_HARNESS_URL, label="preserve-session", profile="redis")


@pytest.fixture(scope="session")
def strict_harness() -> str:
    """The strict bearer posture: `docker compose --profile strict up -d --wait`.

    `bearer({ requireSignature: true })`, which is the one-line upstream fix this library's
    advisory probe names. Everything else about it is byte-identical to `:3100`.
    """
    return _reachable(STRICT_HARNESS_URL, label="strict-profile", profile="strict")


@pytest.fixture(scope="session")
def throttled_harness() -> str:
    """The rate-limited posture: `docker compose --profile throttled up -d --wait`.

    An explicit `rateLimit: { enabled: true, customRules: { "/get-session": { window: 10,
    max: 3 } } }`, so the 429 path is provable against a real server without `NODE_ENV=production`
    (which would also flip the cookie name to `__Secure-` over http).
    """
    return _reachable(THROTTLED_HARNESS_URL, label="throttled-profile", profile="throttled")


@pytest.fixture(scope="session")
def cookies_harness() -> str:
    """The production cookie posture: `docker compose --profile postures up -d --wait`.

    `advanced: { useSecureCookies: true, cookiePrefix: "harness", crossSubDomainCookies:
    { enabled: true, domain: "harness.test" } }`, over http like the others, so its session cookie
    is `__Secure-harness.session_token` with `Domain=harness.test`.
    """
    return _reachable(COOKIES_HARNESS_URL, label="cookie-posture", profile="postures")


@pytest.fixture(scope="session")
def custom_session_harness() -> str:
    """The default server with one plugin more: `docker compose --profile postures up -d --wait`.

    `customSession(async ({ user, session }) => ({ user, session, customised: true }))`, last in
    the list, so `get-session` answers what the plugin returns.
    """
    return _reachable(CUSTOM_SESSION_HARNESS_URL, label="custom-session", profile="postures")


LEFT_OVER_VOLUME_NOTE = (
    "if the Postgres volume predates the serial and uuid databases, take the harness down with"
    " down -v first"
)
"""A Postgres volume made before `harness/postgres/databases.sql` existed never runs it, so these
two servers cannot start and the start command alone does not help. It is in the skip a developer
sees, where that volume lives, and in the CI failure. No compose command in it: `PROFILED_CALLS`
in `tests/test_ci_guardrails.py` counts them."""
ID_MODE_HARNESS = {
    "serial": (SERIAL_HARNESS_URL, "serial-id"),
    "uuid": (UUID_HARNESS_URL, "uuid-id"),
}
"""Each id mode's server: its base URL and the label its failure message carries."""


def _id_mode_reachable(mode: str) -> str:
    """The base URL of an id-mode server once its /healthz has answered; both fixtures run this."""
    url, label = ID_MODE_HARNESS[mode]
    return _reachable(url, label=label, profile="postures", note=LEFT_OVER_VOLUME_NOTE)


@pytest.fixture(scope="session")
def serial_harness() -> str:
    """Database-generated serial ids: `docker compose --profile postures up -d --wait`.

    `advanced: { database: { generateId: "serial" } }`, on the `harness_serial` database, so every
    id column is an integer. Its store URL is `SERIAL_POSTGRES_URL`.
    """
    return _id_mode_reachable("serial")


@pytest.fixture(scope="session")
def uuid_harness() -> str:
    """Database-generated uuids: `docker compose --profile postures up -d --wait`.

    `advanced: { database: { generateId: "uuid" } }`, on the `harness_uuid` database, so every id
    column is Postgres's `uuid`. Its store URL is `UUID_POSTGRES_URL`.
    """
    return _id_mode_reachable("uuid")


@dataclass(frozen=True)
class IdModeServer:
    """One id-mode server: its mode, its base URL once its /healthz answered, and its store's URL.

    The URL stays out of the repr: an operator may set it to one carrying real credentials."""

    mode: str
    base: str
    store_url: str = field(repr=False)


ID_MODE_SERVERS = {
    "serial": ("serial_harness", SERIAL_POSTGRES_URL),
    "uuid": ("uuid_harness", UUID_POSTGRES_URL),
}
"""Each id mode's harness fixture, and the URL of the database that server migrates."""


@pytest.fixture(params=tuple(ID_MODE_SERVERS), ids=tuple(ID_MODE_SERVERS))
def id_mode_server(request: pytest.FixtureRequest) -> IdModeServer:
    """Each id-mode server in turn. Its harness fixture runs first, so a test that takes this one
    reaches no database while that server is down."""
    mode = cast("str", request.param)
    fixture, store_url = ID_MODE_SERVERS[mode]
    base = cast("str", request.getfixturevalue(fixture))
    return IdModeServer(mode, base, store_url)


@dataclass(frozen=True)
class MysqlServer:
    """One Better Auth server of the MySQL harness: its id mode (`text` or `serial`), its base URL
    once its /healthz has answered, and the database it migrated."""

    mode: str
    base: str
    database: str


MYSQL_SERVERS = {
    "text": (f"http://localhost:{AUTH_MYSQL_PORT}", "harness"),
    "serial": (f"http://localhost:{AUTH_MYSQL_SERIAL_PORT}", "harness_serial"),
}
"""Each server of `harness/mysql/docker-compose.yml`, by id mode: its URL and its database."""


def mysql_server_up(mode: str) -> MysqlServer:
    """The MySQL harness's server in this id mode, once its /healthz has answered."""
    url, database = MYSQL_SERVERS[mode]
    base = _reachable(url, label=f"MySQL {mode}-id", compose=MYSQL_COMPOSE)
    return MysqlServer(mode, base, database)


@pytest.fixture(scope="session", params=tuple(MYSQL_SERVERS), ids=tuple(MYSQL_SERVERS))
def mysql_server(request: pytest.FixtureRequest) -> MysqlServer:
    """Each server of the MySQL harness in turn, asked once and first, so a test that takes this one
    opens no database connection while its server is down."""
    return mysql_server_up(cast("str", request.param))


@pytest.fixture(scope="session")
def secret() -> bytes:
    return HARNESS_SECRET.encode()


@pytest.fixture(scope="session")
def signed_in(harness: str) -> dict[str, str]:
    """Sign in the seed user; return the raw session cookie value (still URL-encoded)."""
    resp = httpx.post(
        f"{harness}/api/auth/sign-in/email",
        json={"email": SEED_EMAIL, "password": SEED_PASSWORD},
    )
    assert resp.status_code == 200, response_note(resp)
    raw = resp.cookies.get(SESSION_COOKIE)
    assert raw is not None, f"no {SESSION_COOKIE} cookie on sign-in"
    return {"cookie": raw}


# ---------------------------------------------------------------- driving the live server
#
# Better Auth refuses a state-changing POST with no `Origin` (`MISSING_OR_NULL_ORIGIN`), and
# `sign-out` additionally requires a JSON content type. Both are upstream's own CSRF posture;
# every helper below sends what a browser would.


def headers(base: str) -> dict[str, str]:
    return {"Origin": base}


def raw_token(cookie: str) -> str:
    """The token half of a signed session cookie - what a store is keyed by."""
    return urllib.parse.unquote(cookie).rpartition(".")[0]


def sign_in(base: str, email: str, password: str) -> str:
    resp = httpx.post(
        f"{base}/api/auth/sign-in/email",
        json={"email": email, "password": password},
        headers=headers(base),
    )
    assert resp.status_code == 200, response_note(resp)
    cookie = resp.cookies.get(SESSION_COOKIE)
    assert cookie is not None, f"no {SESSION_COOKIE} cookie on sign-in"
    return cookie


def sign_up(base: str, label: str) -> tuple[str, str]:
    """A user nobody else's test shares. Returns its id and its email."""
    email = f"{label}-{secrets.token_hex(8)}@example.com"
    resp = httpx.post(
        f"{base}/api/auth/sign-up/email",
        json={"name": f"{label} user", "email": email, "password": PASSWORD},
        headers=headers(base),
    )
    assert resp.status_code == 200, response_note(resp)
    identifier: str = resp.json()["user"]["id"]
    return identifier, email


def sign_out(base: str, cookie: str) -> None:
    resp = httpx.post(
        f"{base}/api/auth/sign-out",
        json={},
        cookies={SESSION_COOKIE: cookie},
        headers=headers(base),
    )
    assert resp.status_code == 200, response_note(resp)


def admin_post(base: str, path: str, body: Mapping[str, object], cookie: str) -> httpx.Response:
    return httpx.post(
        f"{base}/api/auth/admin/{path}",
        json=body,
        cookies={SESSION_COOKIE: cookie},
        headers=headers(base),
    )
