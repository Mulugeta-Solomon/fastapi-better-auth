"""The id-mode servers and their databases, held as text: each server reaches a database that exists.

`auth-serial` and `auth-uuid` run Better Auth with `advanced.database.generateId` set to `"serial"`
and `"uuid"`. The migrator then gives every id column an integer or a uuid type, so neither can
share the `harness` database, whose id columns are text. Each gets one of its own, created by one SQL
file the Postgres image runs from `/docker-entrypoint-initdb.d/` on its first start. While the image
runs that file, a temporary server listens on its Unix socket only, so the healthcheck asks over TCP:
it answers only once the real server is up, and the init file has run by then.

Read as text, like `test_ci_guardrails.py`: there is no YAML parser in the locked dependencies.
"""

from __future__ import annotations

import pathlib
import re

from tests.e2e import conftest
from tests.test_ci_guardrails import compose_services

ROOT = pathlib.Path(__file__).resolve().parents[1]
INIT_SQL = ROOT / "harness" / "postgres" / "databases.sql"
AUTH_MJS = ROOT / "harness" / "auth-server" / "src" / "auth.mjs"
INIT_MOUNT = "- ./postgres/databases.sql:/docker-entrypoint-initdb.d/databases.sql:ro"
"""Unquoted: `published_ports` reads every quoted list item in a service as a port mapping."""
DEFAULT_DATABASE = "harness"
ID_MODE_SERVERS = {"auth-serial": "serial", "auth-uuid": "uuid"}
"""Each id-mode server, and the `generateId` it runs with."""
PROFILE = 'profiles: ["postures"]'
HEALTHCHECK = 'test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U harness"]'
"""The whole command, closing quote included, so an added option fails here."""
MARKER = "made-up-store-password"
STORE_URL = f"postgresql+asyncpg://operator:{MARKER}@db.invalid:5432/harness_serial"

CREATE = re.compile(r"CREATE DATABASE (?P<name>[a-z_]+);")
DATABASE_URL = re.compile(
    r"^\s+DATABASE_URL: postgres://harness:harness@postgres:5432/(?P<name>[a-z_]+)$", re.MULTILINE
)
GENERATE_ID = re.compile(r'^\s+GENERATE_ID: "(?P<mode>[^"]*)"$', re.MULTILINE)
ACCEPTED_MODES = re.compile(r"const ID_MODES = new Set\(\[(?P<modes>[^\]]*)\]\);")
QUOTED = re.compile(r'"([^"]+)"')


def created_databases() -> list[str]:
    """Each database the init file creates, in order. Every statement in it must be one."""
    lines = INIT_SQL.read_text(encoding="utf-8").splitlines()
    statements = [line for line in lines if line.strip() and not line.startswith("--")]
    found = [CREATE.fullmatch(statement) for statement in statements]
    assert all(found), f"not a CREATE DATABASE statement: {statements}"
    return [match["name"] for match in found if match]


def auth_services() -> dict[str, str]:
    return {name: text for name, text in compose_services().items() if name.startswith("auth")}


def database_of(service: str, text: str) -> str:
    found = DATABASE_URL.findall(text)
    assert len(found) == 1, f"{service} names {len(found)} DATABASE_URL lines"
    return str(found[0])


def test_the_init_file_creates_one_database_per_id_mode() -> None:
    assert created_databases() == [conftest.ID_MODE_DATABASES[mode] for mode in ("serial", "uuid")]


def test_postgres_mounts_the_init_file_read_only_into_the_init_directory() -> None:
    postgres = compose_services()["postgres"]

    assert "    volumes:\n" in postgres
    assert INIT_MOUNT in postgres


def test_the_healthcheck_asks_the_real_server_over_tcp() -> None:
    """`-h 127.0.0.1` is what waits for the init file: the image's temporary server, which runs it,
    listens on no TCP address. No `-d`: `pg_isready` does not check that a named database exists,
    so naming one would only look like a check."""
    postgres = compose_services()["postgres"]

    assert HEALTHCHECK in postgres


def test_an_id_mode_servers_repr_leaves_its_store_url_out() -> None:
    """pytest prints a failing test's arguments, and an operator may point the store URL at a
    database with real credentials."""
    server = conftest.IdModeServer("serial", "http://127.0.0.1:1", STORE_URL)

    shown = repr(server)

    assert server.store_url == STORE_URL
    assert "serial" in shown
    assert MARKER not in shown


def test_each_id_mode_server_migrates_its_own_database_with_its_own_mode() -> None:
    services = auth_services()

    for service, mode in ID_MODE_SERVERS.items():
        text = services[service]
        assert database_of(service, text) == conftest.ID_MODE_DATABASES[mode], service
        assert GENERATE_ID.findall(text) == [mode], service
        assert PROFILE in text, service


def test_every_other_server_keeps_the_text_id_database_and_sets_no_mode() -> None:
    others = {name: text for name, text in auth_services().items() if name not in ID_MODE_SERVERS}

    assert len(others) == len(auth_services()) - len(ID_MODE_SERVERS)
    for service, text in others.items():
        assert database_of(service, text) == DEFAULT_DATABASE, service
        assert "GENERATE_ID" not in text, service


def test_the_auth_server_accepts_exactly_the_modes_the_harness_runs() -> None:
    """Any other value stops the server at start, so a typo cannot bring up a text-id server."""
    found = ACCEPTED_MODES.search(AUTH_MJS.read_text(encoding="utf-8"))

    assert found, "auth.mjs no longer declares its accepted GENERATE_ID values"
    assert sorted(QUOTED.findall(found["modes"])) == sorted(ID_MODE_SERVERS.values())


def test_the_e2e_store_urls_name_the_same_databases() -> None:
    for mode, database in conftest.ID_MODE_DATABASES.items():
        assert conftest.postgres_url(database).endswith(f"/{database}"), mode
    assert conftest.postgres_url(DEFAULT_DATABASE).endswith(f"/{DEFAULT_DATABASE}")
