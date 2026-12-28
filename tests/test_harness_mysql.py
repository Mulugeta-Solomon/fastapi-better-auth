"""The MySQL harness and its job, held as text: the servers, their ports, and what the job proves.

`harness/mysql/docker-compose.yml` runs one MySQL server and two Better Auth servers. The job
`mysql` in `test.yml` starts them and runs the tests marked `mysql`. It is advisory: it may fail
without failing the workflow, and the required check does not wait for it. So the tests it runs must
not be marked `e2e`: the required jobs select that marker and start no MySQL.

Read as text, like `test_ci_guardrails.py`: there is no YAML parser in the locked dependencies.
"""

from __future__ import annotations

import pathlib
import re
from collections.abc import Callable

import httpx
import pytest

from tests import skips
from tests.e2e import conftest
from tests.test_backend_lines import GATE_NAME, REQUIRED_CHECKS, compose_calls, rendered_names
from tests.test_ci_guardrails import (
    EPHEMERAL_FLOOR,
    MYSQL_COMPOSE,
    ROOT,
    TEST,
    compose_services,
    jobs,
    published_ports,
    run_blocks,
    steps,
)

Edit = Callable[[str], str]
PORTS = {
    "mysql": ("HARNESS_MYSQL_PORT", 13306, 3306),
    "auth-mysql": ("HARNESS_AUTH_MYSQL_PORT", 3110, 3110),
    "auth-mysql-serial": ("HARNESS_AUTH_MYSQL_SERIAL_PORT", 3111, 3111),
}
DATABASES = {"auth-mysql": "harness", "auth-mysql-serial": "harness_serial"}
INIT_SQL = MYSQL_COMPOSE.parent / "databases.sql"
DATABASE_MJS = ROOT / "harness" / "auth-server" / "src" / "database.mjs"
PYPROJECT = ROOT / "pyproject.toml"
JOB_NAME = "e2e (mysql-8.4, advisory)"
FILE_FLAG = "-f harness/mysql/docker-compose.yml"
TESTS = "uv run --no-sync pytest tests/e2e -m mysql -q -rs"
SHELL = [
    f"docker compose {FILE_FLAG} up --build -d --wait",
    "uv sync --locked --group mysql",
    TESTS,
    f"docker compose {FILE_FLAG} logs",
    f"docker compose {FILE_FLAG} down -v",
]
"""Everything the job runs, in order."""


def services() -> dict[str, str]:
    return compose_services(MYSQL_COMPOSE)


# --- the servers --------------------------------------------------------------------------------


def test_the_file_runs_one_mysql_and_two_better_auth_servers_on_their_own_ports() -> None:
    """Loopback only, each movable by its variable, below the range a system hands out itself, and
    none the base harness uses: both harnesses can run at once."""
    assert published_ports(MYSQL_COMPOSE) == PORTS
    base = {default for _, default, _ in published_ports().values()}
    for service, (_, default, _) in PORTS.items():
        assert 1024 < default < EPHEMERAL_FLOOR, service
        assert default not in base, service


def test_the_e2e_defaults_follow_the_mysql_files_defaults() -> None:
    source = pathlib.Path(conftest.__file__).read_text(encoding="utf-8")

    for variable, default, _ in PORTS.values():
        assert f'harness_port("{variable}", "{default}")' in source, variable


@pytest.mark.parametrize("service", sorted(DATABASES))
def test_each_auth_servers_origin_follows_its_port_and_its_database_is_its_own(
    service: str,
) -> None:
    text = services()[service]
    variable, default, container = PORTS[service]

    assert f"BETTER_AUTH_URL: http://localhost:${{{variable}:-{default}}}\n" in text
    assert f'PORT: "{container}"\n' in text
    assert f"mysql://harness:harness@mysql:3306/{DATABASES[service]}\n" in text
    assert "      mysql:\n        condition: service_healthy\n" in text


def test_the_image_and_the_init_file_make_the_two_databases() -> None:
    mysql = services()["mysql"]
    lines = INIT_SQL.read_text(encoding="utf-8").splitlines()
    statements = [line for line in lines if line.strip() and not line.startswith("--")]

    assert "MYSQL_DATABASE: harness\n" in mysql
    assert "- ./databases.sql:/docker-entrypoint-initdb.d/databases.sql:ro\n" in mysql
    assert statements == [
        "CREATE DATABASE harness_serial;",
        "GRANT ALL ON harness_serial.* TO 'harness'@'%';",
    ]


def test_the_healthcheck_asks_the_real_server_over_tcp() -> None:
    """The temporary server that runs the init file has no network, so an answer over TCP means the
    databases are there."""
    assert '"mysqladmin", "ping", "-h", "127.0.0.1"' in services()["mysql"]


def test_only_the_serial_server_sets_an_id_mode_a_zone_and_a_mysql2_timezone() -> None:
    plain, serial = services()["auth-mysql"], services()["auth-mysql-serial"]

    assert "TZ: UTC\n" in plain
    assert "GENERATE_ID" not in plain
    assert "MYSQL_TIMEZONE" not in plain
    assert 'GENERATE_ID: "serial"\n' in serial
    assert "TZ: Asia/Tokyo\n" in serial
    assert 'MYSQL_TIMEZONE: "Z"\n' in serial


def test_every_databases_url_has_a_scheme_the_auth_server_takes() -> None:
    drivers = set(
        re.findall(r'^  "([a-z]+:)": ', DATABASE_MJS.read_text(encoding="utf-8"), re.MULTILINE)
    )
    urls = [
        url
        for found in (compose_services(), services())
        for text in found.values()
        for url in re.findall(r"^      DATABASE_URL: (\S+)$", text, re.MULTILINE)
    ]

    assert drivers == {"postgres:", "mysql:"}
    assert {url.split("//", 1)[0] for url in urls} == drivers


# --- the marker ---------------------------------------------------------------------------------


def test_the_default_run_leaves_the_mysql_tests_out() -> None:
    text = PYPROJECT.read_text(encoding="utf-8")

    assert "addopts = \"-m 'not e2e and not mysql'\"\n" in text
    assert re.search(r'^    "mysql: ', text, re.MULTILINE)


def test_every_live_module_on_mysql_has_the_marker_the_job_selects_and_not_the_other() -> None:
    """Marked `e2e`, one would run in the required jobs, which start no MySQL, and fail there."""
    modules = sorted((ROOT / "tests" / "e2e").glob("test_mysql_*.py"))

    assert modules
    for path in modules:
        source = path.read_text(encoding="utf-8")
        assert re.findall(r"^pytestmark = (.*)$", source, re.MULTILINE) == ["pytest.mark.mysql"]
        assert "mark.e2e" not in source, path.name


@pytest.mark.parametrize("mode", sorted(conftest.MYSQL_SERVERS))
@pytest.mark.parametrize(("ci", "outcome"), [("true", skips.Failed), ("", skips.Skipped)])
def test_a_server_that_is_down_fails_in_ci_and_skips_elsewhere(
    monkeypatch: pytest.MonkeyPatch, mode: str, ci: str, outcome: type[BaseException]
) -> None:
    def refused(*_args: object, **_kwargs: object) -> None:
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(httpx, "get", refused)
    monkeypatch.setenv("CI", ci)

    with pytest.raises(outcome) as raised:
        conftest.mysql_server_up(mode)

    assert f"MySQL {mode}-id harness not reachable" in str(raised.value)
    if ci:
        assert f"{FILE_FLAG} up -d --wait" in str(raised.value)


def test_the_live_modules_ask_the_servers_the_file_starts() -> None:
    ports = {"text": PORTS["auth-mysql"][1], "serial": PORTS["auth-mysql-serial"][1]}
    databases = {"text": DATABASES["auth-mysql"], "serial": DATABASES["auth-mysql-serial"]}

    assert conftest.MYSQL_COMPOSE == "harness/mysql/docker-compose.yml"
    assert set(conftest.MYSQL_SERVERS) == set(ports)
    for mode, (url, database) in conftest.MYSQL_SERVERS.items():
        assert url == f"http://localhost:{ports[mode]}"
        assert database == databases[mode]


def test_the_drivers_are_a_group_of_their_own_and_no_dependency_of_the_library() -> None:
    text = PYPROJECT.read_text(encoding="utf-8")
    group = re.search(r"^mysql = \[\n(?P<items>(?:    .*\n)+)\]$", text, re.MULTILINE)

    assert group is not None
    named = re.findall(r'"([a-z]+)>=', group["items"])
    assert named == ["asyncmy", "pymysql"]
    for name in named:
        assert len(re.findall(rf'"{name}\b', text)) == 1, name


# --- the job ------------------------------------------------------------------------------------


def job_problems(job: str) -> list[str]:
    """Every way the job could stop a merge, or pass without running its tests on its servers."""
    problems: list[str] = []
    if rendered_names(job) != [JOB_NAME]:
        problems.append(f"is not named {JOB_NAME}")
    if len(re.findall(r"^    continue-on-error: true$", job, re.MULTILINE)) != 1:
        problems.append("can fail the workflow, and with it a release")
    if len(re.findall(r"^\s+continue-on-error:", job, re.MULTILINE)) != 1:
        problems.append("a step may fail without failing the job")
    shell = [block.strip() for step in steps(job) for block in run_blocks(step)]
    if shell != SHELL:
        problems.append(f"runs {shell}")
    conditions = re.findall(r"^        if: (.*)$", job, re.MULTILINE)
    if conditions != ["failure()", "always()"]:
        problems.append(f"step conditions are {conditions}")
    if re.search(r"^    (?:if|needs):", job, re.MULTILINE):
        problems.append("does not run on every run of the workflow")
    if "COMPOSE_FILE" in job:
        problems.append("sets COMPOSE_FILE, which a -f on the command line overrides")
    return problems


def test_the_job_starts_the_mysql_harness_and_runs_its_tests_without_gating() -> None:
    assert job_problems(jobs(TEST)["mysql"]) == []


JOB_EDITS: list[tuple[Edit, str]] = [
    (lambda job: job.replace("    continue-on-error: true\n", ""), "can fail the workflow"),
    (
        lambda job: job.replace(
            f"        run: {TESTS}\n", f"        continue-on-error: true\n        run: {TESTS}\n"
        ),
        "a step may fail",
    ),
    (lambda job: job.replace("-m mysql", "-m 'mysql and not mysql'"), "runs"),
    (lambda job: job.replace(" --group mysql", ""), "runs"),
    (lambda job: job.replace(f" {FILE_FLAG} up", " up"), "runs"),
    (lambda job: job.replace("        if: always()\n", ""), "step conditions"),
    (lambda job: job.replace(JOB_NAME, REQUIRED_CHECKS[0]), "is not named"),
    (
        lambda job: job.replace("    runs-on:", "    if: false\n    runs-on:"),
        "does not run on every run",
    ),
]


@pytest.mark.parametrize(
    ("edit", "expected"),
    JOB_EDITS,
    ids=[
        "gates",
        "tests-may-fail",
        "selects-nothing",
        "no-drivers",
        "base-harness",
        "no-teardown",
        "required-name",
        "never-runs",
    ],
)
def test_a_planted_job_that_gates_or_proves_nothing_is_named(edit: Edit, expected: str) -> None:
    job = jobs(TEST)["mysql"]
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    assert any(problem.startswith(expected) for problem in job_problems(edited))


def test_no_other_job_waits_for_mysql_and_no_required_check_has_its_name() -> None:
    found = jobs(TEST)
    needs = {
        name: re.findall(r"^    needs: (.*)$", job, re.MULTILINE) for name, job in found.items()
    }

    assert any(GATE_NAME in job for job in found.values())
    assert [name for name, wanted in needs.items() if "mysql" in " ".join(wanted)] == []
    assert JOB_NAME not in REQUIRED_CHECKS


def test_only_the_mysql_job_starts_the_mysql_harness() -> None:
    starters = [
        name
        for name, job in jobs(TEST).items()
        if any("harness/mysql" in call for call in compose_calls(job)) or "harness/mysql" in job
    ]

    assert starters == ["mysql"]
