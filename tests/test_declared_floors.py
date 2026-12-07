"""The floors lanes prove their floors were installed: `.github/scripts/declared_floors.py`.

Both floors jobs (`floors` and `e2e-floors`) resolve every direct dependency to the lowest version
`pyproject.toml` allows, and their names say so. Nothing else reads what was installed, so a bound
that moved (a constraint, a `[tool.uv]` setting, a development-group bound raised alone) would
leave both lanes green under a name that is no longer true. The script compares each declared
`>=` floor with the installed version, and fails closed: a requirement it cannot read, one with no
floor, or a distribution that is not installed is a failure with its own message.

`tests/test_backend_lines.py` holds the step in both jobs. The positive control for the real
environment is that this script fails against the lockfile's versions, which are not the floors.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
from collections.abc import Callable, Mapping
from typing import Any

import pytest

from tests.script_loader import ROOT, SCRIPTS, load_script_module

EXPECTED_NAMES = {
    "fastapi",
    "starlette",
    "pydantic",
    "pyjwt",
    "anyio",
    "exceptiongroup",
    "httpx",
    "httpx2",
    "redis",
    "sqlalchemy",
}
"""Every requirement `[project] dependencies` and `[project.optional-dependencies]` declare, by
distribution: a reader that matched fewer cannot pass `test_the_real_pyproject_is_read_whole`."""

PYPROJECT = """\
[project]
name = "demo"
classifiers = [
    "Programming Language :: Python :: 3",
]
dependencies = [
    "fastapi>=0.133",
    # a comment between two requirements
    "pyjwt[crypto]>=2.15.0",
    "anyio>=4.1,<5",
    "exceptiongroup>=1.2; python_version < '3.11'",
]

[project.optional-dependencies]
redis = ["redis>=5.0.1"]
sqlalchemy = ["sqlalchemy[asyncio]>=2.0.38"]

[dependency-groups]
dev = ["pytest>=8"]
"""
FLOORS: dict[str, str] = {
    "fastapi": "0.133.0",
    "pyjwt": "2.15.0",
    "anyio": "4.1.0",
    "exceptiongroup": "1.2.0",
    "redis": "5.0.1",
    "sqlalchemy": "2.0.38",
}
"""The versions a floors lane installs for `PYPROJECT`; `0.133` and `0.133.0` are one version."""


@pytest.fixture(scope="module")
def script() -> Any:
    return load_script_module("declared_floors")


def lookup(versions: Mapping[str, str]) -> Callable[[str], str | None]:
    return lambda name: versions.get(name)


def run(
    script: Any,
    pyproject: str,
    versions: Mapping[str, str],
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, list[str], list[str]]:
    """Exit status, stdout lines and stderr lines of the script on a planted `pyproject.toml`."""
    (tmp_path / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    capsys.readouterr()
    code = script.main([], root=tmp_path, installed=lookup(versions))
    captured = capsys.readouterr()
    return code, captured.out.splitlines(), captured.err.splitlines()


# --- the passing case ---------------------------------------------------------------------------


def test_every_requirement_at_its_floor_passes_and_the_log_carries_the_proof(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(script, PYPROJECT, FLOORS, tmp_path, capsys)

    assert (code, err) == (0, [])
    assert out == [
        "fastapi 0.133.0 == declared floor 0.133",
        "pyjwt 2.15.0 == declared floor 2.15.0",
        "anyio 4.1.0 == declared floor 4.1",
        "exceptiongroup 1.2.0 == declared floor 1.2",
        "redis 5.0.1 == declared floor 5.0.1",
        "sqlalchemy 2.0.38 == declared floor 2.0.38",
        "6 direct dependencies installed at their declared floors",
    ]


# --- a version that is not the floor ------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "installed", "line"),
    [
        ("fastapi", "0.134.0", "fastapi: declared floor 0.133, installed 0.134.0"),
        ("fastapi", "0.132.9", "fastapi: declared floor 0.133, installed 0.132.9"),
        ("sqlalchemy", "2.1.9", "sqlalchemy: declared floor 2.0.38, installed 2.1.9"),
        ("anyio", "4.1.0.post1", "anyio: declared floor 4.1, installed 4.1.0.post1"),
        ("redis", "5.0.1rc1", "redis: declared floor 5.0.1, installed 5.0.1rc1"),
        ("pyjwt", "2.15.0.1", "pyjwt: declared floor 2.15.0, installed 2.15.0.1"),
        ("pyjwt", "", "pyjwt: declared floor 2.15.0, installed ''"),
        ("pyjwt", "２.15.0", "pyjwt: declared floor 2.15.0, installed '２.15.0'"),
    ],
    ids=["above", "below", "major-above", "post", "pre", "extra-part", "empty", "fullwidth-digit"],
)
def test_an_installed_version_that_is_not_the_floor_is_named(
    script: Any,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    name: str,
    installed: str,
    line: str,
) -> None:
    code, out, err = run(script, PYPROJECT, {**FLOORS, name: installed}, tmp_path, capsys)

    assert code == 1
    assert err == [f"::error::{line}"]
    assert not any("installed at their declared floors" in text for text in out)


def test_every_mismatch_gets_its_own_line(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    versions = {**FLOORS, "fastapi": "0.140.0", "redis": "6.0.0"}

    code, _, err = run(script, PYPROJECT, versions, tmp_path, capsys)

    assert code == 1
    assert err == [
        "::error::fastapi: declared floor 0.133, installed 0.140.0",
        "::error::redis: declared floor 5.0.1, installed 6.0.0",
    ]


# --- fails closed -------------------------------------------------------------------------------


def test_a_distribution_that_is_not_installed_fails(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    versions = {name: version for name, version in FLOORS.items() if name != "redis"}

    code, _, err = run(script, PYPROJECT, versions, tmp_path, capsys)

    assert code == 1
    assert err == ["::error::redis: declared >=5.0.1 but it is not installed"]


@pytest.mark.parametrize(
    ("requirement", "message"),
    [
        ("redis<6", "redis<6: declares no >= floor"),
        ("redis", "redis: declares no >= floor"),
        ("redis==5.0.1", "redis==5.0.1: cannot read this requirement"),
        ("redis~=5.0", "redis~=5.0: cannot read this requirement"),
        ("redis>=5.0,>=5.1", "redis>=5.0,>=5.1: declares more than one >= floor"),
        ("redis>=5.0.1rc1", "redis>=5.0.1rc1: cannot read this requirement"),
        ("not a requirement", "not a requirement: cannot read this requirement"),
        ("redis>=", "redis>=: cannot read this requirement"),
        ("redis>=５.0", "redis>=５.0: cannot read this requirement"),
        ("redis>=1234567.0", "redis>=1234567.0: cannot read this requirement"),
        ("", ": cannot read this requirement"),
    ],
    ids=[
        "ceiling-only",
        "bare",
        "pinned",
        "compatible",
        "two-floors",
        "pre-release-floor",
        "not-a-name",
        "no-version",
        "fullwidth-digit",
        "seven-digits",
        "empty",
    ],
)
def test_a_requirement_it_cannot_use_is_a_failure_with_its_own_message(
    script: Any,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    requirement: str,
    message: str,
) -> None:
    text = PYPROJECT.replace("redis>=5.0.1", requirement)
    assert text != PYPROJECT

    code, out, err = run(script, text, FLOORS, tmp_path, capsys)

    assert code == 1
    assert err == [f"::error::{message}"]
    assert not any("installed at their declared floors" in line for line in out)


PYPROJECT_EDITS: list[tuple[Callable[[str], str], str]] = [
    (lambda text: text.replace("[project]\n", "[projekt]\n"), "has no [project] table"),
    (
        lambda text: text.replace("dependencies = [", "dependency = ["),
        "[project] has no dependencies list",
    ),
    (
        lambda text: text.replace("[project.optional-dependencies]", "[project.extras]"),
        "has no [project.optional-dependencies] table",
    ),
    (
        lambda text: text.replace('redis = ["redis>=5.0.1"]', 'redis = "redis>=5.0.1"'),
        "[project.optional-dependencies] redis is not a list of strings",
    ),
    (
        lambda text: text.replace('"fastapi>=0.133"', "'fastapi>=0.133'"),
        '[project] dependencies: unexpected "\'" in a requirement list',
    ),
    (
        lambda text: text.replace('"anyio>=4.1,<5",', '"anyio>=4.1,<5'),
        "[project] dependencies: a string this cannot read",
    ),
    (
        lambda text: text.replace('"anyio>=4.1,<5",', "anyio>=4.1,"),
        "[project] dependencies: unexpected 'a' in a requirement list",
    ),
    (
        lambda text: text.replace(
            "    \"exceptiongroup>=1.2; python_version < '3.11'\",\n]\n",
            "    \"exceptiongroup>=1.2; python_version < '3.11'\",\n",
        ),
        "the list is never closed",
    ),
]


@pytest.mark.parametrize(
    ("edit", "message"),
    PYPROJECT_EDITS,
    ids=[
        "no-project",
        "no-dependencies",
        "no-extras",
        "extra-not-a-list",
        "single-quoted",
        "unterminated-string",
        "unquoted",
        "unclosed",
    ],
)
def test_a_pyproject_it_cannot_read_whole_is_a_failure(
    script: Any,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    edit: Callable[[str], str],
    message: str,
) -> None:
    text = edit(PYPROJECT)
    assert text != PYPROJECT, "the planted edit did not apply"

    code, out, err = run(script, text, FLOORS, tmp_path, capsys)

    assert code == 1
    assert len(err) == 1 and message in err[0], err
    assert out == []


def test_a_missing_pyproject_is_a_failure(
    script: Any, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = script.main([], root=tmp_path, installed=lookup(FLOORS))

    assert code == 1
    assert "pyproject.toml" in capsys.readouterr().err


# --- the real file ------------------------------------------------------------------------------


def test_the_real_pyproject_is_read_whole(script: Any, capsys: pytest.CaptureFixture[str]) -> None:
    """A reader that silently matched nothing would pass every test above by vacuum."""
    declared = script.declared_requirements((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    versions = {item.name: item.floor_text for item in declared}

    code = script.main([], root=ROOT, installed=lookup(versions))
    out = capsys.readouterr().out.splitlines()

    assert {item.name for item in declared} == EXPECTED_NAMES
    assert len(declared) == len(EXPECTED_NAMES)
    assert code == 0
    assert (
        out[-1] == f"{len(EXPECTED_NAMES)} direct dependencies installed at their declared floors"
    )
    assert len(out) == len(EXPECTED_NAMES) + 1


def test_a_run_as_a_program_fails_on_a_distribution_that_is_not_installed(
    tmp_path: pathlib.Path,
) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["no-such-distribution-for-this-test>=1.0"]\n'
        "[project.optional-dependencies]\nx = []\n",
        encoding="utf-8",
    )

    finished = subprocess.run(
        [sys.executable, "-I", str(SCRIPTS / "declared_floors.py")],
        cwd=tmp_path,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )

    assert finished.returncode == 1, finished
    assert finished.stderr.splitlines() == [
        "::error::no-such-distribution-for-this-test: declared >=1.0 but it is not installed"
    ]
