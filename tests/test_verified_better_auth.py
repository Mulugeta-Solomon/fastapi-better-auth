"""`VERIFIED_BETTER_AUTH` is the CI matrix, or it is a claim nobody re-checks.

The constant exists so a deployment can log, from its own `lifespan`, which Better Auth
versions the Mode A build in front of it was actually driven against. That is only worth
logging while it is true, and "true" here means three files agree: the canary workflow's two
matrices, COMPATIBILITY.md's better-auth table, and the pin the harness installs. A constant
edited by hand would drift from all three on the first version bump and keep looking
authoritative, which is the failure this file exists to make loud.

Each parser is guarded against finding nothing - a locator that silently missed its table
would make every assertion below pass over an empty set, which is the failure mode that looks
exactly like success (the same guard `test_readme.py` puts on its fence extractor).
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re

import pytest

from fastapi_better_auth import VERIFIED_BETTER_AUTH
from tests.script_loader import load_script_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
CANARY = ROOT / ".github" / "workflows" / "canary.yml"
COMPATIBILITY = ROOT / "COMPATIBILITY.md"
HARNESS_PACKAGE = ROOT / "harness" / "auth-server" / "package.json"
HARNESS_LOCK = ROOT / "harness" / "auth-server" / "package-lock.json"
CAPTURE_VECTORS = ROOT / "harness" / "capture_vectors.py"

MATRIX_LINE = re.compile(r"^\s*version:\s*\[(?P<entries>[^]]*)\]\s*$", re.MULTILINE)
QUOTED = re.compile(r'"([^"]+)"')
VERSION = re.compile(r"\d+\.\d+\.\d+")
DIST_TAGS: frozenset[str] = frozenset(load_script_module("canary_tags").DIST_TAGS)
"""The canary's dist-tags, from the one module every canary script reads. A tag is not a version:
it names whatever npm points it at when a leg is built, so it can never be pinned."""

BETTER_AUTH_TABLE_HEADING = "## Better Auth"
BETTER_AUTH_COLUMN = "better-auth"
CANARY_LANE = "canary"
GATING_LANE = "gating"
GATING_ROWS = 9
"""One gating row per harness posture: the default, Redis secondary storage, strict, throttled,
the production cookie posture, database-generated serial and uuid ids, kept session rows, and the
`customSession` plugin."""
HARNESS_PINNED = ("better-auth", "auth")
"""The two npm packages the harness pins to one Better Auth release: the server and its CLI."""
CANARY_MATRICES = 2
"""Two lanes run the sweep - HEAD, and the wheel published on PyPI - and both list the same
versions. Finding some other number means the workflow moved and this file is now reading half
of it."""


def canary_matrices() -> tuple[tuple[str, ...], ...]:
    """Every `version: [...]` matrix in the canary workflow, in file order."""
    text = CANARY.read_text(encoding="utf-8")
    return tuple(
        tuple(QUOTED.findall(match.group("entries"))) for match in MATRIX_LINE.finditer(text)
    )


def better_auth_rows() -> tuple[tuple[str, ...], ...]:
    """The rows of COMPATIBILITY.md's better-auth table, each already split into cells.

    Located by its `## Better Auth` heading and closed by the first line that is not a table
    row, so the Python and dependency-floor tables further down the file are never read.
    """
    rows: list[tuple[str, ...]] = []
    inside = False
    for line in COMPATIBILITY.read_text(encoding="utf-8").splitlines():
        if line.startswith(BETTER_AUTH_TABLE_HEADING):
            inside = True
            continue
        if not inside:
            continue
        if not line.startswith("|"):
            if rows:
                break
            continue
        rows.append(tuple(cell.strip() for cell in line.strip("|").split("|")))
    return tuple(rows)


def documented_versions() -> frozenset[str]:
    """Every `1.x.y` literal in the first column of that table, header and rule excluded."""
    header, _rule, *body = better_auth_rows()
    assert header[0] == BETTER_AUTH_COLUMN, f"located the wrong table: {header!r}"
    return frozenset(version for row in body for version in VERSION.findall(row[0]))


def canary_rows() -> tuple[str, ...]:
    """The first cell of every canary row in that table, backticks stripped, in file order."""
    header, _rule, *body = better_auth_rows()
    assert header[1] == "Lane", f"located the wrong table: {header!r}"
    return tuple(row[0].strip("`") for row in body if CANARY_LANE in row[1])


def harness_pins() -> dict[str, str]:
    """`better-auth` and `auth` as the conformance harness's manifest pins them."""
    manifest = json.loads(HARNESS_PACKAGE.read_text(encoding="utf-8"))
    dependencies: dict[str, str] = manifest["dependencies"]
    return {package: dependencies[package] for package in HARNESS_PINNED}


def harness_pin() -> str:
    """The better-auth version the conformance harness installs."""
    return harness_pins()[BETTER_AUTH_COLUMN]


def harness_locked_version() -> str:
    """The better-auth version `npm ci` installs: what the harness's lockfile resolved."""
    lock = json.loads(HARNESS_LOCK.read_text(encoding="utf-8"))
    version: str = lock["packages"]["node_modules/better-auth"]["version"]
    return version


def gating_rows() -> tuple[str, ...]:
    """The first cell of every gating row in that table, in file order."""
    header, _rule, *body = better_auth_rows()
    assert header[1] == "Lane", f"located the wrong table: {header!r}"
    return tuple(row[0] for row in body if GATING_LANE in row[1])


def version_key(version: str) -> tuple[int, ...]:
    """`1.7.10` after `1.7.9`: the order a person means, which string order is not."""
    return tuple(int(part) for part in version.split("."))


def test_the_canary_matrices_are_found_and_agree() -> None:
    """The instrument first: two matrices, both non-empty, both the same list."""
    matrices = canary_matrices()

    assert len(matrices) == CANARY_MATRICES
    assert all(matrices), "a canary matrix parsed as empty"
    assert len(set(matrices)) == 1, f"the canary lanes sweep different versions: {matrices}"


def test_the_constant_is_the_canary_matrix_without_its_dist_tags() -> None:
    """The canary is what actually runs, so it is the source and this constant is the copy."""
    matrix = canary_matrices()[0]

    assert VERIFIED_BETTER_AUTH == tuple(entry for entry in matrix if entry not in DIST_TAGS)
    assert not DIST_TAGS & set(VERIFIED_BETTER_AUTH)


@pytest.mark.parametrize("lane", range(CANARY_MATRICES), ids=["head", "published-wheel"])
def test_each_lane_sweeps_every_dist_tag_and_nothing_else_that_is_not_a_version(
    lane: int,
) -> None:
    """Per lane, so a tag dropped from one lane is named even before the lanes are compared;
    an entry that is neither a version nor a known tag is a leg no script knows how to read."""
    entries = canary_matrices()[lane]

    assert DIST_TAGS, "the canary's tag set parsed as empty"
    assert {entry for entry in entries if not VERSION.fullmatch(entry)} == DIST_TAGS


def test_every_version_the_compatibility_table_names_is_in_the_constant() -> None:
    """A row claiming a version the constant omits is a document promising more than CI runs."""
    documented = documented_versions()

    assert documented, "no version literal was found in the better-auth table"
    assert documented <= set(VERIFIED_BETTER_AUTH), documented - set(VERIFIED_BETTER_AUTH)


def test_the_compatibility_table_has_one_canary_row_per_matrix_entry() -> None:
    """The other direction: a version the canary sweeps with no row is a lane the page hides.

    In matrix order, the dist-tags included, so the table reads the way the workflow runs.
    """
    assert canary_rows() == canary_matrices()[0]


def test_the_constant_is_oldest_first_and_newest_last() -> None:
    """The docstring promises newest last, so `VERIFIED_BETTER_AUTH[-1]` is the newest verified
    version; strictly increasing, so no entry is listed twice."""
    keys = [version_key(version) for version in VERIFIED_BETTER_AUTH]

    assert keys == sorted(set(keys)), VERIFIED_BETTER_AUTH


def test_the_harness_pin_is_one_of_the_verified_versions() -> None:
    """The gating lane installs exactly one of them; a pin outside the set is unverified."""
    assert harness_pin() in VERIFIED_BETTER_AUTH


def test_the_harness_pins_the_server_and_its_cli_to_one_exact_version() -> None:
    """`auth migrate` builds the schema the server then reads; two versions would be two
    schemas, and a range would let `npm ci` drift from the version the table names."""
    pins = harness_pins()

    assert len(set(pins.values())) == 1, pins
    assert VERSION.fullmatch(harness_pin()), pins


def test_the_harness_installs_the_newest_verified_version() -> None:
    """The constant and COMPATIBILITY.md say the newest entry is what the gating lane runs.

    The newest entry is a plain version, so a pin equal to it is exact: a range fails too.
    """
    pinned = harness_pin()
    locked = harness_locked_version()
    newest = VERIFIED_BETTER_AUTH[-1]

    assert pinned == locked == newest, (
        f"harness/auth-server/package.json pins better-auth {pinned!r}, package-lock.json "
        f"resolves {locked!r} and VERIFIED_BETTER_AUTH ends with {newest!r}. Move all three "
        "together: the exact pin (no range), the lockfile made from it, and the last entry "
        "of the constant in src/fastapi_better_auth/_internal/verified.py."
    )


def test_every_gating_row_names_the_harness_pin() -> None:
    """The gating rows are the page's promise about every pull request; the pin is what runs."""
    rows = gating_rows()

    assert len(rows) == GATING_ROWS, rows
    for row in rows:
        assert VERSION.findall(row) == [harness_pin()], row


def test_the_constant_is_a_tuple_of_plain_version_strings() -> None:
    """A tuple because a deployment logs it and must not be able to edit it; strings because
    they are compared against whatever the Node side reports about itself."""
    assert isinstance(VERIFIED_BETTER_AUTH, tuple)
    assert VERIFIED_BETTER_AUTH


@pytest.mark.parametrize("version", VERIFIED_BETTER_AUTH)
def test_every_entry_is_a_version_and_never_a_dist_tag(version: str) -> None:
    assert isinstance(version, str)
    assert VERSION.fullmatch(version), version
    assert version not in DIST_TAGS


def test_the_vector_capture_script_labels_its_vectors_with_the_harness_pin() -> None:
    """`harness/capture_vectors.py` stamps each vector file with the Better Auth version it was
    captured from. A second copy of the pin there would mislabel the next regeneration."""
    spec = importlib.util.spec_from_file_location("capture_vectors", CAPTURE_VECTORS)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.BETTER_AUTH_VERSION == harness_pin()
