"""The harness pin may not run ahead of what the upstream baseline has seen.

`harness/auth-server/package.json` pins the one Better Auth version every pull request is tested
against. `.github/upstream-baseline.json` records, per swept tag, the version that tag pointed at
and a hash of each watched file, as last seen. A pin newer than the baseline's `latest` would gate
the library against a release the baseline has not seen, so it fails here until the baseline is
recorded again; CONTRIBUTING.md puts reading what moved before that step. The baseline may be newer
than the pin: it usually is after a release. This test reads two tracked files and no network.
"""

from __future__ import annotations

import json
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS_PACKAGE = ROOT / "harness" / "auth-server" / "package.json"
BASELINE = ROOT / ".github" / "upstream-baseline.json"

PART = r"(?:0|[1-9][0-9]{0,5})"
PLAIN_VERSION = re.compile(rf"{PART}\.{PART}\.{PART}")
"""`X.Y.Z` in ASCII digits only: `\\d` would also take the digits of other scripts. No leading zero
in a part, at most six digits a part, and `fullmatch` so a trailing newline is not forgiven."""

PIN_NAME = 'the harness pin (`dependencies["better-auth"]` in harness/auth-server/package.json)'
SEEN_NAME = (
    "the baseline's `latest` version (`tags.latest.version` in .github/upstream-baseline.json)"
)
BASELINE_COMMAND = "python .github/scripts/upstream_files.py baseline latest"


def parts(version: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in version.split("."))
    return major, minor, patch


def not_plain(name: str, value: object) -> str | None:
    if isinstance(value, str) and PLAIN_VERSION.fullmatch(value):
        return None
    return (
        f"{name} is not a plain X.Y.Z version: {value!r}. A range, a pre-release or a dist-tag "
        "cannot be compared, so the guard refuses it rather than pass."
    )


def older_message(pin: str, seen: str) -> str:
    return (
        f"The baseline's `latest` is {seen}, older than the harness pin {pin}. Read what moved "
        f"(`python .github/scripts/upstream_files.py diff --from {seen} --to {pin}`), then record "
        f'it (`{BASELINE_COMMAND}`); see "When Better Auth changes a file this library reads" in '
        "CONTRIBUTING.md."
    )


def problem(pin: object, seen: object) -> str | None:
    """The instruction to give when the pin is past what the baseline has seen, or the reason a
    value cannot be compared; `None` when the baseline is as new as the pin or newer."""
    refused = not_plain(PIN_NAME, pin) or not_plain(SEEN_NAME, seen)
    if refused:
        return refused
    assert isinstance(pin, str) and isinstance(seen, str)  # narrowed by not_plain
    return older_message(pin, seen) if parts(seen) < parts(pin) else None


NOT_OLDER = [
    pytest.param("1.7.29", "1.7.29", id="equal"),
    pytest.param("1.7.29", "1.7.30", id="baseline-newer-by-patch"),
    pytest.param("1.7.29", "1.8.0", id="baseline-newer-by-minor"),
    pytest.param("1.7.29", "2.0.0", id="baseline-newer-by-major"),
    pytest.param("1.7.9", "1.7.10", id="patch-is-numeric-not-text"),
    pytest.param("1.9.9", "1.10.0", id="minor-is-numeric-not-text"),
    pytest.param("0.0.0", "0.0.0", id="zero-parts"),
    pytest.param("999999.999999.999999", "999999.999999.999999", id="six-digit-parts"),
]


@pytest.mark.parametrize(("pin", "seen"), NOT_OLDER)
def test_a_baseline_as_new_as_the_pin_or_newer_passes(pin: str, seen: str) -> None:
    assert problem(pin, seen) is None


OLDER = [
    pytest.param("1.7.30", "1.7.29", id="older-by-patch"),
    pytest.param("1.8.0", "1.7.29", id="older-by-minor"),
    pytest.param("2.0.0", "1.7.29", id="older-by-major"),
    pytest.param("1.7.10", "1.7.9", id="patch-is-numeric-not-text"),
    pytest.param("1.10.0", "1.9.9", id="minor-is-numeric-not-text"),
]


@pytest.mark.parametrize(("pin", "seen"), OLDER)
def test_a_baseline_older_than_the_pin_fails_with_the_instruction(pin: str, seen: str) -> None:
    message = problem(pin, seen)
    assert message is not None
    assert pin in message
    assert seen in message
    assert BASELINE_COMMAND in message
    assert f"diff --from {seen} --to {pin}" in message
    assert "When Better Auth changes a file this library reads" in message


NOT_PLAIN: list[object] = [
    pytest.param("^1.7.29", id="caret-range"),
    pytest.param("~1.7.29", id="tilde-range"),
    pytest.param(">=1.7.29", id="comparator-range"),
    pytest.param("1.7.x", id="wildcard"),
    pytest.param("1.8.0-beta.12", id="pre-release"),
    pytest.param("1.7.29+build.5", id="build-metadata"),
    pytest.param("latest", id="dist-tag"),
    pytest.param("beta", id="beta-dist-tag"),
    pytest.param("", id="empty-string"),
    pytest.param("1.7", id="two-parts"),
    pytest.param("1.7.29.1", id="four-parts"),
    pytest.param("v1.7.29", id="v-prefix"),
    pytest.param(" 1.7.29", id="leading-space"),
    pytest.param("1.7.29 ", id="trailing-space"),
    pytest.param("1.7.29\n", id="trailing-newline"),
    pytest.param("01.7.29", id="leading-zero-major"),
    pytest.param("1.07.29", id="leading-zero-minor"),
    pytest.param("1.7.029", id="leading-zero-patch"),
    pytest.param("1234567.0.0", id="seven-digit-major"),
    pytest.param("1.1234567.0", id="seven-digit-minor"),
    pytest.param("1.0.1234567", id="seven-digit-patch"),
    pytest.param("１.７.２９", id="fullwidth-digits"),
    pytest.param("١.٧.٢٩", id="arabic-indic-digits"),
    pytest.param("2９.7.29", id="later-fullwidth-digit-in-major"),
    pytest.param("1.2９.29", id="later-fullwidth-digit-in-minor"),
    pytest.param("1.7.2９", id="later-fullwidth-digit-in-patch"),
    pytest.param("2٩.7.29", id="later-arabic-indic-digit-in-major"),
    pytest.param("1.2٩.29", id="later-arabic-indic-digit-in-minor"),
    pytest.param("1.7.2٩", id="later-arabic-indic-digit-in-patch"),
    pytest.param(None, id="none"),
    pytest.param(1.7, id="float"),
    pytest.param(17, id="int"),
    pytest.param(["1.7.29"], id="list"),
]
GOOD = "1.7.29"


@pytest.mark.parametrize("value", NOT_PLAIN)
def test_a_pin_that_is_not_a_plain_version_is_refused_and_quoted(value: object) -> None:
    message = problem(value, GOOD)
    assert message is not None
    assert "harness pin" in message
    assert "baseline's `latest`" not in message
    assert repr(value) in message


@pytest.mark.parametrize("value", NOT_PLAIN)
def test_a_baseline_that_is_not_a_plain_version_is_refused_and_quoted(value: object) -> None:
    message = problem(GOOD, value)
    assert message is not None
    assert "baseline's `latest`" in message
    assert "harness pin" not in message
    assert repr(value) in message


def test_two_values_that_are_not_plain_versions_name_the_pin_first() -> None:
    message = problem("^1.7.29", "latest")
    assert message is not None
    assert "harness pin" in message
    assert "'^1.7.29'" in message


def recorded(package: pathlib.Path, baseline: pathlib.Path) -> tuple[object, object]:
    """The pin and the baseline's `latest` version as the two files hold them; `problem` judges."""
    pin = json.loads(package.read_text(encoding="utf-8"))["dependencies"]["better-auth"]
    seen = json.loads(baseline.read_text(encoding="utf-8"))["tags"]["latest"]["version"]
    return pin, seen


def guard(package: pathlib.Path, baseline: pathlib.Path) -> str | None:
    return problem(*recorded(package, baseline))


def write_files(
    directory: pathlib.Path,
    *,
    better_auth: object,
    auth: object,
    latest: object,
    other_tags: object,
) -> tuple[pathlib.Path, pathlib.Path]:
    """A manifest and a baseline holding these values, and nothing else the guard reads."""
    package = directory / "package.json"
    baseline = directory / "upstream-baseline.json"
    dependencies = {"better-auth": better_auth, "auth": auth, "hono": "^4.13.23"}
    package.write_text(json.dumps({"dependencies": dependencies}), encoding="utf-8")
    tags = {"latest": {"version": latest}, "beta": {"version": other_tags}}
    baseline.write_text(json.dumps({"tags": tags}), encoding="utf-8")
    return package, baseline


def test_a_pin_past_the_baselines_latest_in_the_files_gives_the_instruction(
    tmp_path: pathlib.Path,
) -> None:
    files = write_files(
        tmp_path, better_auth="1.7.30", auth="1.7.30", latest="1.7.29", other_tags="1.7.29"
    )
    message = guard(*files)
    assert message is not None
    assert "1.7.30" in message
    assert "1.7.29" in message
    assert BASELINE_COMMAND in message


@pytest.mark.parametrize("latest", ["1.7.29", "1.7.30", "1.8.0"])
def test_a_baseline_as_new_as_the_pin_or_newer_in_the_files_gives_none(
    tmp_path: pathlib.Path, latest: str
) -> None:
    files = write_files(
        tmp_path, better_auth="1.7.29", auth="1.7.29", latest=latest, other_tags="1.7.29"
    )
    assert guard(*files) is None


def test_the_pin_is_read_from_better_auth_not_from_auth(tmp_path: pathlib.Path) -> None:
    ahead = tmp_path / "auth-ahead"
    ahead.mkdir()
    files = write_files(
        ahead, better_auth="1.7.29", auth="9.0.0", latest="1.7.29", other_tags="1.7.29"
    )
    assert guard(*files) is None
    behind = tmp_path / "better-auth-ahead"
    behind.mkdir()
    files = write_files(
        behind, better_auth="1.7.30", auth="1.7.29", latest="1.7.29", other_tags="1.7.29"
    )
    message = guard(*files)
    assert message is not None
    assert "1.7.30" in message


def test_the_baseline_version_is_read_from_latest_not_from_another_tag(
    tmp_path: pathlib.Path,
) -> None:
    behind = tmp_path / "latest-behind"
    behind.mkdir()
    files = write_files(
        behind, better_auth="1.7.30", auth="1.7.30", latest="1.7.29", other_tags="9.0.0"
    )
    message = guard(*files)
    assert message is not None
    assert "1.7.29" in message
    equal = tmp_path / "latest-equal"
    equal.mkdir()
    files = write_files(
        equal, better_auth="1.7.30", auth="1.7.30", latest="1.7.30", other_tags="0.0.1"
    )
    assert guard(*files) is None


def test_a_range_in_the_manifest_is_refused_and_names_the_pin(tmp_path: pathlib.Path) -> None:
    files = write_files(
        tmp_path, better_auth="^1.7.29", auth="1.7.29", latest="1.7.29", other_tags="1.7.29"
    )
    message = guard(*files)
    assert message is not None
    assert "harness pin" in message
    assert "'^1.7.29'" in message


def test_the_harness_pin_is_not_past_what_the_baseline_has_seen() -> None:
    message = guard(HARNESS_PACKAGE, BASELINE)
    assert message is None, message
