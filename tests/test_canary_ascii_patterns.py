"""The canary's version, timestamp and run-URL patterns admit ASCII, and bound what they admit.

Python's `\\d` matches the decimal digits of every script, so `\\d+` let `１.７.２９` (fullwidth) and
`١.٧.٢٩` (Arabic-Indic) through as a version, and let `strptime` read a timestamp written in them.
Each such value reaches an issue title, a step output or a log line, and `\\d+` had no bound on how
long a numeric part could be. The patterns in `canary_results.py` (a leg's result file, the
matrix), in `harness_better_auth_version.py` (what the harness servers report) and the run URL
the reporter is given are held here to `[0-9]` and to a length.

Values in another script are built with `chr()` from the ASCII ones, so no source line holds them.
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
from collections.abc import Callable, Sequence
from typing import Any, Protocol, cast

import pytest

from tests.canary_report_support import RUN_URL, Gh, Report, load_script
from tests.script_loader import load_script_module

FULLWIDTH = 0xFF10
ARABIC_INDIC = 0x0660
OTHER_DIGITS = pytest.mark.parametrize(
    "zero", [FULLWIDTH, ARABIC_INDIC], ids=["fullwidth", "arabic-indic"]
)
REAL_VERSIONS = ["1.7.29", "1.8.0-beta.12", "0.0.2-alpha.3", "123456.123456.123456"]
SEVEN_DIGITS = ["1234567.1.1", "1.1234567.1", "1.1.1234567"]
STAMP = "2026-11-30T12:00:00Z"


def spelled(text: str, zero: int) -> str:
    """`text` with each ASCII digit written in the digit script whose zero is `zero`."""
    return "".join(chr(zero + int(char)) if char in "0123456789" else char for char in text)


class Results(Protocol):
    VERSION: Any
    TIMESTAMP: Any
    Rejected: type[ValueError]

    def LegResult(self, **fields: str) -> Any: ...

    def parse_timestamp(self, value: str) -> dt.datetime: ...


class Echo(Protocol):
    def main(
        self, argv: Sequence[str] | None = None, read: Callable[[str], str] | None = None
    ) -> int: ...


class Reader:
    """Stands in for `docker compose exec`: the same answer for every service."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.asked: list[str] = []

    def __call__(self, service: str) -> str:
        self.asked.append(service)
        return self.answer


@pytest.fixture(scope="module")
def results() -> Results:
    return cast(Results, load_script_module("canary_results"))


@pytest.fixture(scope="module")
def reporter() -> Report:
    return load_script()


@pytest.fixture(scope="module")
def echo() -> Echo:
    return cast(Echo, load_script_module("harness_better_auth_version"))


@pytest.fixture(autouse=True)
def no_workflow_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def leg(**changes: str) -> dict[str, str]:
    fields = {
        "lane": "head",
        "matrix_version": "1.7.29",
        "harness_version": "1.7.29",
        "wheel_version": "",
        "outcome": "passed",
        "attempt": "1",
        "recorded_at": STAMP,
    }
    return {**fields, **changes}


# --- canary_results.VERSION ------------------------------------------------------------------


@pytest.mark.parametrize("version", REAL_VERSIONS)
def test_a_real_version_is_admitted(results: Results, version: str) -> None:
    assert results.VERSION.fullmatch(version)
    assert results.LegResult(**leg(matrix_version=version, harness_version=version))


@OTHER_DIGITS
def test_a_version_in_another_scripts_digits_is_not_one(results: Results, zero: int) -> None:
    assert results.VERSION.fullmatch(spelled("1.7.29", zero)) is None


@pytest.mark.parametrize("version", SEVEN_DIGITS)
def test_a_numeric_part_of_seven_digits_is_not_a_version(results: Results, version: str) -> None:
    assert results.VERSION.fullmatch(version) is None


@OTHER_DIGITS
@pytest.mark.parametrize("field", ["matrix_version", "harness_version"])
def test_a_leg_result_naming_such_a_version_is_rejected(
    results: Results, zero: int, field: str
) -> None:
    with pytest.raises(results.Rejected, match="implausible"):
        results.LegResult(**leg(**{field: spelled("1.7.29", zero)}))


@pytest.mark.parametrize("version", SEVEN_DIGITS)
def test_a_leg_result_with_an_overlong_numeric_part_is_rejected(
    results: Results, version: str
) -> None:
    with pytest.raises(results.Rejected, match="implausible"):
        results.LegResult(**leg(harness_version=version))


@OTHER_DIGITS
def test_a_result_file_in_another_scripts_digits_is_refused_and_counted(
    results: Any, zero: int, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A file the leg wrote: refused for the version in it, before anything else about it."""
    version = spelled("1.7.29", zero)
    path = tmp_path / f"canary-result-head-{version}" / "canary-result.json"
    path.parent.mkdir()
    path.write_text(json.dumps(leg(matrix_version=version)), encoding="utf-8")

    loaded = results.load_results(tmp_path)

    assert (loaded.results, loaded.rejected) == ((), 1)
    assert "implausible matrix version" in capsys.readouterr().err


# --- canary_results.TIMESTAMP ----------------------------------------------------------------


def test_a_real_timestamp_is_admitted(results: Results) -> None:
    parsed = results.parse_timestamp(STAMP)

    assert parsed == dt.datetime(2026, 11, 30, 12, 0, 0, tzinfo=dt.timezone.utc)
    assert results.TIMESTAMP.fullmatch(STAMP)


@OTHER_DIGITS
def test_the_timestamp_pattern_matches_ascii_digits_only(results: Results, zero: int) -> None:
    """The pattern itself, not `parse_timestamp`: CPython 3.13's `strptime` happens to refuse such
    digits, so the refusal below holds with or without the pattern there; this does not."""
    assert results.TIMESTAMP.fullmatch(spelled(STAMP, zero)) is None


@OTHER_DIGITS
def test_a_timestamp_in_another_scripts_digits_is_refused(results: Results, zero: int) -> None:
    """A pin on the behaviour a caller sees; green on 3.13 before the change, see above."""
    with pytest.raises(results.Rejected, match="implausible timestamp"):
        results.parse_timestamp(spelled(STAMP, zero))


@OTHER_DIGITS
def test_a_leg_result_with_such_a_timestamp_is_rejected(results: Results, zero: int) -> None:
    with pytest.raises(results.Rejected, match="implausible timestamp"):
        results.LegResult(**leg(recorded_at=spelled(STAMP, zero)))


# --- the matrix, as `report` and `record` are given it ----------------------------------------


def report_argv(*, run_url: str = RUN_URL, versions: Sequence[str] = ("1.7.29",)) -> list[str]:
    return [
        "report",
        "--results-dir",
        "never-downloaded",
        "--run-url",
        run_url,
        "--upstream-watch",
        "failure",
        "--head-job",
        "skipped",
        "--wheel-job",
        "skipped",
        "--expected-versions",
        json.dumps(list(versions)),
        "--run-attempt",
        "1",
        "--upstream-files",
        "skipped",
        "--upstream-files-changed",
        "",
        "--dependabot-runs",
        "skipped",
    ]


@OTHER_DIGITS
def test_an_expected_version_in_another_scripts_digits_is_refused_before_any_call(
    reporter: Report, zero: int, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = Gh({})

    with pytest.raises(SystemExit) as exited:
        reporter.main(report_argv(versions=[spelled("1.7.29", zero)]), gh=gh)

    assert exited.value.code == 1
    assert "--expected-versions holds an implausible entry" in capsys.readouterr().err
    assert gh.calls == []


def test_an_expected_version_with_an_overlong_numeric_part_is_refused(
    reporter: Report, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exited:
        reporter.main(report_argv(versions=["1.1.1234567"]), gh=Gh({}))

    assert exited.value.code == 1
    assert "--expected-versions holds an implausible entry" in capsys.readouterr().err


@OTHER_DIGITS
def test_record_refuses_a_matrix_version_in_another_scripts_digits(
    reporter: Report, zero: int, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "canary-result.json"
    argv = [
        "record",
        "--lane",
        "head",
        "--matrix-version",
        spelled("1.7.29", zero),
        "--conformance-outcome",
        "success",
        "--run-attempt",
        "1",
        "--out",
        str(out),
    ]

    with pytest.raises(SystemExit) as exited:
        reporter.main(argv)

    assert exited.value.code == 1
    assert "implausible matrix version" in capsys.readouterr().err
    assert not out.exists()


# --- the run URL ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        f"https://github.com/acme/bridge/actions/runs/{spelled('123', ARABIC_INDIC)}",
        f"https://github.com/acme/bridge/actions/runs/{spelled('123', FULLWIDTH)}",
        f"https://github.com/acme/bridge/actions/runs/123/attempts/{spelled('2', ARABIC_INDIC)}",
        f"https://github.com/acme{chr(0xE9)}/bridge/actions/runs/123",
        f"https://github.com/acme/bridge{chr(0x0661)}/actions/runs/123",
        f"https://github.com/acme/bridge/actions/runs/{'1' * 21}",
        f"https://github.com/acme/bridge/actions/runs/123/attempts/{'1' * 7}",
        f"https://github.com/{'a' * 101}/bridge/actions/runs/123",
    ],
    ids=[
        "arabic-indic-run",
        "fullwidth-run",
        "arabic-indic-attempt",
        "accented-owner",
        "arabic-indic-repository",
        "twenty-one-digit-run",
        "seven-digit-attempt",
        "hundred-and-one-character-owner",
    ],
)
def test_a_run_url_in_another_script_or_of_unbounded_length_is_refused(
    reporter: Report, url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = Gh({})

    with pytest.raises(SystemExit) as exited:
        reporter.main(report_argv(run_url=url), gh=gh)

    assert exited.value.code == 1
    assert "implausible run URL" in capsys.readouterr().err
    assert gh.calls == []


@pytest.mark.parametrize(
    "url",
    [
        RUN_URL,
        "https://github.com/acme/bridge/actions/runs/45323708409",
        "https://github.com/some.org/repo_name/actions/runs/45323708409/attempts/2",
        f"https://github.com/acme/bridge/actions/runs/{'1' * 20}",
    ],
)
def test_a_real_run_url_is_admitted(reporter: Report, url: str) -> None:
    gh = Gh({})

    code = reporter.main(report_argv(run_url=url), gh=gh)

    assert code == 0
    assert any(call[:2] == ["issue", "create"] for call in gh.calls)


def run_url(
    *, host: int = 10, owner: int = 4, repository: int = 6, run: int = 3, attempt: int = 0
) -> str:
    """A run URL whose parts have these lengths (an `attempt` of 0 leaves the attempt out)."""
    url = f"https://{'h' * host}/{'o' * owner}/{'r' * repository}/actions/runs/{'1' * run}"
    return f"{url}/attempts/{'2' * attempt}" if attempt else url


EDGES = [
    ("host", 253, 254),
    ("owner", 39, 40),
    ("repository", 100, 101),
    ("run", 20, 21),
    ("attempt", 6, 7),
]


@pytest.mark.parametrize(("part", "longest", "_"), EDGES, ids=[edge[0] for edge in EDGES])
def test_each_part_of_a_run_url_is_admitted_at_its_longest(
    reporter: Report, part: str, longest: int, _: int
) -> None:
    gh = Gh({})

    code = reporter.main(report_argv(run_url=run_url(**{part: longest})), gh=gh)

    assert code == 0
    assert any(call[:2] == ["issue", "create"] for call in gh.calls)


@pytest.mark.parametrize(("part", "_", "too_long"), EDGES, ids=[edge[0] for edge in EDGES])
def test_each_part_of_a_run_url_is_refused_one_character_past_its_bound(
    reporter: Report, capsys: pytest.CaptureFixture[str], part: str, _: int, too_long: int
) -> None:
    gh = Gh({})

    with pytest.raises(SystemExit) as exited:
        reporter.main(report_argv(run_url=run_url(**{part: too_long})), gh=gh)

    assert exited.value.code == 1
    assert "implausible run URL" in capsys.readouterr().err
    assert gh.calls == []


# --- no script uses the digit class that matches every script ----------------------------------

DIGIT_CLASS = chr(92) + "d"
"""Backslash then `d`, built so that this file would not match itself if it were scanned."""


def test_no_script_uses_the_digit_class_that_matches_every_scripts_digits() -> None:
    scripts = load_script_module("canary_results").__file__
    assert scripts is not None
    folder = pathlib.Path(scripts).parent
    files = [
        path
        for path in sorted(folder.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    ]
    assert len(files) > 5, "the scan read too few files to mean anything"

    holding = [path.name for path in files if DIGIT_CLASS in path.read_text(encoding="utf-8")]

    assert holding == []


# --- what the harness servers report ----------------------------------------------------------


def test_a_real_version_the_servers_report_is_admitted(echo: Echo) -> None:
    assert echo.main(["--expected", "1.8.0-beta.12"], read=Reader("1.8.0-beta.12")) == 0


@pytest.mark.parametrize(
    "reported",
    [spelled("1.7.29", FULLWIDTH), spelled("1.7.29", ARABIC_INDIC), *SEVEN_DIGITS],
    ids=[
        "fullwidth",
        "arabic-indic",
        "seven-digits-major",
        "seven-digits-minor",
        "seven-digits-patch",
    ],
)
def test_a_version_the_servers_report_in_another_script_or_overlong_is_refused(
    echo: Echo, reported: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exited:
        echo.main(["--expected", "latest"], read=Reader(reported))

    assert exited.value.code == 1
    assert "implausible better-auth version" in capsys.readouterr().err


@pytest.mark.parametrize(
    "expected",
    [spelled("1.7.29", FULLWIDTH), spelled("1.7.29", ARABIC_INDIC), *SEVEN_DIGITS],
    ids=[
        "fullwidth",
        "arabic-indic",
        "seven-digits-major",
        "seven-digits-minor",
        "seven-digits-patch",
    ],
)
def test_a_matrix_entry_in_another_script_or_overlong_is_refused_before_any_read(
    echo: Echo, expected: str
) -> None:
    reader = Reader("1.7.29")

    with pytest.raises(SystemExit) as exited:
        echo.main(["--expected", expected], read=reader)

    assert exited.value.code == 1
    assert reader.asked == []


# --- the published-wheel guard's own pattern is already ASCII: pins, not reds ------------------


@OTHER_DIGITS
def test_the_wheel_guard_refuses_an_expected_version_in_another_scripts_digits(zero: int) -> None:
    guard = load_script_module("assert_published_wheel")

    with pytest.raises(SystemExit) as exited:
        guard.main(["--expect-version", spelled("0.8.0", zero)])

    assert "not a plausible version" in str(exited.value)


@OTHER_DIGITS
def test_the_reporter_refuses_a_required_wheel_version_in_another_scripts_digits(
    reporter: Report, zero: int, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = Gh({})

    with pytest.raises(SystemExit) as exited:
        reporter.main([*report_argv(), "--expect-wheel-version", spelled("0.8.0", zero)], gh=gh)

    assert exited.value.code == 1
    assert "--expect-wheel-version is not a plausible wheel version" in capsys.readouterr().err
    assert gh.calls == []
