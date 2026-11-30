"""The canary reporter and the wheel each published-wheel leg installed.

On 2026-11-27 a canary run (45967581870) started three minutes after 0.8.0 was uploaded. Five
published-wheel legs installed 0.8.0; the `latest` leg got 0.7.0 from a stale index, tested it,
and passed, and the report was green. Every leg records the wheel version it installed, so the
report job can see that one run tested two wheels, and says so as an error that fails the job.

Every admissible wheel result with a recorded wheel version counts, an earlier attempt's pass
included: a re-run that installed a newer wheel than the pass it keeps is also one run that
tested two wheels. A leg that recorded no wheel version installed nothing to compare.
"""

from __future__ import annotations

import datetime as dt
import pathlib

import pytest

from tests.canary_report_support import Gh, Report, created_titles, load_script, record, report

UTC = dt.timezone.utc
MATRIX_2026_11_27 = ["1.6.30", "1.7.1", "1.7.5", "1.7.6", "1.7.28", "latest"]
REPORTED_2026_11_27 = dt.datetime(2026, 11, 27, 8, 44, 18, tzinfo=UTC)
WHEEL_LEGS_2026_11_27 = (
    # (matrix entry, harness version, wheel version, recorded at), from the run's leg logs.
    ("1.6.30", "1.6.30", "0.8.0", "08:44:02"),
    ("1.7.1", "1.7.1", "0.8.0", "08:43:43"),
    ("1.7.5", "1.7.5", "0.8.0", "08:43:48"),
    ("1.7.6", "1.7.6", "0.8.0", "08:44:05"),
    ("1.7.28", "1.7.28", "0.8.0", "08:43:39"),
    ("latest", "1.7.28", "0.7.0", "08:43:03"),
)
HEAD_LEGS_2026_11_27 = (
    ("1.6.30", "1.6.30", "08:44:08"),
    ("1.7.1", "1.7.1", "08:43:24"),
    ("1.7.5", "1.7.5", "08:44:01"),
    ("1.7.6", "1.7.6", "08:43:53"),
    ("1.7.28", "1.7.28", "08:44:07"),
    ("latest", "1.7.28", "08:44:00"),
)


@pytest.fixture(scope="module")
def script() -> Report:
    return load_script()


@pytest.fixture(autouse=True)
def no_workflow_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def at(clock: str) -> dt.datetime:
    hour, minute, second = (int(part) for part in clock.split(":"))
    return dt.datetime(2026, 11, 27, hour, minute, second, tzinfo=UTC)


def record_2026_11_27(script: Report, results: pathlib.Path) -> None:
    """Every leg file run 45967581870 wrote, rebuilt from its logs: all twelve passed."""
    for version, harness, clock in HEAD_LEGS_2026_11_27:
        record(script, results, lane="head", version=version, outcome="success",
               harness=harness, now=at(clock))  # fmt: skip
    for version, harness, wheel, clock in WHEEL_LEGS_2026_11_27:
        record(script, results, lane="wheel", version=version, outcome="success",
               harness=harness, wheel=wheel, now=at(clock))  # fmt: skip


def test_the_2026_11_27_run_fails_the_report_naming_both_wheels(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record_2026_11_27(script, tmp_path)
    gh = Gh({})

    code = report(script, tmp_path, gh, versions=MATRIX_2026_11_27, now=REPORTED_2026_11_27)

    assert code == 1
    error = capsys.readouterr().err
    assert "::error::" in error
    assert "0.7.0 (better-auth@latest)" in error
    assert "0.8.0 (better-auth@1.6.30, better-auth@1.7.1" in error
    assert created_titles(gh) == []


def test_wheel_legs_that_agree_do_not_fail_the_report(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for version in ("1.7.29", "latest"):
        record(script, tmp_path, lane="wheel", version=version, outcome="success",
               harness="1.7.29", wheel="0.8.0")  # fmt: skip

    assert report(script, tmp_path, Gh({})) == 0

    assert "wheel" not in capsys.readouterr().err


def test_a_leg_that_recorded_no_wheel_version_is_not_a_disagreement(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A leg that failed before installing anything has no wheel to compare."""
    record(script, tmp_path, lane="wheel", version="1.7.29", outcome="success",
           harness="1.7.29", wheel="0.8.0")  # fmt: skip
    record(script, tmp_path, lane="wheel", version="latest", outcome="skipped")

    assert report(script, tmp_path, Gh({}), jobs={"wheel": "failure"}) == 0

    assert "did not all test the same wheel" not in capsys.readouterr().err


def test_a_carried_pass_on_another_wheel_is_a_disagreement(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Attempt 2 re-ran only the failed leg, after a publish: the run now holds two wheels."""
    record(script, tmp_path, lane="wheel", version="1.7.29", outcome="success",
           harness="1.7.29", wheel="0.8.0", attempt="1")  # fmt: skip
    record(script, tmp_path, lane="wheel", version="latest", outcome="success",
           harness="1.7.29", wheel="0.8.1", attempt="2")  # fmt: skip

    assert report(script, tmp_path, Gh({}), attempt="2") == 1

    error = capsys.readouterr().err
    assert "0.8.0 (better-auth@1.7.29)" in error
    assert "0.8.1 (better-auth@latest)" in error


def test_the_head_lane_is_never_compared(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """HEAD legs install the checkout, not a wheel; their wheel field is empty by design."""
    record(script, tmp_path, lane="head", version="1.7.29", outcome="success", harness="1.7.29")
    record(script, tmp_path, lane="wheel", version="1.7.29", outcome="success",
           harness="1.7.29", wheel="0.8.0")  # fmt: skip

    assert report(script, tmp_path, Gh({})) == 0

    assert "did not all test the same wheel" not in capsys.readouterr().err
