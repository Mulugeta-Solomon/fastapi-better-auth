"""The canary reporter and the dist-tag legs: `latest`, `release-1.6` and `beta`.

A tag is read from the one closed set in `.github/scripts/canary_tags.py`. A leg on a tag names,
in every title it files, the version the tag resolved to, so an issue says which release broke
even after the tag has moved on.
"""

from __future__ import annotations

import pathlib

import pytest

from tests.canary_report_support import (
    Gh,
    Report,
    close_comments,
    created_titles,
    load_script,
    numbers,
    record,
    report,
)


@pytest.fixture(scope="module")
def script() -> Report:
    return load_script()


@pytest.fixture(autouse=True)
def no_workflow_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


@pytest.mark.parametrize(("tag", "resolved"), [("latest", "1.7.29"), ("release-1.6", "1.6.35")])
def test_a_release_tag_leg_files_under_its_tag_and_what_it_resolved_to(
    script: Report, tmp_path: pathlib.Path, tag: str, resolved: str
) -> None:
    record(script, tmp_path, lane="head", version=tag, outcome="failure", harness=resolved)
    record(script, tmp_path, lane="wheel", version=tag, outcome="skipped")
    gh = Gh({})

    report(script, tmp_path, gh, jobs={"head": "failure", "wheel": "failure"})

    assert sorted(created_titles(gh)) == [
        f"canary: conformance failure against better-auth@{tag} ({resolved})",
        f"canary: published-wheel lane cannot run against better-auth@{tag} (unresolved)",
    ]


@pytest.mark.parametrize("tag", ["latest", "release-1.6", "beta"])
def test_every_tag_is_a_matrix_entry_the_reporter_accepts(
    script: Report, tmp_path: pathlib.Path, tag: str
) -> None:
    """A tag leg that passed is reported, not rejected as an implausible matrix entry."""
    assert record(script, tmp_path, lane="head", version=tag, outcome="success") == 0
    gh = Gh({})

    assert report(script, tmp_path, gh, versions=["1.7.29", tag], jobs={"head": "failure"}) == 0


# --- the pre-release leg: information, never a verdict on a released version ----------------

PRE = "canary: pre-release of Better Auth: "
BETA = "1.8.0-beta.12"
OTHER_LEGS = {
    40: "canary: conformance failure against better-auth@latest (1.7.29)",
    41: "canary: published wheel 0.8.0 fails conformance against better-auth@latest (1.7.29)",
    42: "canary: conformance failure against better-auth@release-1.6 (1.6.35)",
    43: "canary: published-wheel lane cannot run against better-auth@1.7.29",
    44: "canary: a HEAD conformance leg failed without recording its result",
}


def bodies(gh: Gh) -> dict[str, str]:
    return {
        call[call.index("--title") + 1]: call[call.index("--body") + 1] for call in gh.of("create")
    }


def assert_says_pre_release(body: str, resolved: str) -> None:
    first = body.splitlines()[0]
    assert first.startswith("This is a pre-release of Better Auth"), first
    assert f"better-auth@beta resolved to {resolved}" in first, first
    assert "released versions are judged by their own legs" in first, first


def test_a_failing_beta_leg_files_the_pre_release_issue_and_touches_no_other(
    script: Report, tmp_path: pathlib.Path
) -> None:
    record(script, tmp_path, lane="head", version="beta", outcome="failure", harness=BETA)
    record(
        script, tmp_path, lane="wheel", version="beta", outcome="failure", harness=BETA,
        wheel="0.8.0",
    )  # fmt: skip
    gh = Gh(OTHER_LEGS)

    report(script, tmp_path, gh, jobs={"head": "failure", "wheel": "failure"})

    filed = bodies(gh)
    assert sorted(filed) == [
        f"{PRE}conformance failure against better-auth@beta ({BETA})",
        f"{PRE}published wheel 0.8.0 fails conformance against better-auth@beta ({BETA})",
    ]
    for body in filed.values():
        assert_says_pre_release(body, BETA)
    assert gh.of("comment") == []
    assert gh.of("close") == []


def test_a_beta_leg_that_could_not_run_still_says_it_is_a_pre_release(
    script: Report, tmp_path: pathlib.Path
) -> None:
    record(script, tmp_path, lane="head", version="beta", outcome="skipped")
    gh = Gh(OTHER_LEGS)

    report(script, tmp_path, gh, jobs={"head": "failure"})

    (title,) = created_titles(gh)
    assert title == f"{PRE}HEAD conformance lane cannot run against better-auth@beta (unresolved)"
    assert_says_pre_release(bodies(gh)[title], "a version this leg could not read")
    assert gh.of("comment") == []
    assert gh.of("close") == []


def test_a_repeat_beta_failure_comments_on_its_own_issue_only(
    script: Report, tmp_path: pathlib.Path
) -> None:
    record(script, tmp_path, lane="head", version="beta", outcome="failure", harness=BETA)
    own = {50: f"{PRE}conformance failure against better-auth@beta ({BETA})"}
    gh = Gh({**OTHER_LEGS, **own})

    report(script, tmp_path, gh, jobs={"head": "failure"})

    assert gh.of("create") == []
    assert numbers(gh.of("comment")) == ["50"]
    body = gh.of("comment")[0][-1]
    assert_says_pre_release(body.split("\n\n", 1)[1], BETA)
    assert gh.of("close") == []


def test_a_passing_beta_leg_closes_only_its_own_issues(
    script: Report, tmp_path: pathlib.Path
) -> None:
    record(script, tmp_path, lane="head", version="beta", outcome="success", harness=BETA)
    own = {
        51: f"{PRE}conformance failure against better-auth@beta ({BETA})",
        52: f"{PRE}HEAD conformance lane cannot run against better-auth@beta (unresolved)",
        53: f"{PRE}conformance failure against better-auth@beta (1.8.0-beta.11)",
    }
    wheel_lane = {54: f"{PRE}published-wheel lane cannot run against better-auth@beta ({BETA})"}
    # #44, the HEAD lane's unrecorded issue, is the lane's to close once every leg is covered,
    # which here is only `beta`: that rule belongs to the lane, so it is left out.
    legs = {number: title for number, title in OTHER_LEGS.items() if number != 44}
    gh = Gh({**legs, **own, **wheel_lane})

    report(script, tmp_path, gh)

    comments = close_comments(gh)
    assert sorted(comments) == ["51", "52", "53"]
    assert gh.of("comment") == []
    assert gh.of("create") == []
    assert "superseded" not in comments["51"].lower()
    assert "superseded" in comments["53"].lower()
    assert "now resolves to 1.8.0-beta.12" in comments["53"]
    assert "latest release" not in comments["53"]


# canary.yml gives the beta legs `continue-on-error`, so a failing beta should leave its lane's
# job result `success`. GitHub's docs do not say what `needs.<job>.result` reports for a matrix
# whose only failed leg has it, so the reporter is pinned under both results.


def test_a_failing_beta_leg_files_its_issue_and_passes_the_report_when_its_lane_is_green(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Every leg is covered, so the lane's unrecorded issue (#44) closes, and the report is green:
    a red canary means a released version broke."""
    record(script, tmp_path, lane="head", version="1.7.29", outcome="success", harness="1.7.29")
    record(script, tmp_path, lane="head", version="beta", outcome="failure", harness=BETA)
    gh = Gh(OTHER_LEGS)

    assert report(script, tmp_path, gh, jobs={"head": "success"}) == 0

    assert created_titles(gh) == [f"{PRE}conformance failure against better-auth@beta ({BETA})"]
    assert gh.of("comment") == []
    assert numbers(gh.of("close")) == ["44"]


def test_an_earlier_pass_of_a_released_leg_still_closes_beside_a_failing_beta(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Attempt 2 re-ran only the beta leg, which failed again; 1.7.29 keeps attempt 1's pass.
    With the lane green, that pass closes the 1.7.29 issue as it would with no beta leg."""
    record(script, tmp_path, lane="head", version="1.7.29", outcome="success", harness="1.7.29",
           attempt="1")  # fmt: skip
    record(script, tmp_path, lane="head", version="beta", outcome="failure", harness=BETA,
           attempt="2")  # fmt: skip
    released = {60: "canary: conformance failure against better-auth@1.7.29"}
    gh = Gh({**OTHER_LEGS, **released})

    assert report(script, tmp_path, gh, jobs={"head": "success"}, attempt="2") == 0

    assert sorted(numbers(gh.of("close"))) == ["44", "60"]
    assert created_titles(gh) == [f"{PRE}conformance failure against better-auth@beta ({BETA})"]


def test_if_github_reports_the_lane_failed_the_beta_issue_is_still_its_only_write(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """The other reading of a matrix with one `continue-on-error` leg failed: a failed lane never
    closes the lane's unrecorded issue, so it is neither closed nor commented and waits for a
    green lane; the beta issue is filed all the same, and nothing else is touched."""
    record(script, tmp_path, lane="head", version="1.7.29", outcome="success", harness="1.7.29")
    record(script, tmp_path, lane="head", version="beta", outcome="failure", harness=BETA)
    gh = Gh(OTHER_LEGS)

    report(script, tmp_path, gh, jobs={"head": "failure"})

    assert created_titles(gh) == [f"{PRE}conformance failure against better-auth@beta ({BETA})"]
    assert gh.of("comment") == []
    assert gh.of("close") == []


# --- a re-run that leaves the beta leg's earlier failure in place ------------------------------
# With continue-on-error, a failing beta leg no longer fails its lane, so "Re-run failed jobs"
# need not re-run it: its attempt-1 failure is still this run's word on that leg. It covers the
# leg; it comments on nothing, and files its issue only when none is open (attempt 1's report
# spoke for it, unless its `gh issue create` failed; see test_canary_report_carried_prerelease.py).

OWN_BETA_ISSUE = {50: f"{PRE}conformance failure against better-auth@beta ({BETA})"}


def record_attempt_1(script: Report, results: pathlib.Path) -> None:
    for version in ("1.7.29", "latest"):
        record(script, results, lane="head", version=version, outcome="success",
               harness="1.7.29", attempt="1")  # fmt: skip
    record(script, results, lane="head", version="beta", outcome="failure", harness=BETA,
           attempt="1")  # fmt: skip


def test_a_carried_beta_failure_covers_its_leg_when_the_lane_is_green(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record_attempt_1(script, tmp_path)
    gh = Gh({**OTHER_LEGS, **OWN_BETA_ISSUE})

    assert report(script, tmp_path, gh, jobs={"head": "success"}, attempt="2") == 0

    assert "left no result" not in capsys.readouterr().err
    assert gh.of("create") == []
    assert gh.of("comment") == []
    # #40 is `latest`'s own issue, closed by its carried pass on a green lane, as before; #44 is
    # the lane's unrecorded issue; beta's #50 stays open.
    assert numbers(gh.of("close")) == ["40", "44"]


def test_a_carried_beta_failure_is_not_a_missing_leg_when_the_lane_is_reported_failed(
    script: Report, tmp_path: pathlib.Path
) -> None:
    """Nothing to name: beta recorded, and the lane's failure is beta's, so neither "left no
    usable result" nor "every leg recorded a pass" is true."""
    record_attempt_1(script, tmp_path)
    gh = Gh({**OTHER_LEGS, **OWN_BETA_ISSUE})

    assert report(script, tmp_path, gh, jobs={"head": "failure"}, attempt="2") == 0

    assert gh.of("create") == []
    assert gh.of("comment") == []
    assert gh.of("close") == []


def test_a_carried_failure_of_a_released_leg_is_still_named_as_missing(
    script: Report, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Pin: a released leg's failure fails its lane, so it is always re-run; an attempt-1
    failure left behind is stale and covers nothing, as before."""
    record(script, tmp_path, lane="head", version="1.7.29", outcome="failure", harness="1.7.29",
           attempt="1")  # fmt: skip
    record(script, tmp_path, lane="head", version="beta", outcome="success", harness=BETA,
           attempt="2")  # fmt: skip
    gh = Gh({})

    assert report(script, tmp_path, gh, jobs={"head": "success"}, attempt="2") == 1

    assert "left no result for 1.7.29" in capsys.readouterr().err
    assert gh.of("comment") == []
