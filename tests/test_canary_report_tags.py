"""The canary reporter and the dist-tag legs: `latest`, `release-1.6` and `beta`.

A tag is read from the one closed set in `.github/scripts/canary_tags.py`. A leg on a tag names,
in every title it files, the version the tag resolved to, so an issue says which release broke
even after the tag has moved on.
"""

from __future__ import annotations

import pathlib

import pytest

from tests.canary_report_support import Gh, Report, created_titles, load_script, record, report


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
