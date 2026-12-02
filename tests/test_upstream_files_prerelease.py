"""`upstream_files.py check` on a pre-release tag it cannot compare: information, never a failure.

The conformance lanes treat `beta` as information (`continue-on-error`), so a `beta` release whose
manifest declares `better-call` with a range, or whose tarball fails its integrity check, must not
end the job red and hide a change on a released line. A released tag that cannot be answered still
ends the check, and an unreadable baseline is not about one tag: it fails before any tag is read.
"""

from __future__ import annotations

import pathlib
from collections.abc import Mapping
from typing import Any

import pytest

from tests.upstream_files_support import (
    CORE,
    ROOT,
    TAGS_RECORDED,
    FakeRegistry,
    Release,
    Workflow,
    adapter_at,
    build,
    document,
    later,
    load,
    record,
    recorded_releases,
    refused,
    serve_document,
    tarball_url,
    workflow_files,
)

BETA = "1.8.0-beta.12"
UNCOMPARED = "better-auth@beta: could not be compared (pre-release: information only)"


@pytest.fixture(scope="module")
def script() -> Any:
    return load()


@pytest.fixture
def workflow(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Workflow:
    return workflow_files(tmp_path, monkeypatch)


@pytest.fixture
def baseline(script: Any, tmp_path: pathlib.Path, workflow: Workflow) -> pathlib.Path:
    path = tmp_path / "upstream-baseline.json"
    record(script, path, build(recorded_releases(), TAGS_RECORDED))
    workflow.summary.write_text("", encoding="utf-8")
    return path


def beta_edited(edits: Mapping[str, Any]) -> FakeRegistry:
    """`latest` changed one file, and the beta manifest is edited by `edits`."""
    return build(
        [
            *recorded_releases(),
            Release("1.7.29", files=adapter_at("// moved\n")),
            Release(BETA),
        ],
        {**TAGS_RECORDED, "latest": "1.7.29", "beta": BETA},
        manifest_edits={BETA: edits},
    )


def run(
    script: Any, baseline: pathlib.Path, registry: Any, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = script.main(["check", "--baseline", str(baseline)], fetch=registry)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_a_beta_that_declares_a_range_is_information_and_the_released_lines_are_reported(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = beta_edited({"dependencies": {"better-call": "^1.4.6", CORE: BETA}})

    code, out, err = run(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "latest=1.7.29", "changed-prerelease": ""}
    assert err == (
        "::warning::better-auth@beta could not be compared: "
        f"better-auth {BETA} does not declare an exact version of better-call\n"
    )
    assert "::error::" not in err
    assert out.splitlines().count(UNCOMPARED) == 1
    assert "-> changed on a released tag: latest=1.7.29" in out
    assert workflow.summary_text().splitlines().count(UNCOMPARED) == 1
    assert "beta" not in workflow.output.read_text(encoding="utf-8")
    assert "better-auth@latest: recorded 1.7.28, now 1.7.29; 1 watched file changed" in out


def test_the_same_declared_range_on_a_released_tag_still_ends_the_check(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = build(
        [*recorded_releases(), Release("1.7.29")],
        {**TAGS_RECORDED, "latest": "1.7.29"},
        manifest_edits={"1.7.29": {"dependencies": {"better-call": "^1.4.6", CORE: "1.7.29"}}},
    )

    err = refused(script, baseline, registry, capsys, workflow)

    assert "does not declare an exact version of better-call" in err
    assert "::warning::" not in err


def test_a_beta_tarball_that_fails_its_integrity_check_is_information(
    script: Any, baseline: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong = {"tarball": tarball_url(ROOT, BETA), "integrity": "sha512-" + "A" * 86 + "=="}

    code, out, err = run(script, baseline, beta_edited({"dist": wrong}), capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "latest=1.7.29", "changed-prerelease": ""}
    assert err.startswith("::warning::better-auth@beta could not be compared: ")
    assert "does not match its integrity value" in err
    assert len(err.splitlines()) == 1
    assert "::error::" not in err
    assert out.splitlines().count(UNCOMPARED) == 1


@pytest.mark.parametrize(
    ("tags", "cause"),
    [
        ({"latest": "1.7.28", "release-1.6": "1.6.35"}, "no beta version"),
        ({**TAGS_RECORDED, "beta": "1.8.0\nchanged=latest=1"}, "not a plausible version"),
        ({**TAGS_RECORDED, "beta": "1.8.0 <b>"}, "not a plausible version"),
        ({**TAGS_RECORDED, "beta": "1.8.1-beta.1"}, "no manifest"),
    ],
    ids=["tag-missing", "newline", "markup", "unpublished"],
)
def test_a_beta_tag_that_names_no_readable_version_is_information(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    tags: dict[str, str],
    cause: str,
) -> None:
    registry = later()
    root = document(registry, ROOT)
    root["dist-tags"] = tags
    serve_document(registry, ROOT, root)

    code, out, err = run(script, baseline, registry, capsys)

    assert code == 0
    assert workflow.outputs() == {"changed": "", "changed-prerelease": ""}
    assert err.startswith("::warning::better-auth@beta could not be compared: ")
    assert cause in err
    assert len(err.splitlines()) == 1
    assert "<b>" not in err
    assert out.splitlines().count(UNCOMPARED) == 1


def test_an_unreadable_baseline_fails_before_any_tag_is_read(
    script: Any, tmp_path: pathlib.Path, workflow: Workflow, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = later()

    err = refused(script, tmp_path / "absent.json", registry, capsys, workflow)

    assert "missing" in err
    assert registry.calls == []
