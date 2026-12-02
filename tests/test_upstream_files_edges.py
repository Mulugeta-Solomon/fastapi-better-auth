"""`upstream_files.py`: edges of `check` and `baseline` that a refusal test or a happy path leaves out.

- no string the registry controls is echoed in a refusal: stderr carries ours only;
- the script as CI runs it: `check` with no fake fetch, reading through `OPENER`;
- `check` at a terminal, with no `GITHUB_OUTPUT` and no `GITHUB_STEP_SUMMARY`;
- a partial rewrite of a baseline that lacks a watched path is refused and changes nothing.
"""

from __future__ import annotations

import io
import json
import pathlib
import urllib.request
from typing import Any

import pytest

from tests.upstream_files_support import (
    ADAPTER,
    CHECKED,
    CORE,
    ROOT,
    TAGS_RECORDED,
    FakeRegistry,
    Release,
    Workflow,
    adapter_at,
    build,
    check,
    check_outputs,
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

MARKER = "REGISTRY-TEXT-3e9"
"""Planted where the registry chooses the text: it must never come back on stderr."""
WRONG_INTEGRITY = "sha512-" + "A" * 86 + "=="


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


# --- nothing the registry controls is echoed in a refusal ---------------------------------------------


def with_marker(where: str) -> FakeRegistry:
    """1.7.29 on `latest`, with the marker in one place the registry controls."""
    edits: dict[str, dict[str, Any]] = {
        "dependency": {"dependencies": {"better-call": MARKER, CORE: "1.7.29"}},
        "integrity": {
            "dist": {"tarball": tarball_url(ROOT, "1.7.29"), "integrity": MARKER},
        },
        "tarball": {
            "dist": {
                "tarball": f"https://registry.npmjs.org/{MARKER}",
                "integrity": WRONG_INTEGRITY,
            }
        },
    }
    registry = build(
        [*recorded_releases(), Release("1.7.29")],
        {**TAGS_RECORDED, "latest": "1.7.29"},
        manifest_edits={"1.7.29": edits[where]} if where in edits else None,
    )
    if where == "dist-tag":
        root = document(registry, ROOT)
        root["dist-tags"]["latest"] = MARKER
        serve_document(registry, ROOT, root)
    return registry


@pytest.mark.parametrize("where", ["dependency", "integrity", "tarball", "dist-tag"])
def test_no_registry_controlled_string_is_echoed_in_a_refusal(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    where: str,
) -> None:
    err = refused(script, baseline, with_marker(where), capsys, workflow)

    assert MARKER not in err
    assert err.startswith("::error::")


# --- the script as CI runs it -----------------------------------------------------------------------------


class ServingOpener:
    """Stands in for urllib's opener, serving the fake registry's bytes by URL."""

    def __init__(self, registry: FakeRegistry) -> None:
        self.registry = registry
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        self.requests.append(request)
        return io.BytesIO(self.registry.responses[request.full_url])


def test_check_reads_through_the_script_opener_when_no_fetch_is_given(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CI calls `main` with no `fetch`: the real `fetch_bytes`, then `OPENER`."""
    opener = ServingOpener(
        later(Release("1.7.29", files=adapter_at("// moved\n")), latest="1.7.29")
    )
    monkeypatch.setattr(script, "OPENER", opener)
    capsys.readouterr()

    code = script.main(["check", "--baseline", str(baseline)], clock=lambda: CHECKED)

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    assert workflow.outputs() == check_outputs("latest=1.7.29")
    assert "+// moved" in workflow.summary_text()
    assert opener.requests
    assert {request.get_header("User-agent") for request in opener.requests} == {script.USER_AGENT}
    assert all(
        request.full_url.startswith("https://registry.npmjs.org/") for request in opener.requests
    )


# --- check at a terminal ------------------------------------------------------------------------------


def test_check_at_a_terminal_prints_its_head_and_writes_no_file(
    script: Any,
    baseline: pathlib.Path,
    workflow: Workflow,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")
    monkeypatch.chdir(tmp_path)
    before = sorted(path.name for path in tmp_path.iterdir())
    registry = later(Release("1.7.29", files=adapter_at("// moved\n")), latest="1.7.29")

    code, out = check(script, baseline, registry, capsys)

    assert code == 0
    assert "better-auth@latest: recorded 1.7.28, now 1.7.29; 1 watched file changed" in out
    assert f"- changed: better-auth {ADAPTER}" in out
    assert "-> changed on a released tag: latest=1.7.29" in out
    assert sorted(path.name for path in tmp_path.iterdir()) == before


# --- a partial rewrite needs a baseline that holds every watched path --------------------------------------


@pytest.mark.parametrize("dropped", ["latest", "beta"])
def test_a_partial_rewrite_of_a_baseline_that_lacks_a_watched_path_is_refused(
    script: Any, baseline: pathlib.Path, capsys: pytest.CaptureFixture[str], dropped: str
) -> None:
    """Whichever tag lacks the path: the one being rewritten, or another one that is kept."""
    data = json.loads(baseline.read_text(encoding="utf-8"))
    del data["tags"][dropped]["files"][ROOT][ADAPTER]
    baseline.write_text(json.dumps(data), encoding="utf-8")
    before = baseline.read_bytes()
    capsys.readouterr()

    with pytest.raises(SystemExit) as exited:
        script.main(["baseline", "--baseline", str(baseline), "latest"], fetch=later())

    captured = capsys.readouterr()
    assert exited.value.code == 1
    assert "other paths of better-auth than the watch list" in captured.err
    assert baseline.read_bytes() == before


def test_a_whole_rewrite_of_that_baseline_repairs_it(script: Any, baseline: pathlib.Path) -> None:
    data = json.loads(baseline.read_text(encoding="utf-8"))
    del data["tags"]["beta"]["files"][ROOT][ADAPTER]
    baseline.write_text(json.dumps(data), encoding="utf-8")

    record(script, baseline, later())

    assert (
        ADAPTER in json.loads(baseline.read_text(encoding="utf-8"))["tags"]["beta"]["files"][ROOT]
    )
