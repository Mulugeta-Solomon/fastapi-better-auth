"""Report which Dependabot update keys have a failed or a passed latest scheduled run.

GitHub generates a workflow, "Dependabot Updates", whose runs are Dependabot's own update runs.
When one fails nothing goes red and no issue is filed. This reads those runs through `gh api` and
answers, per key (ecosystem and directory), whether its latest scheduled run failed or passed.

Only a scheduled run speaks for its key. Its title is `<ecosystem> in <directory> - Update #<n>`
and it checks everything. A per-dependency run, `<ecosystem> in <directory> for <names> - Update
#<n>`, is never judged: it cannot hide a failed scheduled run, however many follow it. Of a key's
scheduled runs the latest completed one decides (by `created_at`, then by id): `success` passed,
any other conclusion failed. A run that has not completed is ignored, and the root directory is
written `/.` and `/`, one key. A key `.github/dependabot.yml` configures (`EXPECTED_KEYS`) with
none is answered as failed, with `none` for its run id: an ecosystem that stopped running has no
run to judge, so the others cannot show it, and it must not hide theirs.

Every run is read before any is used, and a run whose fields or title are not exactly what is
expected fails the whole read: a title format GitHub changed must never read as "nothing failed".
A title is text from package registries, so no title, name or other byte of the response is ever
printed or written; a run is named by its id. Anything that cannot be answered is one `::error::`
line and exit 1, with no output written: no workflow at the generated path (or two), `gh` failing
three times, an answer that is not the JSON expected or is too large, fewer runs than the total
names, no completed scheduled run for any key in the window (Dependabot has stopped, or the read
is wrong), or more keys than the reporter reads. An answer exits 0 whatever it found and writes `failed`
(`ecosystem:directory=run_id` or `=none` entries), `passed` (`ecosystem:directory` entries) and, last, `at`.

Standard library only. `gh` finds its own credentials; nothing here handles them.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TypeGuard, cast

from canary_results import NO_RUN, Rejected, parse_timestamp
from upstream_release_watch import emit_answer_time, emit_output, fail, report

GhRunner = Callable[[Sequence[str]], tuple[int, str]]
Clock = Callable[[], dt.datetime]
Sleep = Callable[[float], None]
Key = tuple[str, str]

WORKFLOW_PATH = "dynamic/dependabot/dependabot-updates"
"""The generated workflow's `path`; its sibling `dynamic/dependabot/update-graph` is not it."""
WINDOW = dt.timedelta(days=21)
PER_PAGE = 100
MAX_PAGES = 5
ATTEMPTS = 3
PAUSE_SECONDS = 5.0
MAX_BYTES = 2_000_000
MAX_KEYS = 100
"""What the reporter reads of each output; an answer it would refuse is not written."""
MAX_ID = 10**20
"""Run and workflow ids have at most twenty digits, as the reporter's run URL allows."""
GH_TIMEOUT_SECONDS = 120.0
STDERR_TAIL = 500
REPOSITORY = re.compile(r"[A-Za-z0-9._-]{1,39}/[A-Za-z0-9._-]{1,100}")
STATE = re.compile(r"[a-z_]{1,32}")
"""A run's `status` and `conclusion` are lower-case words; both reach a log line."""
TITLE = re.compile(
    r"(?P<ecosystem>[a-z][a-z0-9_]{0,31}) in (?P<directory>/[A-Za-z0-9._/-]{0,149})"
    r"(?P<per_dependency> for [^\x00-\x1f\x7f]{0,2000})?"
    r" - Update #[0-9]{1,20}"
)
"""Ecosystem and directory are ASCII and bounded, the directory to 150 characters with its slash so
that the reporter's issue title for a key stays under GitHub's 256. The names after ` for ` are registry text, never
output, so any character but a control one (below 0x20, or 0x7f) is read; the bound stays."""
MISSING = object()
EXPECTED_KEYS: tuple[Key, ...] = (
    ("docker", "/harness/auth-server"),
    ("docker_compose", "/harness"),
    ("docker_compose", "/harness/backends/newest"),
    ("docker_compose", "/harness/backends/postgres-17-redis-7.4"),
    ("docker_compose", "/harness/mysql"),
    ("github_actions", "/"),
    ("npm_and_yarn", "/harness/auth-server"),
    ("uv", "/"),
)
"""One key per block of `.github/dependabot.yml`, the ecosystem spelled as a run's title spells it.
A test holds the two equal. A new block reads as quiet until its first run has completed."""


@dataclass(frozen=True)
class Run:
    run_id: int
    key: Key
    scheduled: bool
    completed: bool
    conclusion: str | None
    created: dt.datetime


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def as_dict(value: object) -> dict[str, object] | None:
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def as_list(value: object) -> list[object] | None:
    return cast("list[object]", value) if isinstance(value, list) else None


def is_id(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < MAX_ID


def run_gh(argv: Sequence[str]) -> tuple[int, str]:
    """One `gh` call as an argument list: no shell, a timeout, and at most a short tail of its
    complaint, on one line behind a prefix so it cannot pass for a workflow command."""
    try:
        finished = subprocess.run(
            ["gh", *argv],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=GH_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"gh could not run: {type(exc).__name__}", file=sys.stderr)
        return 1, ""
    if finished.returncode != 0 and finished.stderr:
        print(f"gh: {' '.join(finished.stderr.split())[-STDERR_TAIL:]}", file=sys.stderr)
    return finished.returncode, finished.stdout


def fetch(gh: GhRunner, path: str, sleep: Sleep, what: str) -> object:
    """One `gh api` answer as JSON. A failed call is tried again, with a pause; an answer that is
    too large or not JSON is not, because asking again would not change it."""
    for attempt in range(ATTEMPTS):
        code, body = gh(["api", path])
        if code == 0:
            break
        if attempt + 1 < ATTEMPTS:
            sleep(PAUSE_SECONDS)
    else:
        fail(f"gh could not read {what} in {ATTEMPTS} attempts")
    if len(body.encode("utf-8", errors="replace")) > MAX_BYTES:
        fail(f"{what} is larger than {MAX_BYTES} bytes")
    try:
        return json.loads(body)
    except (ValueError, RecursionError):  # nested arrays can exhaust the decoder
        fail(f"{what} is not JSON")


def find_workflow(listing: object) -> int:
    """The id of the one workflow at the generated path."""
    document = as_dict(listing)
    entries = as_list(document.get("workflows")) if document is not None else None
    if entries is None:
        fail("the workflow list is not the JSON expected")
    found: list[object] = []
    for entry in entries:
        workflow = as_dict(entry)
        path = workflow.get("path") if workflow is not None else None
        if workflow is None or not isinstance(path, str):
            fail("the workflow list holds an entry that is not the JSON expected")
        if path == WORKFLOW_PATH:
            found.append(workflow.get("id"))
    if len(found) != 1:
        fail(f"found {len(found)} workflows at the Dependabot Updates path, not one")
    workflow_id = found[0]
    if not is_id(workflow_id):
        fail("the Dependabot Updates workflow has no usable id")
    return workflow_id


def understand(entry: object) -> Run:
    """One run, or the refusal of the whole read: every field is checked, whatever the run's age,
    status or kind, and the run is named by its id alone."""
    fields = as_dict(entry)
    run_id = fields.get("id") if fields is not None else None
    if fields is None or not is_id(run_id):
        fail("a workflow run has no usable id")
    title, status, created = (
        fields.get("display_title"),
        fields.get("status"),
        fields.get("created_at"),
    )
    matched = TITLE.fullmatch(title) if isinstance(title, str) else None
    if matched is None:
        fail(f"run {run_id} has a title that does not fit")
    if not isinstance(status, str) or not STATE.fullmatch(status):
        fail(f"run {run_id} has no usable status")
    # Only a null conclusion means "not finished"; a missing key is an answer that changed.
    conclusion: object = fields.get("conclusion", MISSING)
    if conclusion is not None and not (isinstance(conclusion, str) and STATE.fullmatch(conclusion)):
        fail(f"run {run_id} has no usable conclusion")
    try:
        when = parse_timestamp(created) if isinstance(created, str) else None
    except Rejected:
        when = None
    if when is None:
        fail(f"run {run_id} has no usable created_at")
    directory = "/" if matched["directory"] == "/." else matched["directory"]
    return Run(
        run_id=run_id,
        key=(matched["ecosystem"], directory),
        scheduled=matched["per_dependency"] is None,
        completed=status == "completed",
        conclusion=conclusion if isinstance(conclusion, str) else None,
        created=when,
    )


def read_page(document: object) -> tuple[int, list[object]]:
    """A runs page's `total_count` and runs, or the refusal of the read."""
    fields = as_dict(document)
    total = fields.get("total_count") if fields is not None else None
    runs = as_list(fields.get("workflow_runs")) if fields is not None else None
    if not (isinstance(total, int) and not isinstance(total, bool) and total >= 0):
        fail("a runs page has no usable total_count")
    if runs is None:
        fail("a runs page has no list of runs")
    return total, runs


def read_runs(
    gh: GhRunner, sleep: Sleep, repo: str, workflow_id: int, now: dt.datetime
) -> list[Run]:
    """Every run created in the window, each once by id. Pages are read from the first until the
    runs held reach the total, a page comes back empty, or the page limit is spent; runs created
    in the same second can change places between pages, so a repeat is not a new run and the
    total of the latest page is the one to reach."""
    # `created` takes a date, so the window opens at the start of that UTC day: 21 days and up to
    # one day more. Chosen: its edge decides only on which day a key with no run is reported.
    since = (now.astimezone(dt.timezone.utc) - WINDOW).strftime("%Y-%m-%d")
    base = f"repos/{repo}/actions/workflows/{workflow_id}/runs?per_page={PER_PAGE}"
    held: dict[int, Run] = {}
    total = 0
    for number in range(1, MAX_PAGES + 1):
        path = f"{base}&page={number}&created=%3E%3D{since}"
        total, runs = read_page(fetch(gh, path, sleep, f"runs page {number}"))
        for entry in runs:
            run = understand(entry)
            held[run.run_id] = run
        if not runs or len(held) >= total:
            break
    if len(held) < total:
        fail("fewer runs were read than the last page counted")
    return list(held.values())


def latest_scheduled(runs: Sequence[Run]) -> dict[Key, Run]:
    """Per key, the completed scheduled run that decides: the latest, then the larger id."""
    decided: dict[Key, Run] = {}
    for run in runs:
        current = decided.get(run.key)
        if (
            run.scheduled
            and run.completed
            and (current is None or (run.created, run.run_id) > (current.created, current.run_id))
        ):
            decided[run.key] = run
    return decided


def report_keys(decided: dict[Key, Run], quiet: Sequence[Key], unjudged: Sequence[Run]) -> None:
    """One line per key, the quiet ones after the others, then one for the per-dependency runs
    left unjudged. Ids and the words this script wrote only: nothing of a title."""
    for key in sorted(decided):
        run = decided[key]
        what = f"{key[0]} in {key[1]}"
        if run.conclusion == "success":
            report(f"{what}: success")
        else:
            report(f"{what}: {run.conclusion or 'unknown'}, run {run.run_id}")
    for ecosystem, directory in quiet:
        report(f"{ecosystem} in {directory}: no completed scheduled run in the window")
    unsuccessful = sorted(
        run.run_id for run in unjudged if run.completed and run.conclusion != "success"
    )
    line = (
        f"per-dependency runs not judged: {len(unjudged)}, "
        f"of which {len(unsuccessful)} did not succeed"
    )
    if unsuccessful:
        line += f" (run ids: {', '.join(str(run_id) for run_id in unsuccessful)})"
    report(line)


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="owner/name of the repository")
    return parser.parse_args(argv)


def repository(value: str) -> str:
    """`owner/name` as GitHub spells it. Neither part may be `.` or `..`: the value becomes a path."""
    if not REPOSITORY.fullmatch(value) or {".", ".."} & set(value.split("/")):
        fail("--repo is not owner/name")
    return value


def main(
    argv: Sequence[str] | None = None,
    gh: GhRunner | None = None,
    clock: Clock | None = None,
    sleep: Sleep = time.sleep,
    expected: Sequence[Key] = EXPECTED_KEYS,
) -> int:
    repo = repository(parse(argv).repo)
    call = run_gh if gh is None else gh
    now_clock = utc_now if clock is None else clock
    workflow_id = find_workflow(
        fetch(call, f"repos/{repo}/actions/workflows?per_page={PER_PAGE}", sleep, "the workflows")
    )
    runs = read_runs(call, sleep, repo, workflow_id, now_clock())
    decided = latest_scheduled(runs)
    if not decided:
        fail(
            "no completed scheduled run in the window: Dependabot has stopped, or the read is wrong"
        )
    failed = [key for key in sorted(decided) if decided[key].conclusion != "success"]
    passed = [key for key in sorted(decided) if decided[key].conclusion == "success"]
    quiet = sorted(set(expected) - set(decided))
    if len(failed) + len(quiet) > MAX_KEYS or len(passed) > MAX_KEYS:
        fail(f"more than {MAX_KEYS} keys failed or passed, more than the reporter reads")
    report_keys(decided, quiet, [run for run in runs if not run.scheduled])
    entries = [f"{k[0]}:{k[1]}={decided[k].run_id}" for k in failed]
    entries += [f"{ecosystem}:{directory}={NO_RUN}" for ecosystem, directory in quiet]
    emit_output("failed", " ".join(sorted(entries)))
    emit_output("passed", " ".join(sorted(f"{k[0]}:{k[1]}" for k in passed)))
    emit_answer_time(now_clock)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
