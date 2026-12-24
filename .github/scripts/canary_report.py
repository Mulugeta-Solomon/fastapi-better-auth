"""Turn the canary legs' outcomes into `canary` issues: file, comment, or close.

`record` runs at the end of each matrix leg. It maps the conformance step's outcome to one of
three verdicts - passed, conformance-failed (pytest ran and failed), could-not-run (something
before pytest failed) - and writes it, with the versions the leg ran, its run attempt and when it
was recorded (UTC), to a small JSON file the leg uploads as an artifact. A cancelled step writes
nothing: a cancelled leg files nothing.

`report` runs in the one job that may write issues, one canary run at a time. Nothing is closed on
evidence older than the issue's last update: "Re-run failed jobs" hands this job a succeeded job's
result and outputs from an earlier attempt, days old, and an issue a newer run filed in between
must stay open. It reads every leg's file, the upstream watch's job result and the time it
answered, the upstream-files job's result, its `changed` output and the time it answered, and the
expected matrix, lists the open `canary` issues with their last-update times, and then:

- the upstream watch (`upstream_release_watch.py`) files one issue when it could not decide (it
  failed, or it was cancelled, which here means its time limit ran out or its runner was lost)
  and, when the watch read npm again, closes it if it was last updated before the watch answered
  (`--upstream-watch-at`); a skipped watch plans and closes nothing, as the weekly cron and a
  manual dispatch skip it on every run;

- the upstream-files job (`upstream_files.py check`) files one issue when it could not compare
  (it failed, or it was cancelled, which here means its time limit ran out or its runner was
  lost), and one per released line whose files changed, filed once and never commented on,
  closed when the line matches the baseline again; every close needs an issue last updated before
  the job answered (`--upstream-files-at`); a skipped job plans and closes nothing; a malformed
  `changed` value fails the report, and on a job that succeeded it plans nothing for this job (a
  failed or cancelled job's `changed` means nothing and is not read). The same holds for the
  watch and this job when a success carries no usable time, one that is missing, malformed or more
  than `CLOCK_SKEW` ahead of the report's clock: one `::error::` names the argument and quotes
  the value, that job plans nothing at all, and the job exits 1, while the legs and the other job
  are planned as usual; a job that did not succeed has its time ignored;

- the Dependabot job (`dependabot_runs.py`) reads the runs of GitHub's generated "Dependabot
  Updates" workflow, where a failure otherwise tells nobody. It files one issue when it could not
  check (it failed, or it was cancelled, which here means its time limit ran out or its runner was
  lost), closed when it checked again; and one issue per failed key, an ecosystem and directory
  whose latest scheduled run failed or which had no completed scheduled run (`none` for its run
  id), filed once when none is open under exactly its title and never commented on. A passed key
  closes the open issues under its title. Every close needs an
  issue last updated before the job answered (`--dependabot-at`), a skipped job plans and closes
  nothing, a key in neither list closes nothing, and a refused time or a malformed `failed` or
  `passed` (read, strictly, only on a success) plans nothing for this job and fails the report
  with one `::error::`, as for the two jobs above;

- a failure files an issue, or comments on the open issue with that title, so a repeat failure
  is never silent;
- a pass closes the open issues its own leg filed that were last updated before the pass was
  recorded. An issue filed, or commented with a repeat failure, after the pass stays open, so an
  older pass never closes past a newer failure. This is deliberately conservative: anything
  else that touches the issue after the pass (a human comment, a label) also keeps it open
  until the next pass. The comment says the leg passed when it retested the combination the title
  names, and says the issue is superseded, not retested, when the title names an older wheel or
  an older resolution of a tag;
- a leg on a pre-release tag (`canary_tags`) files under titles and a first line that say it is
  a pre-release of Better Auth and name what the tag resolved to; like every leg, it comments on
  and closes only the issues its own leg filed. canary.yml lets that leg fail without failing its
  lane, so a failing pre-release leg files its issue and does not turn the run red: a green run
  means every released-version leg passed. The plan is the same whichever result the lane's job
  reports;
- a lane whose job failed names, in one issue, every expected leg with no usable result, however
  many other legs recorded failures. A green lane closes that issue only when every expected leg
  is covered and the issue was last updated before the newest result among the lane's covering
  results (after "Re-run failed jobs" a re-run leg's fresh pass is newer than the issue the first
  attempt filed; a report re-run alone carries only old results and closes nothing newer than
  them); a green lane with a gap keeps it open, names the gap and fails the job;
- on a partial re-run, results from earlier attempts are weighed by attempt: an earlier pass
  covers its leg and closes only when the lane is green; an earlier failure of a released-version
  leg is stale, since its failure failed its job and so it is re-run; an earlier failure of a
  pre-release leg failed no job, may not be re-run, covers its leg, and files its issue once when
  no open issue has exactly that title (the first attempt's `gh issue create` may have failed),
  never commenting; a failed lane warns (no issue) about every leg covered only by an earlier
  pass, which on a full re-run may hide a leg that died before recording;
- published-wheel legs that installed different wheel versions fail the job with an `::error::`
  naming each version and its legs (no issue): one run is one claim about the published wheel;
- given `--expect-wheel-version` (a dispatch's `wheel-version` input), a published-wheel leg that
  recorded another wheel plans nothing, no issue, comment or close, but still counts as recorded;
  one `::error::` names every such leg and the job fails. A stale index right after a publish is
  not a harness fault, and the required version never reaches an issue.

The leg files were written by jobs that ran npm-installed upstream code and pytest, so they are
untrusted. Every field is validated before it can reach an issue title, a file counts only for
the leg whose artifact directory holds it, and `gh` is only ever called with an argument list.
The `recorded_at` time comes from the leg too, but because a result is bound to its own leg, a
lying leg can only affect its own issues. A refused file is reported as an `::error::` and its
leg treated as missing; it never blocks the valid legs or the upstream watch, and the job exits
non-zero at the end. Standard library only: the report job never installs the project.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import NoReturn

from canary_results import (
    ATTEMPT,
    CLOCK_SKEW,
    LANES,
    NO_RUN,
    TIMESTAMP_FORMAT,
    UNRESOLVED,
    VERSION,
    WHEEL_VERSION,
    LegResult,
    Rejected,
    admissible,
    load_results,
    parse_timestamp,
    stale_wheel,
    wheel_versions,
)
from canary_tags import DIST_TAGS, is_prerelease, is_tag

GhRunner = Callable[[Sequence[str]], tuple[int, str]]
Clock = Callable[[], dt.datetime]

LABEL = "canary"
LABEL_COLOR = "D93F0B"
LABEL_DESCRIPTION = "automated conformance canary"
GH_TIMEOUT_SECONDS = 120.0
ISSUE_LIMIT = "500"
STDERR_TAIL = 500

LANE_NAMES = {"head": "HEAD conformance", "wheel": "published-wheel"}
STEP_VERDICTS = {
    "success": "passed",
    "failure": "conformance-failed",
    "skipped": "could-not-run",
    "": "could-not-run",
}
JOB_RESULTS = frozenset({"success", "failure", "cancelled", "skipped"})
RUN_URL = re.compile(
    r"https://[A-Za-z0-9.-]{1,253}/[A-Za-z0-9._-]{1,39}/[A-Za-z0-9._-]{1,100}"
    r"/actions/runs/[0-9]{1,20}(?:/attempts/[0-9]{1,6})?"
)
WATCH_TITLE = "canary: upstream release watch cannot read the npm registry"
FILES_TITLE = "canary: the upstream files this library reads cannot be compared with the baseline"
FILES_CHANGED = "canary: Better Auth changed files this library reads, on better-auth@{tag}"
"""One title per released tag and no version in it: at most one open issue per released line."""
DEPENDABOT_CANNOT = "canary: Dependabot's own runs cannot be checked"
DEPENDABOT_FAILED = "canary: Dependabot's scheduled run failed: {ecosystem} in {directory}"
"""One title per key and no run id in it: at most one open issue per ecosystem and directory."""
DEPENDABOT_ECOSYSTEM = r"(?P<ecosystem>[a-z][a-z0-9_]{0,31})"
DEPENDABOT_DIRECTORY = r"(?P<directory>/[A-Za-z0-9._/-]{0,149})"
"""At most 150 characters with the slash: GitHub caps an issue title at 256, and the longest title
these patterns admit must fit."""
DEPENDABOT_FAILED_ENTRY = re.compile(
    rf"{DEPENDABOT_ECOSYSTEM}:{DEPENDABOT_DIRECTORY}=(?P<run>[1-9][0-9]{{0,19}}|{NO_RUN})"
)
DEPENDABOT_PASSED_ENTRY = re.compile(rf"{DEPENDABOT_ECOSYSTEM}:{DEPENDABOT_DIRECTORY}")
DEPENDABOT_MAX_ENTRIES = 100
RESOLVED = r"(?: \((?P<resolved>[^()]*)\))?"
TITLE_PREFIX = "canary: "
PRERELEASE_PREFIX = "pre-release of Better Auth: "
"""After `canary: ` in every title a pre-release tag's leg files, so the title says it first."""
UNREAD = "a version this leg could not read"


def fail(message: str) -> NoReturn:
    print(f"::error::{message}", file=sys.stderr)
    raise SystemExit(1)


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def report_line(line: str) -> None:
    print(line)
    destination = os.environ.get("GITHUB_STEP_SUMMARY")
    if not destination:
        return
    with open(destination, "a", encoding="utf-8") as handle:
        handle.write(f"{line}\n")


@dataclass(frozen=True)
class OpenIssue:
    number: int
    title: str
    updated: dt.datetime


@dataclass(frozen=True)
class Create:
    title: str
    body: str


@dataclass(frozen=True)
class Comment:
    number: int
    body: str


@dataclass(frozen=True)
class Close:
    number: int
    comment: str


Action = Create | Comment | Close
Key = tuple[str, str]
"""A Dependabot key: its ecosystem and its directory."""


def owned_by(lane: str, matrix_version: str) -> re.Pattern[str]:
    """Every title a leg has filed under, across wheel versions and a tag's resolutions."""
    target = f"better-auth@{re.escape(matrix_version)}{RESOLVED}"
    prefix = re.escape(PRERELEASE_PREFIX) if is_prerelease(matrix_version) else ""
    if lane == "head":
        kinds = "conformance failure|HEAD conformance lane cannot run"
    else:
        kinds = r"published wheel (?P<wheel>\S+) fails conformance|published-wheel lane cannot run"
    return re.compile(f"{re.escape(TITLE_PREFIX)}{prefix}(?:{kinds}) against {target}")


def unrecorded_title(lane: str) -> str:
    return f"canary: a {LANE_NAMES[lane]} leg failed without recording its result"


def failure_issue(result: LegResult, run_url: str) -> Create:
    lane = LANE_NAMES[result.lane]
    if result.lane == "head" and result.outcome == "conformance-failed":
        return Create(
            f"canary: conformance failure against {result.target}",
            f"The HEAD conformance leg against {result.target} ran its conformance tests and "
            f"they failed; {result.ran}. Run: {run_url}",
        )
    if result.lane == "wheel" and result.outcome == "conformance-failed":
        wheel = result.wheel_version or "unknown"
        return Create(
            f"canary: published wheel {wheel} fails conformance against {result.target}",
            f"fastapi-better-auth-bridge {wheel}, installed from PyPI, failed the e2e "
            f"conformance lane against {result.target}; {result.ran}. This is the artifact "
            f"users have, not HEAD. Run: {run_url}",
        )
    title = (
        f"canary: HEAD conformance lane cannot run against {result.target}"
        if result.lane == "head"
        else f"canary: published-wheel lane cannot run against {result.target}"
    )
    return Create(
        title,
        f"The {lane} leg against {result.target} failed before its conformance tests ran "
        f"(harness startup, the better-auth version echo, or installing the code under test); "
        f"{result.ran}. Until this is fixed the leg proves nothing. Run: {run_url}",
    )


def leg_issue(result: LegResult, run_url: str) -> Create:
    """The issue a failing leg files. A pre-release tag's says so first, in its title and its
    first line, so it never reads as a failure of a released version."""
    issue = failure_issue(result, run_url)
    if not is_prerelease(result.matrix_version):
        return issue
    first = (
        f"This is a pre-release of Better Auth: better-auth@{result.matrix_version} resolved to "
        f"{result.harness_version or UNREAD}, and released versions are judged by their own legs; "
        "this failure says nothing about any of them."
    )
    title = issue.title.removeprefix(TITLE_PREFIX)
    return Create(f"{TITLE_PREFIX}{PRERELEASE_PREFIX}{title}", f"{first}\n\n{issue.body}")


def file_or_comment(issue: Create, open_issues: Sequence[OpenIssue], run_url: str) -> Action:
    same = sorted(candidate.number for candidate in open_issues if candidate.title == issue.title)
    if same:
        return Comment(same[0], f"Failed again in {run_url}.\n\n{issue.body}")
    return issue


def close_matching(
    pattern: re.Pattern[str],
    open_issues: Sequence[OpenIssue],
    comment: str,
    evidence: dt.datetime,
) -> list[Action]:
    """Close every open issue whose title the pattern matches and that was last updated strictly
    before the evidence: nothing is closed on a result older than the issue (the watch's, the file
    check's, the lane's; a leg's pass closes through `plan_leg` with the same check)."""
    return [
        Close(candidate.number, comment)
        for candidate in sorted(open_issues, key=lambda issue: issue.number)
        if pattern.fullmatch(candidate.title) and candidate.updated < evidence
    ]


@dataclass(frozen=True)
class DependabotKeys:
    """What the Dependabot job's success answered: the failed keys, each with its latest scheduled
    run's id or `NO_RUN` when none completed, and the keys whose latest scheduled run passed."""

    failed: tuple[tuple[Key, str], ...] = ()
    passed: tuple[Key, ...] = ()


@dataclass(frozen=True)
class Context:
    """What every planning step reads: the run, the open issues, and what the jobs reported."""

    run_url: str
    open_issues: tuple[OpenIssue, ...]
    upstream_watch: str
    job_results: Mapping[str, str]
    expected: tuple[str, ...]
    attempt: int
    required_wheel: str = ""
    upstream_files: str = "skipped"
    files_changed: tuple[tuple[str, str], ...] | None = ()
    """(tag, version) per released tag the upstream-files job saw change; None when refused."""
    watch_at: dt.datetime | None = None
    files_at: dt.datetime | None = None
    """When each job answered; None for a job that did not succeed, and for one whose time was
    refused, which then plans nothing."""
    dependabot: str = "skipped"
    dependabot_keys: DependabotKeys | None = DependabotKeys()
    """None when the job succeeded but its `failed` or `passed` was refused."""
    dependabot_at: dt.datetime | None = None
    """When the Dependabot job answered, held to the same rule as the two above."""

    def is_current(self, result: LegResult) -> bool:
        return int(result.attempt) == self.attempt

    def covers(self, result: LegResult) -> bool:
        """A leg is covered by a current result, or by an earlier result a re-run left in place
        that is still the truth.

        "Re-run failed jobs" re-runs only the legs whose jobs failed, so a leg that passed keeps
        its earlier attempt's artifact, and that pass is still the truth. An earlier failure of
        a released-version leg is stale: its failure failed its job, so it is always re-run.
        A pre-release leg's failure fails no job (canary.yml gives it continue-on-error), so it
        may not be re-run, and its earlier result, pass or failure, still covers it.
        """
        return (
            self.is_current(result) or result.outcome == "passed" or self.carried_prerelease(result)
        )

    def carried_prerelease(self, result: LegResult) -> bool:
        """An earlier attempt's result on a pre-release leg: it covers; a failure of it files its
        issue once when none is open (`refile_carried`), a pass closes as any earlier pass."""
        return not self.is_current(result) and is_prerelease(result.matrix_version)


def plan(results: Sequence[LegResult], context: Context) -> list[Action]:
    """The legs' actions first: they are what the canary is for, and `execute` runs in this order
    under the job's time limit."""
    return [
        *(
            action
            for result in results
            if not stale_wheel(result, context.required_wheel)
            for action in plan_leg(result, context)
        ),
        *(action for lane in LANES for action in plan_coverage(lane, results, context)),
        *plan_watch(context),
        *plan_upstream_files(context),
        *plan_dependabot(context),
    ]


def plan_watch(context: Context) -> list[Action]:
    """The daily watch: an issue when it could not decide, closed when it read npm again.

    A failed watch and a cancelled one (the report job runs only when the run was not cancelled,
    so it passed its time limit or lost its runner) file, or comment on, the one issue. A watch
    that succeeded closes it only if it was last updated before the watch answered, and plans
    nothing when its time was refused. A skipped watch plans and closes nothing: the weekly cron
    and a manual dispatch skip it on every run."""
    if context.upstream_watch in {"failure", "cancelled"}:
        if context.upstream_watch == "cancelled":
            cause = (
                "The daily watch was cancelled before it finished, most likely by its time limit, "
                "so it did not decide whether better-auth published a release."
            )
        else:
            cause = "The daily watch could not decide whether better-auth published a release."
        watch = Create(
            WATCH_TITLE,
            f"{cause} Today's sweep ran anyway - the gates fail open - so this is not a missed "
            "canary, but the watch is no longer narrowing anything and every daily tick will run "
            f"the full matrix until it is fixed. Run: {context.run_url}",
        )
        return [file_or_comment(watch, context.open_issues, context.run_url)]
    if context.upstream_watch == "success" and context.watch_at is not None:
        exact = re.compile(re.escape(WATCH_TITLE))
        comment = f"The upstream watch read npm in {context.run_url}."
        return close_matching(exact, context.open_issues, comment, context.watch_at)
    return []


def plan_upstream_files(context: Context) -> list[Action]:
    """The upstream-files job: one issue when it could not compare, one per changed released line.

    A failed job and a cancelled one (the report job runs only when the run was not cancelled, so
    it passed its time limit or lost its runner) file, or comment on, the could-not-compare
    issue and leave the per-line issues alone. A changed line's issue is filed once and never
    commented on; it closes when a run finds the line matching the baseline again, as does the
    could-not-compare issue when the job succeeds, each only if it was last updated before the job
    answered; a time that was refused plans nothing for the job, filing included. A skipped job
    plans and closes nothing: the daily tick skips it on every day without a release, which says
    nothing about the files. A failed or cancelled job's `changed` means nothing, so it is not
    read for them: a malformed one still fails the report."""
    if context.upstream_files in {"failure", "cancelled"}:
        if context.upstream_files == "cancelled":
            cause = (
                "The job that compares the Better Auth files this library reads with the "
                "recorded baseline was cancelled before it finished, most likely by its time "
                "limit."
            )
        else:
            cause = (
                "The canary could not compare the Better Auth files this library reads with the "
                "recorded baseline: the registry could not be read, an answer was not what it "
                "must be, or the baseline no longer matches the watch list. The job's error says "
                "which."
            )
        body = (
            f"{cause} Until it can, a change in those files is not reported. Run: {context.run_url}"
        )
        issue = Create(FILES_TITLE, body)
        return [file_or_comment(issue, context.open_issues, context.run_url)]
    if (
        context.files_changed is None
        or context.files_at is None
        or context.upstream_files == "skipped"
    ):
        return []
    at = context.files_at
    comment = f"The upstream files this library reads were compared in {context.run_url}."
    actions = close_matching(re.compile(re.escape(FILES_TITLE)), context.open_issues, comment, at)
    changed = dict(context.files_changed)
    for tag, kind in DIST_TAGS.items():
        if kind != "release":
            continue
        title = FILES_CHANGED.format(tag=tag)
        if tag not in changed:
            comment = (
                f"better-auth@{tag} matches the recorded baseline in {context.run_url}; closing."
            )
            pattern = re.compile(re.escape(title))
            actions += close_matching(pattern, context.open_issues, comment, at)
        elif not any(issue.title == title for issue in context.open_issues):
            actions.append(Create(title, files_changed_body(tag, changed[tag], context.run_url)))
    return actions


def files_changed_body(tag: str, version: str, run_url: str) -> str:
    return (
        f"better-auth@{tag} resolves to {version}, and a file this library reads, or the "
        "better-call version it declares, differs from the recorded baseline. The diff is in the "
        f'summary of {run_url}. What to do is in CONTRIBUTING.md, "When Better Auth changes a '
        f'file this library reads". If better-auth@{tag} has moved again since this issue was '
        "filed, the current difference is in the newest canary run's summary, or on your machine "
        f"with `python .github/scripts/upstream_files.py diff --tag {tag}`. This issue is not "
        f"commented on again; it closes when a run finds better-auth@{tag} matching the baseline."
    )


def files_changed(value: str) -> tuple[tuple[str, str], ...] | None:
    """The upstream-files job's `changed` output, checked again: `tag=version` entries separated
    by single spaces, each tag a released one, each version plausible, none twice. Anything else
    is an `::error::` and None, so this plan files nothing and the job fails."""
    if not value:
        return ()
    entries: list[tuple[str, str]] = []
    for entry in value.split(" "):
        tag, _, version = entry.partition("=")
        if (
            DIST_TAGS.get(tag) != "release"
            or not VERSION.fullmatch(version)
            or len(version) > 64  # the upstream watch's own bound on a version
            or tag in dict(entries)
        ):
            print(f"::error::the upstream-files job's changed output is malformed: {value!r}",
                  file=sys.stderr)  # fmt: skip
            return None
        entries.append((tag, version))
    return tuple(entries)


def plan_dependabot(context: Context) -> list[Action]:
    """The Dependabot job: one issue when it could not check, one per failed key.

    A failed job and a cancelled one (the report job runs only when the run was not cancelled, so
    it passed its time limit or lost its runner) file, or comment on, the could-not-check issue
    and leave the per-key issues alone; their outputs mean nothing and are not read. A job that
    succeeded closes that issue, and a passed key's, only if last updated before the job answered;
    it files a failed key's issue once, when none is open under exactly its title, and never
    comments on it. A time or a value that was refused plans nothing for the job, filing
    included. A skipped job plans and closes nothing."""
    if context.dependabot in {"failure", "cancelled"}:
        if context.dependabot == "cancelled":
            cause = (
                "The job that checks Dependabot's own update runs was cancelled before it "
                "finished, most likely by its time limit, so it did not check them."
            )
        else:
            cause = (
                "The canary could not check Dependabot's own update runs: the generated "
                '"Dependabot Updates" workflow was not found, its runs could not be read, an '
                "answer was not what it must be, or no scheduled run completed in the window, "
                "at all or for one configured ecosystem and directory. The job's error says which."
            )
        body = (
            f"{cause} Until it can, a failed Dependabot update run is not reported. "
            f"Run: {context.run_url}"
        )
        issue = Create(DEPENDABOT_CANNOT, body)
        return [file_or_comment(issue, context.open_issues, context.run_url)]
    keys, at = context.dependabot_keys, context.dependabot_at
    if context.dependabot != "success" or keys is None or at is None:
        return []
    comment = f"Dependabot's own update runs were checked in {context.run_url}."
    actions = close_matching(re.compile(re.escape(DEPENDABOT_CANNOT)), context.open_issues,
                             comment, at)  # fmt: skip
    for (ecosystem, directory), run_id in keys.failed:
        title = DEPENDABOT_FAILED.format(ecosystem=ecosystem, directory=directory)
        if not any(issue.title == title for issue in context.open_issues):
            body = (
                dependabot_quiet_body(ecosystem, directory)
                if run_id == NO_RUN
                else dependabot_failed_body(ecosystem, directory, run_id, context.run_url)
            )
            actions.append(Create(title, body))
    for ecosystem, directory in keys.passed:
        title = DEPENDABOT_FAILED.format(ecosystem=ecosystem, directory=directory)
        comment = (
            f"A scheduled Dependabot run of {ecosystem} in {directory} passed; the canary read "
            f"it in {context.run_url}. Closing."
        )
        actions += close_matching(re.compile(re.escape(title)), context.open_issues, comment, at)
    return actions


def dependabot_failed_body(ecosystem: str, directory: str, run_id: str, run_url: str) -> str:
    """The failed run is linked by the report's own run URL with that run's id in its place."""
    failed_run = f"{run_url.partition('/actions/runs/')[0]}/actions/runs/{run_id}"
    return (
        f"The latest scheduled Dependabot run for {ecosystem} in {directory} failed: {failed_run}. "
        "Nothing else reports a failed Dependabot run, so updates there may have stopped. Read "
        "that run's log, then fix the cause. This issue closes by itself when a later scheduled "
        f"run of {ecosystem} in {directory} passes; if it is closed by hand before that, it is "
        "filed again by the next canary run. It is not commented on again."
    )


def dependabot_quiet_body(ecosystem: str, directory: str) -> str:
    """For a key with no run to link. The days are `dependabot_runs.WINDOW`; a test holds them."""
    return (
        f"No scheduled Dependabot run for {ecosystem} in {directory} completed in the last 21 "
        "days, so updates there may have stopped. Nothing else reports this. Look at the "
        "repository's Dependabot page and at the block for it in .github/dependabot.yml. This "
        f"issue closes by itself when a later scheduled run of {ecosystem} in {directory} passes; "
        "if it is closed by hand before that, it is filed again by the next canary run. It is not "
        "commented on again."
    )


def dependabot_entries(
    value: str, pattern: re.Pattern[str], argument: str
) -> list[re.Match[str]] | None:
    """The entries of one output, separated by single spaces, each fully matching the pattern,
    at most `DEPENDABOT_MAX_ENTRIES` of them and none for the same key twice; otherwise an
    `::error::` and None."""
    if not value:
        return []
    parts = value.split(" ")
    found = [match for part in parts if (match := pattern.fullmatch(part)) is not None]
    keys = {(match["ecosystem"], match["directory"]) for match in found}
    if len(found) != len(parts) or len(parts) > DEPENDABOT_MAX_ENTRIES or len(keys) != len(found):
        print(f"::error::{argument} is malformed, so nothing is planned for its job: {value!r}",
              file=sys.stderr)  # fmt: skip
        return None
    return found


def dependabot_keys(failed: str, passed: str) -> DependabotKeys | None:
    """The Dependabot job's `failed` and `passed` outputs, checked again: the shapes the script
    writes, no key in both. Anything else is an `::error::` and None, so this plan files nothing
    and the job fails. Read only when the job succeeded: otherwise they mean nothing."""
    failed_entries = dependabot_entries(failed, DEPENDABOT_FAILED_ENTRY, "--dependabot-failed")
    passed_entries = dependabot_entries(passed, DEPENDABOT_PASSED_ENTRY, "--dependabot-passed")
    if failed_entries is None or passed_entries is None:
        return None
    failed_keys = tuple(((m["ecosystem"], m["directory"]), m["run"]) for m in failed_entries)
    passed_keys = tuple((m["ecosystem"], m["directory"]) for m in passed_entries)
    both = sorted({key for key, _ in failed_keys} & set(passed_keys))
    if both:
        named = ", ".join(f"{ecosystem}:{directory}" for ecosystem, directory in both)
        print(f"::error::--dependabot-failed and --dependabot-passed both name {named}, so "
              "nothing is planned for its job", file=sys.stderr)  # fmt: skip
        return None
    return DependabotKeys(failed_keys, passed_keys)


def plan_leg(result: LegResult, context: Context) -> list[Action]:
    if not context.is_current(result):
        if context.carried_prerelease(result) and result.outcome != "passed":
            return refile_carried(result, context)
        # An earlier pass may close only when the lane is green: then every leg's latest
        # attempt passed. An earlier failure of a released leg is stale and plans nothing.
        if result.outcome != "passed" or context.job_results[result.lane] != "success":
            return []
    elif result.outcome != "passed":
        issue = leg_issue(result, context.run_url)
        return [file_or_comment(issue, context.open_issues, context.run_url)]
    pattern = owned_by(*result.leg)
    return [
        Close(issue.number, close_comment(result, match, context.run_url))
        for issue in sorted(context.open_issues, key=lambda issue: issue.number)
        if (match := pattern.fullmatch(issue.title)) and issue.updated < result.recorded
    ]


def refile_carried(result: LegResult, context: Context) -> list[Action]:
    """A pre-release leg's earlier failure, carried by a re-run: its issue, once, when none is open.

    The leg failed no job, so nothing re-ran it, and the first attempt's `gh issue create` may have
    failed. Only an open issue with exactly this title counts, and it is never commented on: the
    first attempt already spoke for this failure. A re-run of an old run can file the issue again
    after a newer run's pass closed it; the next sweep closes it, and the other error would be
    silence."""
    issue = leg_issue(result, context.run_url)
    if any(candidate.title == issue.title for candidate in context.open_issues):
        return []
    return [issue]


def close_comment(result: LegResult, title: re.Match[str], run_url: str) -> str:
    """Recovered when the leg retested what the title names; superseded when it did not.

    The title names a Better Auth version only for a tag (an `unresolved` one names none) and a
    wheel version only on a wheel conformance failure. Either differing from what the leg ran
    means the titled combination was not retested: it closes all the same, because the leg
    follows its tag and only this library's latest release is supported, but the comment says
    which instead of claiming a pass.
    """
    lane = LANE_NAMES[result.lane]
    titled_auth = title.group("resolved") or ""
    titled_wheel = title.groupdict().get("wheel") or ""
    tested = f"better-auth {result.harness_version or '(unread)'}"
    if result.lane == "wheel":
        tested += f", wheel {result.wheel_version or 'unknown'}"
    auth_differs = titled_auth not in {"", UNRESOLVED, result.harness_version}
    wheel_differs = bool(titled_wheel) and titled_wheel != result.wheel_version
    if not (auth_differs or wheel_differs):
        return f"The {lane} leg against {result.target} passed in {run_url} ({tested}); closing."
    titled = f"better-auth {titled_auth or result.matrix_version}"
    if titled_wheel:
        titled += f", wheel {titled_wheel}"
    reasons: list[str] = []
    if auth_differs:
        resolved = result.harness_version or UNREAD
        reasons.append(f"the leg follows better-auth@{result.matrix_version}, which now "
                       f"resolves to {resolved}")  # fmt: skip
    if wheel_differs:
        reasons.append("only the latest release of this library is supported")
    return (
        f"Superseded, not recovered: the {lane} leg against better-auth@{result.matrix_version} "
        f"passed in {run_url} running {tested}, but the combination this issue names "
        f"({titled}) was not retested. Closing because {' and '.join(reasons)}."
    )


def missing_legs(lane: str, results: Sequence[LegResult], context: Context) -> list[str]:
    """Expected versions this lane has no covering result for, in matrix order."""
    covered = {r.matrix_version for r in results if r.lane == lane and context.covers(r)}
    return [version for version in context.expected if version not in covered]


def newest_covering(
    lane: str, results: Sequence[LegResult], context: Context
) -> dt.datetime | None:
    """When the lane's newest covering result was recorded: the evidence a green lane closes on.

    After "Re-run failed jobs" a re-run leg's fresh pass is newer than the issue the first attempt
    filed, so it closes; a report re-run alone carries only old results, so it closes nothing
    newer than them. None when the lane has no covering result. One fresh result stands for the
    whole lane, so a re-run of one failed leg of an old run can close an issue a newer run filed
    about another leg; the next run with that gap files it again."""
    return max((r.recorded for r in results if r.lane == lane and context.covers(r)), default=None)


def carried_legs(lane: str, results: Sequence[LegResult], context: Context) -> list[str]:
    """Expected versions this lane covers only with a pass from an earlier attempt.

    On "Re-run all jobs" such a leg may have died before recording in this attempt; on "Re-run
    failed jobs" it simply was not re-run. Only each job's start time tells the two apart, and
    the reporter is not given that (it would need `actions: read` and a binding from job names
    to legs), so this only feeds a warning when the lane failed, never an issue.
    """
    carried = {
        r.matrix_version
        for r in results
        if r.lane == lane and r.outcome == "passed" and not context.is_current(r)
    }
    return [version for version in context.expected if version in carried]


def coverage_gaps(results: Sequence[LegResult], context: Context) -> dict[str, list[str]]:
    """Green lanes that still miss a leg: uploads tolerate a missing file, so `success` alone
    does not prove every leg spoke. Each one fails the report job, as a rejection does."""
    gaps = {
        lane: missing_legs(lane, results, context)
        for lane in LANES
        if context.job_results[lane] == "success"
    }
    return {lane: missing for lane, missing in gaps.items() if missing}


def plan_coverage(lane: str, results: Sequence[LegResult], context: Context) -> list[Action]:
    """A lane with a gap names every expected leg with no usable result; full coverage closes.

    Checked per leg, so another leg's recorded failure never hides a missing one. A green lane
    closes the issue only when every expected leg is covered and the issue was last updated before
    the newest covering result (`newest_covering`); a green lane with a gap keeps it open and says
    so. A cancelled or skipped lane says nothing.
    """
    job = context.job_results[lane]
    if job not in {"success", "failure"}:
        return []
    title = unrecorded_title(lane)
    missing = missing_legs(lane, results, context)
    named = ", ".join(f"better-auth@{version}" for version in missing)
    if job == "success" and not missing:
        comment = f"Every {LANE_NAMES[lane]} leg recorded its result in {context.run_url}."
        newest = newest_covering(lane, results, context)
        if newest is None:
            return []
        return close_matching(re.compile(re.escape(title)), context.open_issues, comment, newest)
    if job == "success":
        body = (
            f"The {LANE_NAMES[lane]} lane reported success, yet these legs left no usable "
            f"result: {named}. Until each records one, the lane proves nothing about them. "
            f"Run: {context.run_url}"
        )
    elif missing:
        body = (
            f"These {LANE_NAMES[lane]} legs left no usable result: {named}. A leg lands here "
            "when it failed before recording, its result was rejected by the reporter, or it "
            f"only has a stale result from an earlier attempt; read the run. Run: {context.run_url}"
        )
    elif not any(
        r.lane == lane
        and r.outcome != "passed"
        and (context.is_current(r) or context.carried_prerelease(r))
        for r in results
    ):
        body = (
            f"The {LANE_NAMES[lane]} lane failed, yet every leg recorded a pass, so the reporter "
            f"cannot say which leg failed or why; read the run. Run: {context.run_url}"
        )
    else:
        return []
    return [file_or_comment(Create(title, body), context.open_issues, context.run_url)]


def run_gh(argv: Sequence[str]) -> tuple[int, str]:
    """One `gh` call as an argument list: no shell ever sees a title or a body. Its complaint is
    printed on one line behind a prefix, so none of it can pass for a workflow command."""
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
        print(f"::warning::gh {argv[:2]} could not run: {type(exc).__name__}", file=sys.stderr)
        return 1, ""
    if finished.returncode != 0 and finished.stderr:
        print(f"gh: {' '.join(finished.stderr.split())[-STDERR_TAIL:]}", file=sys.stderr)
    return finished.returncode, finished.stdout


def list_open_issues(gh: GhRunner) -> list[OpenIssue]:
    argv = ["issue", "list", "--state", "open", "--label", LABEL, "--limit", ISSUE_LIMIT]
    code, output = gh([*argv, "--json", "number,title,updatedAt"])
    if code != 0:
        fail("cannot list the open canary issues; acting on nothing rather than guessing")
    try:
        listed: object = json.loads(output)
    except ValueError:
        fail("gh issue list did not return JSON")
    if not isinstance(listed, list):
        fail("gh issue list did not return a JSON list")
    issues: list[OpenIssue] = []
    for entry in listed:  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(entry, dict):
            fail("gh issue list returned a non-object entry")
        number: object = entry.get("number")  # pyright: ignore[reportUnknownMemberType]
        title: object = entry.get("title")  # pyright: ignore[reportUnknownMemberType]
        updated: object = entry.get("updatedAt")  # pyright: ignore[reportUnknownMemberType]
        if not (isinstance(number, int) and isinstance(title, str) and isinstance(updated, str)):
            fail("gh issue list returned an entry without a number, a title and an updatedAt")
        try:
            issues.append(OpenIssue(number, title, parse_timestamp(updated)))
        except Rejected as exc:
            fail(f"gh issue list returned issue #{number} with {exc}")
    return issues


def execute(actions: Iterable[Action], gh: GhRunner) -> int:
    """Attempt every action; return how many failed so the job goes red without stopping."""
    failures = 0
    labelled = False
    for action in actions:
        if isinstance(action, Create):
            if not labelled:
                # Fails harmlessly when the label already exists.
                gh(["label", "create", LABEL, "--color", LABEL_COLOR, "--description",
                    LABEL_DESCRIPTION])  # fmt: skip
                labelled = True
            argv = ["issue", "create", "--title", action.title, "--label", LABEL,
                    "--body", action.body]  # fmt: skip
            done = f"filed: {action.title}"
        elif isinstance(action, Comment):
            argv = ["issue", "comment", str(action.number), "--body", action.body]
            done = f"commented on #{action.number}"
        else:
            argv = ["issue", "close", str(action.number), "--comment", action.comment]
            done = f"closed #{action.number}"
        code, _ = gh(argv)
        if code != 0:
            failures += 1
            print(f"::error::gh failed: {done}", file=sys.stderr)
        else:
            report_line(done)
    return failures


def record(args: argparse.Namespace, clock: Clock) -> int:
    step: str = args.conformance_outcome
    if step == "cancelled":
        print("the conformance step was cancelled; recording nothing")
        return 0
    if step not in STEP_VERDICTS:
        fail(f"unknown conformance step outcome {step!r}")
    try:
        result = LegResult(
            lane=args.lane,
            matrix_version=args.matrix_version,
            harness_version=args.harness_version,
            wheel_version=args.wheel_version,
            outcome=STEP_VERDICTS[step],
            attempt=args.run_attempt,
            recorded_at=clock().astimezone(dt.timezone.utc).strftime(TIMESTAMP_FORMAT),
        )
    except Rejected as exc:
        fail(str(exc))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(asdict(result), sort_keys=True), encoding="utf-8")
    report_line(f"{LANE_NAMES[result.lane]} leg against {result.target}: {result.outcome}")
    return 0


def expected_versions(value: str) -> tuple[str, ...]:
    """The matrix both lanes sweep, as the one JSON list canary.yml passes."""
    try:
        listed: object = json.loads(value)
    except ValueError:
        fail(f"--expected-versions is not JSON: {value!r}")
    if not isinstance(listed, list) or not listed:
        fail("--expected-versions must be a non-empty JSON list")
    versions: list[str] = []
    for entry in listed:  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(entry, str) or not (is_tag(entry) or VERSION.fullmatch(entry)):
            fail(f"--expected-versions holds an implausible entry: {entry!r}")
        if entry in versions:
            fail(f"--expected-versions lists {entry} twice")
        versions.append(entry)
    return tuple(versions)


def run_attempt(value: str) -> int:
    if not ATTEMPT.fullmatch(value):
        fail(f"--run-attempt is not a positive integer: {value!r}")
    return int(value)


def job_result(value: str, what: str) -> str:
    if value not in JOB_RESULTS:
        fail(f"{what} is not a job result: {value!r}")
    return value


def answer_time(value: str, argument: str, result: str, now: dt.datetime) -> dt.datetime | None:
    """When a job that succeeded answered, from its `at` output; None for any other job, whose
    value is never read, and, with one `::error::` line, for a success whose value is missing,
    not a UTC time to the second, or ahead of this report's clock by more than a leg's may be."""
    if result != "success":
        return None
    try:
        answered = parse_timestamp(value)
    except Rejected:
        why = "missing" if not value else "not a time like 2026-01-31T23:59:59Z"
    else:
        if answered <= now + CLOCK_SKEW:
            return answered
        why = "ahead of this report's clock"
    print(f"::error::{argument} is {why}, so nothing is planned for its job: {value!r}",
          file=sys.stderr)  # fmt: skip
    return None


def report(args: argparse.Namespace, gh: GhRunner, clock: Clock) -> int:
    now = clock()
    run_url: str = args.run_url
    if not RUN_URL.fullmatch(run_url):
        fail(f"implausible run URL {run_url!r}")
    upstream_watch = job_result(args.upstream_watch, "--upstream-watch")
    job_results = {
        "head": job_result(args.head_job, "--head-job"),
        "wheel": job_result(args.wheel_job, "--wheel-job"),
    }
    expected = expected_versions(args.expected_versions)
    attempt = run_attempt(args.run_attempt)
    required_wheel = required_wheel_version(args.expect_wheel_version)
    upstream_files = job_result(args.upstream_files, "--upstream-files")
    changed = files_changed(args.upstream_files_changed)
    watch_at = answer_time(args.upstream_watch_at, "--upstream-watch-at", upstream_watch, now)
    files_at = answer_time(args.upstream_files_at, "--upstream-files-at", upstream_files, now)
    dependabot = job_result(args.dependabot_runs, "--dependabot-runs")
    dependabot_at = answer_time(args.dependabot_at, "--dependabot-at", dependabot, now)
    answer = (
        dependabot_keys(args.dependabot_failed, args.dependabot_passed)
        if dependabot == "success"
        else DependabotKeys()
    )
    unusable = (
        (upstream_watch == "success" and watch_at is None)
        or (upstream_files == "success" and files_at is None)
        or (dependabot == "success" and (dependabot_at is None or answer is None))
    )
    loaded = admissible(load_results(Path(args.results_dir)), expected, attempt, now)
    for result in loaded.results:
        report_line(f"{LANE_NAMES[result.lane]} leg against {result.target}: {result.outcome}")
    if (
        upstream_watch not in {"success", "failure", "cancelled"}
        and upstream_files == "skipped"
        and dependabot == "skipped"
        and not loaded.results
        and not loaded.rejected
        and all(value not in {"success", "failure"} for value in job_results.values())
    ):
        report_line(
            "no leg ran, the watch did not decide, the upstream files were not compared and "
            "Dependabot's runs were not checked; nothing to report"
        )
        return 0 if changed is not None else 1
    context = Context(
        run_url=run_url,
        open_issues=tuple(list_open_issues(gh)),
        upstream_watch=upstream_watch,
        job_results=job_results,
        expected=expected,
        attempt=attempt,
        required_wheel=required_wheel,
        upstream_files=upstream_files,
        files_changed=changed,
        watch_at=watch_at,
        files_at=files_at,
        dependabot=dependabot,
        dependabot_keys=answer,
        dependabot_at=dependabot_at,
    )
    actions = plan(loaded.results, context)
    failures = execute(actions, gh)
    gaps = coverage_gaps(loaded.results, context)
    for lane, missing in gaps.items():
        named = ", ".join(missing)
        print(f"::error::the {lane} lane reported success but left no result for {named}",
              file=sys.stderr)  # fmt: skip
    warn_carried(loaded.results, context)
    mixed = refuse_mixed_wheels(loaded.results, expected)
    stale = refuse_stale_wheels(loaded.results, context)
    refused = changed is None or unusable
    return 1 if failures or loaded.rejected or gaps or mixed or stale or refused else 0


def required_wheel_version(value: str) -> str:
    """The dispatch's `wheel-version` input: empty (no requirement) or a plausible version."""
    if value and not WHEEL_VERSION.fullmatch(value):
        fail(f"--expect-wheel-version is not a plausible wheel version: {value!r}")
    return value


def refuse_stale_wheels(results: Sequence[LegResult], context: Context) -> bool:
    """One `::error::` naming every published-wheel leg that installed another wheel than the
    run requires. Such a leg plans nothing (a stale index right after a publish is not a fault
    of the harness, and its issue would be noise at release time) but still counts as recorded.
    The required version reaches only this line, never an issue."""
    stale = [
        result
        for version in context.expected
        for result in results
        if result.leg == ("wheel", version) and stale_wheel(result, context.required_wheel)
    ]
    if not stale:
        return False
    legs = ", ".join(f"better-auth@{r.matrix_version} found {r.wheel_version}" for r in stale)
    print(f"::error::this run requires wheel {context.required_wheel}, but these published-wheel "
          f"legs installed another and filed nothing: {legs}", file=sys.stderr)  # fmt: skip
    return True


def refuse_mixed_wheels(results: Sequence[LegResult], expected: Sequence[str]) -> bool:
    """An `::error::` when this run's published-wheel legs installed more than one wheel.

    One run is one claim about the published wheel; legs that tested different wheels (a stale
    index right after a publish, or a re-run after a newer publish) make that claim about none
    of them. It fails the job and changes no issue: each leg's own issue already names its
    wheel."""
    installed = wheel_versions(results, expected)
    if len(installed) < 2:
        return False
    named = "; ".join(
        f"{wheel} ({', '.join(f'better-auth@{version}' for version in legs)})"
        for wheel, legs in sorted(installed.items())
    )
    print(f"::error::the published-wheel legs of this run did not all test the same wheel: "
          f"{named}", file=sys.stderr)  # fmt: skip
    return True


def warn_carried(results: Sequence[LegResult], context: Context) -> None:
    """One warning per failed lane whose legs are covered only by an earlier attempt's pass, for
    the person who started the re-run. It changes no issue and no exit code."""
    for lane in LANES:
        if context.job_results[lane] != "failure":
            continue
        carried = carried_legs(lane, results, context)
        if not carried:
            continue
        named = ", ".join(f"better-auth@{version}" for version in carried)
        print(
            f"::warning::the {lane} lane failed and {named} has only an earlier attempt's pass; "
            "if it was re-run in this attempt, it failed before recording",
            file=sys.stderr,
        )


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    leg = commands.add_parser("record", help="write one leg's verdict")
    # Validated by LegResult rather than `choices`, so every refusal exits 1 the same way.
    leg.add_argument("--lane", required=True, help=f"one of {list(LANES)}")
    leg.add_argument("--matrix-version", required=True)
    leg.add_argument("--harness-version", default="")
    leg.add_argument("--wheel-version", default="")
    leg.add_argument("--conformance-outcome", required=True, help="steps.<id>.outcome")
    leg.add_argument("--run-attempt", required=True, help="GITHUB_RUN_ATTEMPT")
    leg.add_argument("--out", required=True)
    summary = commands.add_parser("report", help="file, comment on, or close issues")
    summary.add_argument("--results-dir", required=True)
    summary.add_argument("--run-url", required=True)
    summary.add_argument("--upstream-watch", required=True, help="needs.upstream-check.result")
    summary.add_argument("--head-job", required=True, help="needs.conformance.result")
    summary.add_argument("--wheel-job", required=True, help="needs.published-wheel.result")
    summary.add_argument(
        "--expected-versions", required=True, help="the matrix both lanes sweep, as a JSON list"
    )
    summary.add_argument("--run-attempt", required=True, help="GITHUB_RUN_ATTEMPT")
    summary.add_argument(
        "--expect-wheel-version", default="", help="the dispatch's wheel-version input, or empty"
    )
    summary.add_argument("--upstream-files", required=True, help="needs.upstream-files.result")
    summary.add_argument(
        "--upstream-files-changed",
        required=True,
        help="needs.upstream-files.outputs.changed: `tag=version` entries, or empty",
    )
    # Optional: a job that did not succeed has none, and a succeeded one without it is refused.
    summary.add_argument(
        "--upstream-watch-at", default="", help="needs.upstream-check.outputs.at, or empty"
    )
    summary.add_argument(
        "--upstream-files-at", default="", help="needs.upstream-files.outputs.at, or empty"
    )
    summary.add_argument("--dependabot-runs", required=True, help="needs.dependabot-runs.result")
    summary.add_argument(
        "--dependabot-failed",
        default="",
        help="needs.dependabot-runs.outputs.failed: `ecosystem:directory=run_id` entries "
        "(`none` for a key with no run), or empty",
    )
    summary.add_argument(
        "--dependabot-passed",
        default="",
        help="needs.dependabot-runs.outputs.passed: `ecosystem:directory` entries, or empty",
    )
    summary.add_argument(
        "--dependabot-at", default="", help="needs.dependabot-runs.outputs.at, or empty"
    )
    return parser.parse_args(argv)


def main(
    argv: Sequence[str] | None = None, gh: GhRunner | None = None, clock: Clock | None = None
) -> int:
    args = parse(argv)
    now = utc_now if clock is None else clock
    if args.command == "record":
        return record(args, now)
    return report(args, run_gh if gh is None else gh, now)


if __name__ == "__main__":
    raise SystemExit(main())
