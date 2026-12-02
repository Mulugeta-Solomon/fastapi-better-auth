"""The canary's daily upstream watch: did better-auth publish, on any tag the canary sweeps?

`.github/scripts/upstream_release_watch.py` gates the daily sweep. It reads npm's packument and
says "run" when the version any dist-tag in `canary_tags` points at was published inside its
window. The window is anchored to the cron tick, not to when GitHub got round to starting the
run: it opens one day before the most recent tick (less an hour of slack) and ends now. So a
run that starts late looks back further, and consecutive runs cover every instant between them
as long as each tick's run starts within a day of it. A fixed 26-hour window did not: of 91
consecutive daily runs since the cron was added, 6 started more than 26 hours apart (the widest
28.28 hours), and a release just after the earlier run would have been lost.

The registry is served here by a fake `Opener` handed to `main`, with a body trimmed from the
real packument of 2026-11-30, so the fetch, the parse and every refusal run for real. How the read
itself is limited is held in `test_upstream_release_watch_read.py`.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import pathlib
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any, NamedTuple, Protocol, cast

import pytest

from tests.script_loader import load_script_module

UTC = dt.timezone.utc
CANARY = pathlib.Path(__file__).resolve().parents[1] / ".github" / "workflows" / "canary.yml"
SCHEDULE = "37 18 * * *"
REGISTRY_2026_11_30: dict[str, Any] = {
    "dist-tags": {
        "alpha": "0.0.2-alpha.3",
        "next": "0.8.7-beta.5",
        "release-1.4": "1.4.22",
        "rc": "1.7.0-rc.6",
        "release-1.6": "1.6.35",
        "beta": "1.8.0-beta.12",
        "latest": "1.7.29",
    },
    "time": {
        "created": "2024-04-22T14:47:41.851Z",
        "modified": "2026-11-28T18:14:24.245Z",
        "0.0.2-alpha.3": "2024-05-21T00:36:02.934Z",
        "0.8.7-beta.5": "2024-11-19T09:01:44.112Z",
        "1.4.22": "2026-03-16T20:25:32.560Z",
        "1.7.0-rc.6": "2026-08-14T18:20:13.942Z",
        "1.6.35": "2026-11-19T11:01:35.550Z",
        "1.8.0-beta.12": "2026-11-28T18:14:23.944Z",
        "1.7.29": "2026-11-28T16:30:57.817Z",
    },
}
"""`npm view better-auth dist-tags time --json` on 2026-11-30, trimmed to the tagged versions."""


BEFORE_THE_WINDOW = "2026-11-20T18:39:53.036Z"
"""When beta.11 was published: before every window these tests open, so beta stays quiet."""


def utc(text: str) -> dt.datetime:
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


class Opener:
    """Stands in for urllib's opener: each `open` takes the next outcome."""

    def __init__(self, outcomes: Sequence[bytes | BaseException]) -> None:
        self.outcomes = list(outcomes)

    def open(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return io.BytesIO(outcome)


class Watch(Protocol):
    def main(
        self,
        argv: Sequence[str] | None = None,
        clock: Callable[[], dt.datetime] | None = None,
        opener: Any = None,
    ) -> int: ...

    def window_start(self, now: dt.datetime, hour: int, minute: int) -> dt.datetime: ...


class Workflow(NamedTuple):
    output: pathlib.Path
    summary: pathlib.Path

    def outputs(self) -> dict[str, str]:
        lines = self.output.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines)


@pytest.fixture(scope="module")
def watch() -> Watch:
    load_script_module("upstream_files")  # imported by the watch's `main`, by bare name
    return cast(Watch, load_script_module("upstream_release_watch"))


@pytest.fixture
def workflow(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Workflow:
    output, summary = tmp_path / "output", tmp_path / "summary"
    output.touch()
    summary.touch()
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    return Workflow(output, summary)


def serve(document: object) -> Opener:
    return Opener([json.dumps(document).encode("utf-8")])


def published(**versions: str) -> dict[str, Any]:
    """The 2026-11-30 registry with some tagged versions' publish times moved."""
    times = {**REGISTRY_2026_11_30["time"], **versions}
    return {**REGISTRY_2026_11_30, "time": times}


def run(watch: Watch, opener: Opener, now: str, schedule: str = SCHEDULE) -> int:
    argv = ["--schedule", schedule, "--attempts", "1", "--timeout", "5"]
    return watch.main(argv, clock=lambda: utc(now), opener=opener)


# --- every tag the canary sweeps ---------------------------------------------------------------


def test_a_beta_release_inside_the_window_triggers_a_sweep(
    watch: Watch, workflow: Workflow
) -> None:
    """The real 2026-11-29 tick, run 6.1 hours late: beta.12 (2026-11-28 18:14) is inside the
    window that opens at the 2026-11-28 tick less an hour; `latest` (16:30) is not."""
    registry = serve(REGISTRY_2026_11_30)

    assert run(watch, registry, "2026-11-30T00:43:26Z") == 0

    outputs = workflow.outputs()
    assert outputs["should-run"] == "true"
    assert outputs["released"] == "beta=1.8.0-beta.12"
    summary = workflow.summary.read_text(encoding="utf-8")
    assert "better-auth@beta" in summary
    assert "better-auth@release-1.6" in summary


def test_a_release_1_6_release_inside_the_window_triggers_a_sweep(
    watch: Watch, workflow: Workflow
) -> None:
    registry = serve(
        published(**{"1.6.35": "2026-11-29T20:00:00Z", "1.8.0-beta.12": BEFORE_THE_WINDOW}),
    )

    assert run(watch, registry, "2026-11-30T00:43:26Z") == 0

    assert workflow.outputs()["should-run"] == "true"
    assert workflow.outputs()["released"] == "release-1.6=1.6.35"


def test_releases_older_than_the_window_do_not_trigger_a_sweep(
    watch: Watch, workflow: Workflow
) -> None:
    """The window for the 2026-11-29 tick opens at 2026-11-28 17:37; 17:36 is a minute early."""
    registry = serve(published(**{"1.8.0-beta.12": "2026-11-28T17:36:00Z"}))

    assert run(watch, registry, "2026-11-30T00:43:26Z") == 0

    assert workflow.outputs()["should-run"] == "false"
    assert workflow.outputs()["released"] == ""


def test_the_watch_reads_every_tag_in_the_canary_set_and_no_other(
    watch: Watch, workflow: Workflow
) -> None:
    """`rc`, `alpha` and `release-1.4` are tags the canary does not sweep: a release there is
    not a reason to sweep."""
    quiet = {"1.8.0-beta.12": BEFORE_THE_WINDOW}
    registry = serve(published(**quiet, **{"1.7.0-rc.6": "2026-11-29T20:00:00Z"}))

    assert run(watch, registry, "2026-11-30T00:43:26Z") == 0

    assert workflow.outputs()["should-run"] == "false"
    summary = workflow.summary.read_text(encoding="utf-8")
    tags: Mapping[str, str] = load_script_module("canary_tags").DIST_TAGS
    for tag in tags:
        assert f"better-auth@{tag} " in summary, tag
    assert "better-auth@rc" not in summary


# --- a late start cannot lose a release --------------------------------------------------------


def test_a_late_start_still_sees_a_release_just_after_the_previous_run(
    watch: Watch, workflow: Workflow
) -> None:
    """Runs 45085072900 (2026-11-22 23:46:52) and 45323708409 (2026-11-24 04:03:31) started
    28.28 hours apart. A release four minutes after the first was outside the old 26-hour
    window of the second; the anchored window opens at 2026-11-22 17:37."""
    registry = serve(
        published(**{"1.7.29": "2026-11-22T23:50:00Z", "1.8.0-beta.12": BEFORE_THE_WINDOW}),
    )

    assert run(watch, registry, "2026-11-24T04:03:31Z") == 0

    assert workflow.outputs()["should-run"] == "true"
    assert workflow.outputs()["released"] == "latest=1.7.29"


@pytest.mark.parametrize(
    ("previous", "current"),
    [
        ("2026-11-22T23:46:52Z", "2026-11-24T04:03:31Z"),
        ("2026-11-08T22:26:36Z", "2026-11-10T01:45:05Z"),
        ("2026-11-15T23:08:20Z", "2026-11-17T02:03:11Z"),
        ("2026-11-01T22:22:18Z", "2026-11-03T01:12:35Z"),
        ("2026-10-11T22:25:18Z", "2026-10-13T00:56:54Z"),
        ("2026-10-04T21:53:15Z", "2026-10-06T00:17:46Z"),
    ],
)
def test_the_six_widest_real_gaps_are_covered(watch: Watch, previous: str, current: str) -> None:
    """The six consecutive daily runs over 26 hours apart since 2026-08-30: each run's window
    opens before the previous run started, so nothing published between them is lost."""
    assert watch.window_start(utc(current), 18, 37) <= utc(previous)


def test_any_two_runs_each_within_a_day_of_its_tick_leave_no_gap(watch: Watch) -> None:
    """The property, on a grid: a run for one tick and a run for the next, each starting from
    on time to 23 hours 59 minutes late. History: 2.07 to 9.44 hours late, 92 of 92 ticks."""
    tick = dt.datetime(2026, 11, 1, 18, 37, tzinfo=UTC)
    lateness = [dt.timedelta(minutes=minutes) for minutes in range(0, 24 * 60, 37)]
    lateness.append(dt.timedelta(hours=23, minutes=59))

    for early in lateness:
        for late in lateness:
            previous = tick + early
            current = tick + dt.timedelta(days=1) + late
            assert watch.window_start(current, 18, 37) <= previous, (early, late)


def test_the_window_opens_an_hour_before_the_tick_before_the_latest(watch: Watch) -> None:
    now = utc("2026-11-30T00:43:26Z")

    assert watch.window_start(now, 18, 37) == utc("2026-11-28T17:37:00Z")
    on_the_tick = utc("2026-11-29T18:37:00Z")
    assert watch.window_start(on_the_tick, 18, 37) == utc("2026-11-28T17:37:00Z")


# --- refusals ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "schedule", ["", "0 6 * * 1", "*/5 * * * *", "37 24 * * *", "60 18 * * *", "37 18 * *"]
)
def test_a_schedule_that_is_not_one_daily_tick_is_refused(
    watch: Watch, workflow: Workflow, schedule: str
) -> None:
    registry = serve(REGISTRY_2026_11_30)

    with pytest.raises(SystemExit) as exited:
        run(watch, registry, "2026-11-30T00:43:26Z", schedule=schedule)

    assert exited.value.code == 1
    assert workflow.output.read_text(encoding="utf-8") == ""


def without_tag(tag: str) -> dict[str, Any]:
    tags = {
        name: version for name, version in REGISTRY_2026_11_30["dist-tags"].items() if name != tag
    }
    return {**REGISTRY_2026_11_30, "dist-tags": tags}


def without_time(version: str) -> dict[str, Any]:
    times = {name: when for name, when in REGISTRY_2026_11_30["time"].items() if name != version}
    return {**REGISTRY_2026_11_30, "time": times}


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"time": REGISTRY_2026_11_30["time"]},
        without_tag("beta"),
        without_tag("release-1.6"),
        without_time("1.8.0-beta.12"),
        published(**{"1.6.35": "yesterday"}),
        published(**{"1.6.35": "2026-11-29T20:00:00"}),
        {
            **REGISTRY_2026_11_30,
            "dist-tags": {**REGISTRY_2026_11_30["dist-tags"], "beta": "1.8.0\nshould-run=true"},
        },
    ],
    ids=[
        "not-an-object",
        "no-dist-tags",
        "beta-tag-removed",
        "release-1.6-tag-removed",
        "no-publish-time",
        "unparseable-time",
        "time-without-zone",
        "version-forges-an-output",
    ],
)
def test_a_registry_answer_it_cannot_read_fails_loudly(
    watch: Watch, workflow: Workflow, document: object
) -> None:
    """A failed watch widens the sweep (the workflow's gates fail open) and files an issue; a
    watch that guessed "nothing new" would narrow it silently."""
    registry = serve(document)

    with pytest.raises(SystemExit) as exited:
        run(watch, registry, "2026-11-30T00:43:26Z")

    assert exited.value.code == 1
    assert "should-run" not in workflow.output.read_text(encoding="utf-8")


def test_a_registry_that_does_not_answer_json_fails_loudly(
    watch: Watch, workflow: Workflow
) -> None:
    registry = Opener([b"<html>rate limited</html>"])

    with pytest.raises(SystemExit) as exited:
        run(watch, registry, "2026-11-30T00:43:26Z")

    assert exited.value.code == 1
    assert workflow.output.read_text(encoding="utf-8") == ""


def test_an_unreachable_registry_fails_loudly(watch: Watch, workflow: Workflow) -> None:
    registry = Opener([urllib.error.URLError("unreachable")])

    with pytest.raises(SystemExit) as exited:
        run(watch, registry, "2026-11-30T00:43:26Z")

    assert exited.value.code == 1
    assert workflow.output.read_text(encoding="utf-8") == ""


# --- the workflow side -------------------------------------------------------------------------


def test_the_watch_is_given_the_cron_that_started_its_run() -> None:
    """`github.event.schedule` is the cron expression that started the run, not a date: the
    watch derives the tick from it and the run's start time, so the window is anchored to the
    same cron the `if` gate names, with no second copy to drift."""
    text = CANARY.read_text(encoding="utf-8")
    step = text[text.index("id: watch") :].split("\n\n", 1)[0]

    assert "WATCH_SCHEDULE: ${{ github.event.schedule }}" in step
    assert '--schedule "$WATCH_SCHEDULE"' in step
    assert "--window-hours" not in text


def test_an_implausible_tag_version_with_a_publish_time_is_refused(
    watch: Watch, workflow: Workflow
) -> None:
    """The registry vouches for the version with a timestamp inside the window, so only the
    plausibility check stands between it and the step outputs and the summary."""
    forged = "1.8.0 <b>run</b>"
    document = {
        **REGISTRY_2026_11_30,
        "dist-tags": {**REGISTRY_2026_11_30["dist-tags"], "beta": forged},
        "time": {**REGISTRY_2026_11_30["time"], forged: "2026-11-29T20:00:00Z"},
    }
    registry = serve(document)

    with pytest.raises(SystemExit) as exited:
        run(watch, registry, "2026-11-30T00:43:26Z")

    assert exited.value.code == 1
    assert workflow.output.read_text(encoding="utf-8") == ""
    assert "<b>" not in workflow.summary.read_text(encoding="utf-8")


def test_a_run_more_than_a_day_late_can_leave_a_gap(watch: Watch) -> None:
    """A pin of the limit, not a guarantee: a run that starts more than a day after its tick
    takes the next tick as its own, so its window opens after a run that started on time, and a
    release between the two is left to the weekly sweep."""
    previous = dt.datetime(2026, 11, 1, 18, 37, tzinfo=UTC)
    current = previous + dt.timedelta(days=1, hours=25)

    assert watch.window_start(current, 18, 37) > previous
