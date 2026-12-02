"""Report whether better-auth published, on any dist-tag the canary sweeps, since the last tick.

Reads the npm registry only: the answer is derived from the publish timestamps the registry
serves, so no state has to survive between runs. Every tag in `canary_tags.DIST_TAGS` is read;
the sweep runs when the version any of them points at was published inside the window.

The window is anchored to the daily cron tick, not to when the run started. GitHub starts
scheduled runs late (2 to 9.5 hours after the tick, in the 92 daily runs from 2026-08-30 to
2026-11-29), so a fixed lookback lost releases whenever two runs started further apart than it
reached (6 of those 91 gaps were over 26 hours). The window opens one day before the most
recent tick, less an hour of slack, and ends now. So each run covers from before the previous
tick to its own start, and two consecutive runs leave no gap as long as each starts within a day
of its tick. A tick with no run at all is not covered; the weekly sweep is the backstop for that.
Nor is a tag moved to a version that was published before the window (a promotion with no new
publish, such as `latest` pointed at an older release): the watch reads publish times, not when
a tag moved, so that is not seen until the weekly sweep.

Any query that cannot be answered exits non-zero, because a watch that fails quietly reads as
"upstream is stable" forever. A watch that answers writes one more output, `at`, last: when it
answered (UTC).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
import time
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Any, NoReturn, cast

from canary_results import TIMESTAMP_FORMAT
from canary_tags import DIST_TAGS

if TYPE_CHECKING:
    from upstream_files import Opener

VERSION = re.compile(r"^[0-9A-Za-z._+-]{1,64}$")
DAILY = re.compile(r"(?P<minute>[0-9]{1,2}) (?P<hour>[0-9]{1,2}) \* \* \*")
DAY = dt.timedelta(days=1)
SLACK = dt.timedelta(hours=1)
"""Before the previous tick: the registry's clock against the runner's, and a publish the
registry had not yet served to the previous run."""
Clock = Callable[[], dt.datetime]
Sleep = Callable[[float], None]


def fail(message: str) -> NoReturn:
    print(f"::error::{message}", file=sys.stderr)
    raise SystemExit(1)


def emit_output(name: str, value: str) -> None:
    """One `name=value` line, or none. A newline here forges arbitrary step outputs."""
    for part, what in ((name, "name"), (value, "value")):
        if "\n" in part or "\r" in part:
            fail(f"refusing to write a step output whose {what} spans lines: {part!r}")
    destination = os.environ.get("GITHUB_OUTPUT")
    if not destination:
        return
    with open(destination, "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def emit_answer_time(clock: Clock) -> None:
    """The `at` output: when the answer was reached, in UTC to the second. The report job closes
    an issue on this job's success only when the issue is older than that, so a re-run that hands
    it an old success cannot close what a newer run filed. It is written last, after the answer,
    and only by a script that succeeded."""
    emit_output("at", clock().astimezone(dt.timezone.utc).strftime(TIMESTAMP_FORMAT))


def report(line: str) -> None:
    print(line)
    destination = os.environ.get("GITHUB_STEP_SUMMARY")
    if not destination:
        return
    with open(destination, "a", encoding="utf-8") as handle:
        handle.write(f"{line}\n")


def fetch_packument(
    timeout: float, attempts: int, opener: Opener | None, sleep: Sleep
) -> dict[str, Any]:
    """The better-auth packument, read by the file check's own layer: https on the registry only,
    no redirect followed, a cap on the size, an HTTP error closed, a generic client name."""
    # `upstream_files` imports `VERSION`, `emit_output` and `fail` from this module, so imported at
    # the top each would wait for the other to finish loading.
    import upstream_files
    from upstream_watch_list import ROOT_PACKAGE

    def fetch(url: str, cap: int) -> bytes:
        return upstream_files.fetch_bytes(
            url, cap, opener=opener, sleep=sleep, timeout=timeout, attempts=attempts
        )

    return cast("dict[str, Any]", upstream_files.Registry(fetch).document(ROOT_PACKAGE))


def parse_timestamp(raw: str) -> dt.datetime:
    text = f"{raw[:-1]}+00:00" if raw.endswith("Z") else raw
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        fail(f"registry publish timestamp {raw!r} is not an ISO-8601 datetime")
    if parsed.tzinfo is None:
        fail(f"registry publish timestamp {raw!r} carries no timezone")
    return parsed.astimezone(dt.timezone.utc)


def tagged_release(document: dict[str, Any], tag: str) -> tuple[str, dt.datetime]:
    """The version one dist-tag points at, and when the registry says it was published."""
    tags = document.get("dist-tags")
    if not isinstance(tags, dict):
        fail("registry document carries no dist-tags object")
    version = cast("dict[str, object]", tags).get(tag)
    if not isinstance(version, str) or not version:
        fail(f"registry dist-tags carries no {tag} version")
    # Everything downstream - annotations, the summary, step outputs - embeds this string.
    if not VERSION.fullmatch(version):
        fail(f"registry dist-tags.{tag} is not a plausible version: {version!r}")
    times = document.get("time")
    if not isinstance(times, dict):
        fail("registry document carries no time map")
    published = cast("dict[str, object]", times).get(version)
    if not isinstance(published, str) or not published:
        fail(f"registry time map carries no publish timestamp for {version}")
    return version, parse_timestamp(published)


def daily_tick(schedule: str) -> tuple[int, int]:
    """(hour, minute) of a `M H * * *` cron, the only shape the daily watch runs on."""
    match = DAILY.fullmatch(schedule)
    if match is None:
        fail(f"--schedule is not a once-a-day cron (M H * * *): {schedule!r}")
    hour, minute = int(match["hour"]), int(match["minute"])
    if hour > 23 or minute > 59:
        fail(f"--schedule names no time of day: {schedule!r}")
    return hour, minute


def window_start(now: dt.datetime, hour: int, minute: int) -> dt.datetime:
    """One day before the most recent tick at or before `now`, less the slack."""
    tick = now.astimezone(dt.timezone.utc).replace(
        hour=hour, minute=minute, second=0, microsecond=0
    )
    if tick > now:
        tick -= DAY
    return tick - DAY - SLACK


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--schedule",
        required=True,
        help="the cron that started this run (github.event.schedule), e.g. '37 18 * * *'",
    )
    parser.add_argument("--timeout", type=float, default=30.0, help="per-attempt seconds")
    parser.add_argument("--attempts", type=int, default=3, help="registry read attempts")
    args = parser.parse_args(argv)
    if args.attempts < 1:
        fail(f"--attempts must be at least 1, got {args.attempts}")
    return args


def main(
    argv: Sequence[str] | None = None,
    clock: Clock | None = None,
    opener: Opener | None = None,
    sleep: Sleep = time.sleep,
) -> int:
    args = parse(argv)
    hour, minute = daily_tick(args.schedule)
    clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
    now = clock()
    opens = window_start(now, hour, minute)
    document = fetch_packument(args.timeout, args.attempts, opener, sleep)
    releases = {tag: tagged_release(document, tag) for tag in DIST_TAGS}

    report(f"window: published after {opens.isoformat()} (tick {hour:02d}:{minute:02d} UTC)")
    released: list[str] = []
    for tag, (version, published) in releases.items():
        inside = published > opens
        report(
            f"better-auth@{tag} = {version}, published {published.isoformat()} "
            f"({'inside' if inside else 'before'} the window)"
        )
        if inside:
            released.append(f"{tag}={version}")
    report("-> run the conformance lanes" if released else "-> nothing to do")
    emit_output("should-run", "true" if released else "false")
    emit_output("released", " ".join(released))
    emit_answer_time(clock)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
