"""What a canary leg records, and reading it back without trusting it.

Each matrix leg writes one small JSON file (`canary_report.py record`); the report job reads
every leg's file back here. The files were written by jobs that ran npm-installed upstream code
and pytest, so they are untrusted: every field is validated before it can reach an issue title,
and a file counts only for the leg whose artifact directory holds it. A refused file raises
`Rejected`, or is counted and reported as an `::error::` by `load_results` and `admissible`,
never anything else. Standard library only: the report job never installs the project.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from canary_tags import is_tag

RESULT_FILE = "canary-result.json"
ARTIFACT_PREFIX = "canary-result-"
MAX_RESULT_BYTES = 4096
LANES = ("head", "wheel")
VERDICTS = ("passed", "conformance-failed", "could-not-run")
VERSION = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(?:-[0-9A-Za-z.]{1,32})?")
"""Python's digit shorthand matches the digits of every script, so every digit class here is
`[0-9]`, and no script under `.github/scripts/` uses the shorthand."""
WHEEL_VERSION = re.compile(r"[0-9][0-9A-Za-z.+!-]{0,63}")
ATTEMPT = re.compile(r"[1-9][0-9]{0,5}")
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
CLOCK_SKEW = dt.timedelta(seconds=60)
"""How far a leg's clock may run ahead of the report job's before its result is refused."""
UNRESOLVED = "unresolved"
NO_RUN = "none"
"""In the Dependabot job's `failed`, where the run id goes, for a key with no run to name."""


class Rejected(ValueError):
    """A value that must not reach an issue; `record` exits on it, `report` skips the file."""


def parse_timestamp(value: str) -> dt.datetime:
    """`YYYY-MM-DDTHH:MM:SSZ` and nothing else: UTC, whole seconds, a real calendar date."""
    if not TIMESTAMP.fullmatch(value):
        raise Rejected(f"implausible timestamp {value!r}")
    try:
        parsed = dt.datetime.strptime(value, TIMESTAMP_FORMAT)
    except ValueError as exc:
        raise Rejected(f"implausible timestamp {value!r}") from exc
    return parsed.replace(tzinfo=dt.timezone.utc)


@dataclass(frozen=True)
class LegResult:
    lane: str
    matrix_version: str
    harness_version: str
    wheel_version: str
    outcome: str
    attempt: str
    recorded_at: str

    def __post_init__(self) -> None:
        # Everything here ends up in an issue title, a comment, or the step summary.
        if self.lane not in LANES:
            raise Rejected(f"unknown lane {self.lane!r}")
        if not is_tag(self.matrix_version) and not VERSION.fullmatch(self.matrix_version):
            raise Rejected(f"implausible matrix version {self.matrix_version!r}")
        if self.harness_version and not VERSION.fullmatch(self.harness_version):
            raise Rejected(f"implausible harness version {self.harness_version!r}")
        if self.wheel_version and not WHEEL_VERSION.fullmatch(self.wheel_version):
            raise Rejected(f"implausible wheel version {self.wheel_version!r}")
        if self.outcome not in VERDICTS:
            raise Rejected(f"unknown verdict {self.outcome!r}")
        if not ATTEMPT.fullmatch(self.attempt):
            raise Rejected(f"implausible run attempt {self.attempt!r}")
        parse_timestamp(self.recorded_at)

    @property
    def recorded(self) -> dt.datetime:
        return parse_timestamp(self.recorded_at)

    @property
    def leg(self) -> tuple[str, str]:
        return self.lane, self.matrix_version

    @property
    def target(self) -> str:
        target = f"better-auth@{self.matrix_version}"
        if is_tag(self.matrix_version):
            target += f" ({self.harness_version or UNRESOLVED})"
        return target

    @property
    def ran(self) -> str:
        return f"its harness servers ran better-auth {self.harness_version or '(unread)'}"


def artifact_name(lane: str, matrix_version: str) -> str:
    """The artifact name canary.yml gives a leg; the leg's own code cannot choose it."""
    return f"{ARTIFACT_PREFIX}{lane}-{matrix_version}"


@dataclass(frozen=True)
class Loaded:
    results: tuple[LegResult, ...]
    rejected: int


def load_results(directory: Path) -> Loaded:
    """Every leg's file, each bound to the artifact directory the workflow named for its leg.

    A file is accepted only at `<directory>/canary-result-<lane>-<version>/canary-result.json`
    and only if it names that same lane and version: a leg that ran compromised upstream code
    may speak for itself, never for another leg. download-artifact writes a lone pattern match
    flat, with no artifact name to bind it to, so that layout is refused too.

    A refused file is reported as an `::error::` and skipped, so its leg simply has no result;
    it never stops the valid legs or the upstream watch from being acted on.
    """
    if not directory.is_dir():
        return Loaded((), 0)
    results: list[LegResult] = []
    rejected = 0
    for path in sorted(directory.rglob(RESULT_FILE)):
        try:
            results.append(bound_result(directory, path))
        except Rejected as exc:
            rejected += 1
            print(f"::error::rejected {path}: {exc}", file=sys.stderr)
    return Loaded(tuple(results), rejected)


def bound_result(directory: Path, path: Path) -> LegResult:
    result = read_result(path)
    if path.parent.parent != directory or path.parent.name != artifact_name(*result.leg):
        raise Rejected(
            f"it names the {result.lane} leg against {result.matrix_version} but is not in "
            f"that leg's artifact directory {artifact_name(*result.leg)!r}"
        )
    return result


def read_result(path: Path) -> LegResult:
    """One leg's file, or Rejected: nothing a hostile file holds may escape as another error."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_RESULT_BYTES + 1)
    except OSError as exc:  # a directory named like the file, a vanished or unreadable path
        raise Rejected(f"it cannot be read: {type(exc).__name__}") from exc
    if len(raw) > MAX_RESULT_BYTES:
        raise Rejected(f"it is larger than {MAX_RESULT_BYTES} bytes")
    try:
        document: object = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:  # UnicodeDecodeError is a ValueError
        # Nested arrays well inside the size cap exhaust the decoder's recursion on CPython
        # 3.10 and 3.11.
        raise Rejected("it is not decodable JSON") from exc
    if not isinstance(document, dict):
        raise Rejected("it is not a JSON object")
    fields = {str(k): v for k, v in document.items()}  # pyright: ignore[reportUnknownVariableType]
    expected = set(LegResult.__dataclass_fields__)
    if set(fields) != expected or not all(isinstance(v, str) for v in fields.values()):
        raise Rejected(f"it does not hold exactly the string fields {sorted(expected)}")
    return LegResult(**{key: str(value) for key, value in fields.items()})


def admissible(loaded: Loaded, expected: Sequence[str], attempt: int, now: dt.datetime) -> Loaded:
    """Drop, as rejected, results no expected leg of this run attempt could have written."""
    kept: list[LegResult] = []
    rejected = loaded.rejected
    for result in loaded.results:
        if result.matrix_version not in expected:
            why = "the matrix does not list that version"
        elif int(result.attempt) > attempt:
            why = f"it claims attempt {result.attempt}, after this report's attempt {attempt}"
        elif result.recorded > now + CLOCK_SKEW:
            why = f"it claims to be recorded at {result.recorded_at}, in the future"
        else:
            kept.append(result)
            continue
        rejected += 1
        print(
            f"::error::rejected the {result.lane} result for better-auth@"
            f"{result.matrix_version}: {why}",
            file=sys.stderr,
        )
    return Loaded(tuple(kept), rejected)


def wheel_versions(results: Sequence[LegResult], expected: Sequence[str]) -> dict[str, list[str]]:
    """Each wheel version the published-wheel legs installed, with its legs in matrix order.

    A leg that recorded no wheel version installed nothing to compare, and HEAD legs install
    the checkout, so neither appears. An earlier attempt's result counts like a current one:
    it is still a wheel this run tested."""
    installed: dict[str, list[str]] = {}
    for version in expected:
        for result in results:
            if result.leg == ("wheel", version) and result.wheel_version:
                installed.setdefault(result.wheel_version, []).append(version)
    return installed


def stale_wheel(result: LegResult, required: str) -> bool:
    """A published-wheel leg that recorded a wheel other than the one this run requires.

    No requirement (an empty one, as on every schedule) makes nothing stale, and a leg that
    recorded no wheel version installed nothing to judge."""
    return (
        bool(required)
        and result.lane == "wheel"
        and bool(result.wheel_version)
        and result.wheel_version != required
    )
