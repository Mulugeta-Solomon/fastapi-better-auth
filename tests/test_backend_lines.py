"""The backend lines the live job runs on, held as text: no line can vanish or run on the wrong images.

A backend line is a Postgres major and a Redis major.minor. The default line lives in
`harness/docker-compose.yml`; each other line is an override in `harness/backends/<line>/`.
Every guard here fails when the thing it guards is broken, and each is also driven against a
planted tree or planted text, so a green result means clean rather than blind:

- every compose file under `harness/` pins every image as `tag@sha256:digest`;
- a held line's directory names its tags, the base file holds the default constant, and
  `newest` is no older than the default (a Dependabot bump there stays green);
- `test.yml` runs exactly one leg per line, each handing Compose its own line's files;
- the required check `e2e conformance + combined coverage` is a gate that fails unless every
  leg and the `e2e-floors` job passed, and every other required check name is still a job;
- the `e2e-floors` job runs the live tests once on the default line with the declared floors
  installed (`uv lock --resolution lowest-direct`, then `uv sync --frozen`, never `--locked`),
  and checks its backend line like a leg does.

`test_backend_lines_dependabot.py` holds Dependabot to the same lines.
"""

from __future__ import annotations

import pathlib
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Protocol, cast

import pytest

from tests.script_loader import load_script_module
from tests.test_ci_guardrails import jobs, run_blocks, steps

Edit = Callable[[str], str]
"""A planted edit of a file's text."""
ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = ROOT / "harness"
TEST = ROOT / ".github" / "workflows" / "test.yml"
DIGEST = "0" * 64
PINNED_IMAGE = re.compile(r"[\w.-]+:[\w.-]+@sha256:[0-9a-f]{64}")
FEWEST_LINES = 3
"""The default, the held older line and the newest line: fewer means a line was lost."""
MATRIX_JOB = "e2e"
GATE_NAME = "e2e conformance + combined coverage"
REQUIRED_CHECKS = (
    "unit (py3.10)",
    "unit (py3.11)",
    "unit (py3.12)",
    "unit (py3.13)",
    "unit (py3.14)",
    "pyright strict (py3.13)",
    "unit (macos-latest, py3.13)",
    "unit (windows-latest, py3.13)",
    "unit (declared floors, py3.10)",
    GATE_NAME,
)
"""The names the ruleset on `main` requires, exactly. The ruleset will not change with this file."""


class LineLike(Protocol):
    postgres: int
    redis: tuple[int, int]

    @property
    def name(self) -> str: ...


class TagLike(Protocol):
    major: int
    minor: int


class Script(Protocol):
    DEFAULT_LINE: LineLike
    NEWEST: str
    BASE_FILE: str
    COMPOSE_PATH_SEPARATOR: str

    def static_problems(self, root: pathlib.Path) -> list[str]: ...

    def discover_lines(self, root: pathlib.Path) -> dict[str, tuple[str, ...]]: ...

    def effective_tags(self, root: pathlib.Path, files: Sequence[str]) -> Mapping[str, TagLike]: ...

    def main(
        self,
        argv: Sequence[str] | None = None,
        *,
        root: pathlib.Path = ...,
        environ: Mapping[str, str] | None = None,
        ask_postgres: Callable[[], str] | None = None,
        ask_redis: Callable[[], str] | None = None,
    ) -> int: ...


@pytest.fixture(scope="module")
def script() -> Script:
    return cast(Script, load_script_module("harness_backend_versions"))


# --- planted trees ------------------------------------------------------------------------------


def override(postgres: str, redis: str) -> str:
    return (
        "services:\n"
        f"  postgres:\n    image: postgres:{postgres}-alpine@sha256:{DIGEST}\n"
        f"  redis:\n    image: redis:{redis}-alpine@sha256:{DIGEST}\n"
    )


def plant(
    root: pathlib.Path,
    base: tuple[str, str] = ("18.7", "8.10"),
    backends: Mapping[str, tuple[str, str]] | None = None,
) -> pathlib.Path:
    """A tree like the repository's: the base file, one override per backend line, and MySQL's."""
    lines = {"postgres-17-redis-7.4": ("17.12", "7.4"), "newest": ("19.0", "8.12")}
    harness = root / "harness"
    harness.mkdir(parents=True)
    base_text = override(*base) + "  auth:\n    build:\n      context: ./auth-server\n"
    (harness / "docker-compose.yml").write_text(base_text, encoding="utf-8")
    for name, (postgres, redis) in (lines if backends is None else backends).items():
        directory = harness / "backends" / name
        directory.mkdir(parents=True)
        (directory / "docker-compose.yml").write_text(override(postgres, redis), encoding="utf-8")
    (harness / "mysql").mkdir()
    mysql = f"services:\n  mysql:\n    image: mysql:8.4.13@sha256:{DIGEST}\n"
    (harness / "mysql" / "docker-compose.yml").write_text(mysql, encoding="utf-8")
    return root


# --- digests ------------------------------------------------------------------------------------


def compose_files(harness: pathlib.Path) -> list[pathlib.Path]:
    return sorted({*harness.rglob("docker-compose*.yml"), *harness.rglob("docker-compose*.yaml")})


def unpinned_images(harness: pathlib.Path) -> list[str]:
    """Every `image:` under `harness/` that is not `tag@sha256:digest`, with its file."""
    found: list[str] = []
    for path in compose_files(harness):
        for image in re.findall(
            r"^\s+image:\s*(\S+)", path.read_text(encoding="utf-8"), re.MULTILINE
        ):
            if not PINNED_IMAGE.fullmatch(image):
                found.append(f"{path.relative_to(harness).as_posix()}: {image}")
    return found


def test_every_compose_file_under_harness_pins_every_image_by_digest(script: Script) -> None:
    files = compose_files(HARNESS)
    lines = script.discover_lines(ROOT)

    assert len(lines) >= FEWEST_LINES, f"found only the lines {sorted(lines)}"
    assert len(files) >= len(lines), f"{len(files)} compose files for {len(lines)} lines"
    assert unpinned_images(HARNESS) == []


@pytest.mark.parametrize(
    "image",
    ["postgres:18.7-alpine", "postgres@sha256:" + DIGEST, "postgres:18.7-alpine@sha256:abc"],
    ids=["no-digest", "no-tag", "short-digest"],
)
def test_the_digest_walk_finds_an_unpinned_image_in_a_nested_file(
    tmp_path: pathlib.Path, image: str
) -> None:
    root = plant(tmp_path)
    nested = root / "harness" / "backends" / "newest" / "docker-compose.yml"
    nested.write_text(
        nested.read_text(encoding="utf-8").replace(f"postgres:19.0-alpine@sha256:{DIGEST}", image),
        encoding="utf-8",
    )

    assert unpinned_images(root / "harness") == [f"backends/newest/docker-compose.yml: {image}"]


# --- the lines themselves -----------------------------------------------------------------------


def test_the_repository_lines_hold(script: Script) -> None:
    assert script.static_problems(ROOT) == []
    assert set(script.discover_lines(ROOT)) == {
        script.DEFAULT_LINE.name,
        "postgres-17-redis-7.4",
        script.NEWEST,
    }


def test_the_repository_files_pass_the_leg_check_on_the_servers_their_tags_name(
    script: Script, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runtime check itself, on the real files, each line on servers that run what its tags
    pin. The answers are read from the files, so a bump Dependabot may make stays green here."""
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    lines = script.discover_lines(ROOT)

    assert len(lines) >= FEWEST_LINES
    for name, files in lines.items():
        tags = script.effective_tags(ROOT, files)
        postgres = f"{tags['postgres'].major}.{tags['postgres'].minor}"
        redis = f"redis_version:{tags['redis'].major}.{tags['redis'].minor}.3\r\n"
        code = script.main(
            ["--line", name],
            root=ROOT,
            environ={"COMPOSE_FILE": script.COMPOSE_PATH_SEPARATOR.join(files)},
            ask_postgres=lambda postgres=postgres: postgres,
            ask_redis=lambda redis=redis: redis,
        )
        assert code == 0, name


def test_a_planted_tree_like_the_repository_holds(script: Script, tmp_path: pathlib.Path) -> None:
    assert script.static_problems(plant(tmp_path)) == []


@pytest.mark.parametrize(
    ("base", "backends"),
    [
        (("18.8", "8.10"), None),
        (("18.7", "8.10"), {"postgres-17-redis-7.4": ("17.13", "7.4"), "newest": ("19.0", "8.12")}),
        (("18.7", "8.10"), {"postgres-17-redis-7.4": ("17.12", "7.4"), "newest": ("20.1", "8.14")}),
        (("18.7", "8.10"), {"postgres-17-redis-7.4": ("17.12", "7.4"), "newest": ("18.7", "8.10")}),
    ],
    ids=["default-patch", "held-patch", "newest-bumped", "newest-equal-to-default"],
)
def test_a_bump_dependabot_may_make_stays_green(
    script: Script,
    tmp_path: pathlib.Path,
    base: tuple[str, str],
    backends: dict[str, tuple[str, str]] | None,
) -> None:
    assert script.static_problems(plant(tmp_path, base, backends)) == []


@pytest.mark.parametrize(
    ("base", "backends", "named"),
    [
        (("19.0", "8.10"), None, "harness/docker-compose.yml"),
        (("18.7", "8.12"), None, "harness/docker-compose.yml"),
        (
            ("18.7", "8.10"),
            {"postgres-17-redis-7.4": ("18.7", "7.4"), "newest": ("19.0", "8.12")},
            "postgres-17-redis-7.4",
        ),
        (
            ("18.7", "8.10"),
            {"postgres-17-redis-7.4": ("17.12", "8.10"), "newest": ("19.0", "8.12")},
            "postgres-17-redis-7.4",
        ),
        (
            ("18.7", "8.10"),
            {"postgres-17-redis-7.4": ("17.12", "7.4"), "newest": ("17.12", "8.12")},
            "newest",
        ),
        (
            ("18.7", "8.10"),
            {"postgres-17-redis-7.4": ("17.12", "7.4"), "newest": ("19.0", "8.8")},
            "newest",
        ),
        (("18.7", "8.10"), {"postgres-17-redis-7.4": ("17.12", "7.4")}, "newest"),
        (
            ("18.7", "8.10"),
            {"postgres-18-redis-8.10": ("18.7", "8.10"), "newest": ("19.0", "8.12")},
            "postgres-18-redis-8.10",
        ),
        (
            ("18.7", "8.10"),
            {"legacy": ("17.12", "7.4"), "newest": ("19.0", "8.12")},
            "legacy",
        ),
    ],
    ids=[
        "default-moved-major",
        "default-moved-redis-minor",
        "held-collapsed-onto-default-postgres",
        "held-redis-left-its-line",
        "newest-postgres-older",
        "newest-redis-older",
        "newest-missing",
        "default-repeated-as-a-held-line",
        "unnamed-line",
    ],
)
def test_a_line_that_moved_or_vanished_is_named(
    script: Script,
    tmp_path: pathlib.Path,
    base: tuple[str, str],
    backends: dict[str, tuple[str, str]] | None,
    named: str,
) -> None:
    problems = script.static_problems(plant(tmp_path, base, backends))

    assert len(problems) == 1, problems
    assert named in problems[0]


@pytest.mark.parametrize(
    "extra",
    [
        "  auth:\n    image: node:24-alpine@sha256:" + DIGEST + "\n",
        '    ports:\n      - "127.0.0.1:15432:5432"\n',
        "    environment:\n      POSTGRES_PASSWORD: other\n",
    ],
    ids=["another-service", "ports", "environment"],
)
def test_an_override_that_changes_more_than_the_images_is_named(
    script: Script, tmp_path: pathlib.Path, extra: str
) -> None:
    root = plant(tmp_path)
    held = root / "harness" / "backends" / "postgres-17-redis-7.4" / "docker-compose.yml"
    held.write_text(held.read_text(encoding="utf-8") + extra, encoding="utf-8")

    problems = script.static_problems(root)

    assert problems, "an override that changes more than its images passed"
    assert all("postgres-17-redis-7.4" in problem for problem in problems)


# --- the matrix in test.yml ---------------------------------------------------------------------


LEG = re.compile(
    r"^          - line: (?P<line>\S+)\n            compose-file: (?P<files>\S+)$", re.MULTILINE
)


def legs(job: str) -> dict[str, str]:
    """Each matrix leg's line and the `COMPOSE_FILE` it hands Compose."""
    found = LEG.findall(job)
    names = [name for name, _ in found]
    assert len(names) == len(set(names)), f"a line has two legs: {names}"
    return dict(found)


def leg_problems(script: Script, job: str, root: pathlib.Path) -> list[str]:
    """Every line without a leg, leg without a line, and leg handed another line's files."""
    lines = script.discover_lines(root)
    found = legs(job)
    problems = [f"line {name} has no leg" for name in lines if name not in found]
    problems += [f"leg {name} has no line" for name in found if name not in lines]
    problems += [
        f"leg {name} hands Compose {files}"
        for name, files in found.items()
        if name in lines and files != script.COMPOSE_PATH_SEPARATOR.join(lines[name])
    ]
    return problems


def e2e_job() -> str:
    return jobs(TEST)[MATRIX_JOB]


def test_the_matrix_runs_exactly_one_leg_per_line_on_its_own_files(script: Script) -> None:
    job = e2e_job()

    assert len(legs(job)) >= FEWEST_LINES
    assert leg_problems(script, job, ROOT) == []


MATRIX_EDITS: list[tuple[Edit, list[str]]] = [
    (
        lambda job: job.replace("          - line: newest\n", "          - line: newer\n"),
        ["line newest has no leg", "leg newer has no line"],
    ),
    (
        lambda job: re.sub(r"^          - line: newest\n.*\n", "", job, flags=re.MULTILINE),
        ["line newest has no leg"],
    ),
    (
        lambda job: job.replace(
            "harness/backends/newest/docker-compose.yml",
            "harness/backends/postgres-17-redis-7.4/docker-compose.yml",
        ),
        [
            (
                "leg newest hands Compose harness/docker-compose.yml:"
                "harness/backends/postgres-17-redis-7.4/docker-compose.yml"
            )
        ],
    ),
]


@pytest.mark.parametrize(
    ("edit", "expected"),
    MATRIX_EDITS,
    ids=["renamed", "dropped", "wrong-files"],
)
def test_a_planted_matrix_that_lost_or_crossed_a_line_is_named(
    script: Script, edit: Callable[[str], str], expected: list[str]
) -> None:
    job = e2e_job()
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    assert leg_problems(script, edited, ROOT) == expected


def test_a_line_added_without_a_leg_is_named(script: Script, tmp_path: pathlib.Path) -> None:
    backends = {
        "postgres-17-redis-7.4": ("17.12", "7.4"),
        "postgres-16-redis-7.2": ("16.9", "7.2"),
        "newest": ("19.0", "8.12"),
    }
    root = plant(tmp_path, backends=backends)

    assert leg_problems(script, e2e_job(), root) == ["line postgres-16-redis-7.2 has no leg"]


def test_every_leg_reads_its_line_and_files_from_the_matrix() -> None:
    job = e2e_job()

    assert "    strategy:\n      fail-fast: false\n" in job
    assert "    env:\n      COMPOSE_FILE: ${{ matrix.compose-file }}\n" in job
    assert "      BACKEND_LINE: ${{ matrix.line }}\n" in job


def compose_calls(job: str) -> list[str]:
    return [
        block.strip()
        for step in steps(job)
        for block in run_blocks(step)
        if "docker compose" in block
    ]


CHECK_COMMAND = 'python3 .github/scripts/harness_backend_versions.py --line "$BACKEND_LINE"'


def leg_job_problems(job: str) -> list[str]:
    """Every way a leg could pass without its backend check, its tests or its own files.

    `-f` on the command line makes Compose ignore COMPOSE_FILE, so a leg would run the base
    file's images under another line's name."""
    problems: list[str] = []
    calls = compose_calls(job)
    if len(calls) != 3:
        problems.append(f"expected up, logs and down through docker compose, found {calls}")
    for call in calls:
        if re.search(r"(?<!\S)(-f|--file)(?!\S)", call):
            problems.append(f"overrides COMPOSE_FILE: {call}")
        if "--profile redis --profile strict --profile throttled --profile postures" not in call:
            problems.append(f"leaves out a posture: {call}")
    if "continue-on-error" in job:
        problems.append("the job or a step may fail without failing the leg")
    found = step_conditions(job)
    if found != LEG_CONDITIONS:
        problems.append(f"step conditions are {found}, expected {LEG_CONDITIONS}")
    blocks = [[block.strip() for block in run_blocks(step)] for step in steps(job)]
    shell = [block for step in blocks for block in step]
    for block in shell:
        if re.search(r"\|\||(?<![\w-])(?:true|exit 0)(?![\w-])|;", block):
            problems.append(f"a run block can succeed whatever it ran: {block!r}")
    started = first_step(blocks, lambda block: block.endswith(START_SUFFIX))
    checked = first_step(blocks, lambda block: block == CHECK_COMMAND)
    tested = first_step(blocks, lambda block: "pytest" in block)
    if shell.count(CHECK_COMMAND) != 1 or not 0 <= started < checked < tested:
        problems.append("does not check its backend line between the start and the first test")
    return problems


START_SUFFIX = "--profile postures up --build -d --wait"


def first_step(blocks: Sequence[Sequence[str]], wanted: Callable[[str], bool]) -> int:
    """The index of the first step with a run block `wanted` accepts, or -1."""
    return next((i for i, step in enumerate(blocks) if any(wanted(b) for b in step)), -1)


LEG_CONDITIONS = [("Harness logs", "failure()"), ("Teardown", "always()")]
"""The only step-level `if:` a leg may carry: every other step runs, and none can be turned off."""


def step_conditions(job: str) -> list[tuple[str, str]]:
    """Each step that carries a step-level `if:`, by its name, with the condition."""
    found: list[tuple[str, str]] = []
    for step in steps(job):
        name = re.match(r"      - name: (.*)$", step.splitlines()[0])
        for condition in re.findall(r"^        if: (.*)$", step, re.MULTILINE):
            found.append((name.group(1) if name else step.splitlines()[0].strip(), condition))
    return found


def test_each_leg_checks_its_backend_line_after_the_harness_starts_and_before_any_test() -> None:
    assert leg_job_problems(e2e_job()) == []


def insert_after(anchor: str, added: str) -> Edit:
    """A planted edit that puts `added` right after the first `anchor`."""
    return lambda text: text.replace(anchor, anchor + added, 1)


CHECK_STEP = "      - name: Check the backend line\n"
CONFORMANCE_STEP = "      - name: Conformance lane (gate on combined unit + e2e coverage)\n"
LEG_EDITS: list[Edit] = [
    lambda job: job.replace(CHECK_COMMAND, f"{CHECK_COMMAND} || true"),
    lambda job: job.replace(f"run: {CHECK_COMMAND}", f"run: true\n        # {CHECK_COMMAND}"),
    insert_after(CHECK_STEP, "        if: false\n"),
    insert_after(CHECK_STEP, "        continue-on-error: true\n"),
    insert_after(CONFORMANCE_STEP, "        continue-on-error: true\n"),
    insert_after(CONFORMANCE_STEP, "        if: false\n"),
    insert_after("    timeout-minutes: 25\n", "    continue-on-error: true\n"),
    lambda job: job.replace("--cov-fail-under=80", "--cov-fail-under=80 || true"),
    lambda job: job.replace(
        "compose --profile redis", "compose -f harness/docker-compose.yml --profile redis", 1
    ),
]


@pytest.mark.parametrize(
    "edit",
    LEG_EDITS,
    ids=[
        "check-or-true",
        "check-commented-out",
        "check-if-false",
        "check-may-fail",
        "conformance-may-fail",
        "conformance-if-false",
        "job-may-fail",
        "conformance-or-true",
        "up-with-f",
    ],
)
def test_a_planted_leg_that_could_pass_without_its_check_or_tests_is_named(edit: Edit) -> None:
    job = e2e_job()
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    assert leg_job_problems(edited) != []


# --- the live tests at the declared floors ------------------------------------------------------


FLOORS_JOB = "e2e-floors"
FLOORS_LOCK = "uv lock --resolution lowest-direct"
FLOORS_SYNC = "uv sync --frozen"
FLOORS_TEST_STEP = "      - name: Conformance lane (declared floors, no coverage gate)\n"
LOCK_STEP = (
    "      - name: Resolve every direct dependency to its declared floor\n"
    f"        run: {FLOORS_LOCK}\n"
)
SYNC_STEP = f"      - name: Sync (dev group)\n        run: {FLOORS_SYNC}\n"
LIVE_MARKER = re.compile(r"(?<!\S)-m e2e(?!\S)")


def floors_job(path: pathlib.Path = TEST) -> str:
    found = jobs(path).get(FLOORS_JOB)
    assert found is not None, f"{path.name} has no job {FLOORS_JOB!r}"
    return found


def floors_line_problems(script: Script, job: str) -> list[str]:
    """Every way the job could run on another line, or as a leg of the matrix."""
    default = script.DEFAULT_LINE.name
    files = script.COMPOSE_PATH_SEPARATOR.join(script.discover_lines(ROOT)[default])
    problems: list[str] = []
    name = re.search(r"^    name: (.*)$", job, re.MULTILINE)
    if name is None or name.group(1).strip() != f"e2e (declared floors, {default})":
        problems.append(f"its name is not 'e2e (declared floors, {default})'")
    if f"    env:\n      COMPOSE_FILE: {files}\n      BACKEND_LINE: {default}\n" not in job:
        problems.append(f"does not run on the default line {default} with {files}")
    if "strategy:" in job or "matrix." in job:
        problems.append("is a matrix leg, not a job of its own")
    if re.search(r"^    if: ", job, re.MULTILINE):
        problems.append("has a job-level if: a skipped job is not a floors run")
    return problems


def floors_install_problems(job: str) -> list[str]:
    """Every way the job could install the lockfile's versions, or run something but the live tests."""
    blocks = [[block.strip() for block in run_blocks(step)] for step in steps(job)]
    shell = [block for step in blocks for block in step]
    problems: list[str] = []
    if shell.count(FLOORS_LOCK) != 1:
        problems.append(f"does not run {FLOORS_LOCK!r} exactly once")
    if shell.count(FLOORS_SYNC) != 1:
        problems.append(f"does not run {FLOORS_SYNC!r} exactly once")
    locked = first_step(blocks, lambda block: block == FLOORS_LOCK)
    synced = first_step(blocks, lambda block: block == FLOORS_SYNC)
    tested = first_step(blocks, lambda block: "pytest" in block)
    if not 0 <= locked < synced < tested:
        problems.append("does not lock, then sync, then test")
    problems += [
        f"installs the lockfile's versions: {block!r}"
        for block in shell
        if re.search(r"(?<![\w-])--locked(?![\w-])", block)
        or ("uv sync" in block and block != FLOORS_SYNC)
    ]
    runs = [block for block in shell if "pytest" in block]
    if len(runs) != 1:
        problems.append(f"expected one pytest run, found {runs}")
    for run in runs:
        if not run.startswith("uv run --frozen pytest"):
            problems.append(f"the pytest run may re-lock: {run!r}")
        if not LIVE_MARKER.search(run):
            problems.append(f"the pytest run does not select the live marker: {run!r}")
        if "--cov" in run:
            problems.append(f"the pytest run gates coverage: {run!r}")
    return problems


def test_the_floors_job_is_a_job_of_its_own_on_the_default_line(script: Script) -> None:
    job = floors_job()

    assert floors_line_problems(script, job) == []
    assert rendered_names(job) == [f"e2e (declared floors, {script.DEFAULT_LINE.name})"]
    assert set(rendered_names(job)).isdisjoint(REQUIRED_CHECKS)
    assert "    timeout-minutes: 25\n" in job
    assert legs(job) == {}, "the floors job is not a leg of the matrix"
    assert set(legs(e2e_job())) == set(script.discover_lines(ROOT)), "the matrix kept its legs"


FLOORS_LINE_EDITS: list[tuple[Edit, str]] = [
    (lambda job: job.replace("BACKEND_LINE: postgres-18", "BACKEND_LINE: postgres-17"), "default"),
    (
        lambda job: job.replace(
            "COMPOSE_FILE: harness/docker-compose.yml\n",
            "COMPOSE_FILE: harness/docker-compose.yml:harness/backends/newest/docker-compose.yml\n",
        ),
        "default",
    ),
    (lambda job: job.replace("(declared floors,", "(floors,"), "its name"),
    (
        insert_after("    timeout-minutes: 25\n", "    if: github.event_name == 'push'\n"),
        "job-level if",
    ),
    (
        insert_after(
            "    timeout-minutes: 25\n", "    strategy:\n      matrix:\n        line: [a]\n"
        ),
        "matrix leg",
    ),
]


@pytest.mark.parametrize(
    ("edit", "expected"),
    FLOORS_LINE_EDITS,
    ids=["other-line", "other-files", "renamed", "job-level-if", "matrix"],
)
def test_a_planted_floors_job_on_another_line_is_named(
    script: Script, edit: Edit, expected: str
) -> None:
    job = floors_job()
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    assert any(expected in problem for problem in floors_line_problems(script, edited))


def test_the_floors_job_checks_its_backend_line_like_a_leg_does() -> None:
    assert leg_job_problems(floors_job()) == []


FLOORS_LEG_EDITS: list[Edit] = [
    *(LEG_EDITS[index] for index in (0, 1, 2, 3, 6, 8)),
    insert_after(FLOORS_TEST_STEP, "        continue-on-error: true\n"),
    insert_after(FLOORS_TEST_STEP, "        if: false\n"),
    lambda job: job.replace("-q -rs\n", "-q -rs || true\n"),
]


@pytest.mark.parametrize(
    "edit",
    FLOORS_LEG_EDITS,
    ids=[
        "check-or-true",
        "check-commented-out",
        "check-if-false",
        "check-may-fail",
        "job-may-fail",
        "up-with-f",
        "tests-may-fail",
        "tests-if-false",
        "tests-or-true",
    ],
)
def test_a_planted_floors_job_that_could_pass_without_its_check_or_tests_is_named(
    edit: Edit,
) -> None:
    job = floors_job()
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    assert leg_job_problems(edited) != []


def test_the_floors_job_installs_the_declared_floors_and_runs_the_live_tests() -> None:
    assert floors_install_problems(floors_job()) == []


def swap_lock_and_sync(job: str) -> str:
    return job.replace(LOCK_STEP + SYNC_STEP, SYNC_STEP + LOCK_STEP)


FLOORS_INSTALL_EDITS: list[tuple[Edit, str]] = [
    (lambda job: job.replace(FLOORS_LOCK, "uv lock"), "exactly once"),
    (lambda job: job.replace(LOCK_STEP, ""), "exactly once"),
    (lambda job: job.replace(FLOORS_SYNC, "uv sync --locked"), "--locked"),
    (lambda job: job.replace(FLOORS_SYNC, "uv sync"), "exactly once"),
    (swap_lock_and_sync, "lock, then sync"),
    (lambda job: job.replace("uv run --frozen pytest", "uv run pytest"), "re-lock"),
    (lambda job: job.replace("uv run --frozen pytest", "uv run --locked pytest"), "--locked"),
    (lambda job: job.replace("pytest -m e2e", "pytest"), "live marker"),
    (lambda job: job.replace("pytest -m e2e", "pytest -m 'not e2e'"), "live marker"),
    (lambda job: job.replace("-q -rs\n", "-q -rs --cov-fail-under=80\n"), "gates coverage"),
    (
        insert_after("    steps:\n", "      - name: Lock\n        run: uv sync --locked\n"),
        "installs the lockfile",
    ),
]


@pytest.mark.parametrize(
    ("edit", "expected"),
    FLOORS_INSTALL_EDITS,
    ids=[
        "lock-without-floors",
        "lock-dropped",
        "sync-locked",
        "sync-unfrozen",
        "lock-after-sync",
        "test-without-frozen",
        "test-locked",
        "marker-dropped",
        "marker-inverted",
        "coverage-gate",
        "extra-locked-sync",
    ],
)
def test_a_planted_floors_job_that_installs_the_lockfile_or_skips_the_live_tests_is_named(
    edit: Edit, expected: str
) -> None:
    job = floors_job()
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    problems = floors_install_problems(edited)
    assert any(expected in problem for problem in problems), problems


FLOORS_JOB_EDITS: list[Edit] = [
    lambda text: re.sub(r"^  e2e-floors:\n", "  e2e-floor:\n", text, flags=re.MULTILINE),
    lambda text: re.sub(
        r"^  e2e-floors:\n.*?(?=^  e2e-gate:\n)", "", text, flags=re.MULTILINE | re.DOTALL
    ),
]


@pytest.mark.parametrize("rename", FLOORS_JOB_EDITS, ids=["renamed", "removed"])
def test_a_workflow_that_lost_the_floors_job_is_named(tmp_path: pathlib.Path, rename: Edit) -> None:
    text = TEST.read_text(encoding="utf-8")
    planted = tmp_path / "test.yml"
    planted.write_text(rename(text), encoding="utf-8")
    assert planted.read_text(encoding="utf-8") != text, "the planted edit did not apply"

    with pytest.raises(AssertionError, match="has no job 'e2e-floors'"):
        floors_job(planted)


FLOORS_JOBS = ("floors", FLOORS_JOB)
"""Both lanes that install the declared floors: the unit lane and the live one."""
FLOORS_CHECK_COMMAND = "uv run --frozen python .github/scripts/declared_floors.py"
FLOORS_CHECK_STEP = (
    f"      - name: Check the declared floors were installed\n        run: {FLOORS_CHECK_COMMAND}\n"
)
"""The step whole: a condition, an `env:` or a `|| true` on it changes this text."""
FLOORS_PYTHON = '"3.10"'


def floors_jobs() -> dict[str, str]:
    return {name: jobs(TEST)[name] for name in FLOORS_JOBS}


def floors_check_problems(job: str) -> list[str]:
    """Every way a floors job could run its tests on versions nobody compared with the floors."""
    blocks = [[block.strip() for block in run_blocks(step)] for step in steps(job)]
    problems: list[str] = []
    if steps(job).count(FLOORS_CHECK_STEP) != 1:
        problems.append(f"does not run {FLOORS_CHECK_COMMAND!r} as one step, word for word")
    synced = first_step(blocks, lambda block: block == FLOORS_SYNC)
    checked = first_step(blocks, lambda block: block == FLOORS_CHECK_COMMAND)
    tested = first_step(blocks, lambda block: "pytest" in block)
    if not 0 <= synced < checked < tested:
        problems.append("does not check the floors after the sync and before the tests")
    if "continue-on-error" in job:
        problems.append("the job or a step may fail without failing the lane")
    return problems


def floors_python_problems(job: str) -> list[str]:
    found = re.findall(r"^          python-version: (.*)$", job, re.MULTILINE)
    if found != [FLOORS_PYTHON]:
        return [f"python-version is {found}, expected [{FLOORS_PYTHON}]"]
    return []


@pytest.mark.parametrize("name", FLOORS_JOBS)
def test_each_floors_job_checks_what_was_installed_and_runs_on_python_3_10(name: str) -> None:
    job = floors_jobs()[name]

    assert floors_check_problems(job) == []
    assert floors_python_problems(job) == []


def drop_check(job: str) -> str:
    return job.replace(FLOORS_CHECK_STEP, "")


def check_after_the_tests(job: str) -> str:
    without = drop_check(job)
    tests = next(step for step in steps(without) if "pytest" in step)
    return without.replace(tests, tests + FLOORS_CHECK_STEP, 1)


def check_before_the_sync(job: str) -> str:
    return drop_check(job).replace(SYNC_STEP, FLOORS_CHECK_STEP + SYNC_STEP, 1)


FLOORS_CHECK_EDITS: list[tuple[Edit, str]] = [
    (drop_check, "word for word"),
    (check_after_the_tests, "after the sync and before the tests"),
    (check_before_the_sync, "after the sync and before the tests"),
    (
        lambda job: job.replace(FLOORS_CHECK_COMMAND, f"{FLOORS_CHECK_COMMAND} || true"),
        "word for word",
    ),
    (
        lambda job: job.replace(FLOORS_CHECK_COMMAND, f"true\n        # {FLOORS_CHECK_COMMAND}"),
        "word for word",
    ),
    (
        insert_after(FLOORS_CHECK_STEP, "        continue-on-error: true\n"),
        "word for word",
    ),
    (
        insert_after(
            "      - name: Check the declared floors were installed\n", "        if: false\n"
        ),
        "word for word",
    ),
    (
        insert_after(
            FLOORS_CHECK_STEP.splitlines(keepends=True)[1], "        env:\n          X: y\n"
        ),
        "word for word",
    ),
    (
        lambda job: job.replace(FLOORS_CHECK_COMMAND, "python3 .github/scripts/declared_floors.py"),
        "word for word",
    ),
    (
        lambda job: job.replace(
            "    timeout-minutes:", "    continue-on-error: true\n    timeout-minutes:", 1
        ),
        "fail without failing",
    ),
]


@pytest.mark.parametrize("name", FLOORS_JOBS)
@pytest.mark.parametrize(
    ("edit", "expected"),
    FLOORS_CHECK_EDITS,
    ids=[
        "dropped",
        "after-the-tests",
        "before-the-sync",
        "or-true",
        "commented-out",
        "step-may-fail",
        "step-if-false",
        "step-env",
        "unlocked-interpreter",
        "job-may-fail",
    ],
)
def test_a_planted_floors_job_that_skips_the_floors_check_is_named(
    name: str, edit: Edit, expected: str
) -> None:
    job = floors_jobs()[name]
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    problems = floors_check_problems(edited)
    assert any(expected in problem for problem in problems), problems


FLOORS_PYTHON_EDITS: list[Edit] = [
    lambda job: job.replace('python-version: "3.10"', 'python-version: "3.13"'),
    lambda job: job.replace('python-version: "3.10"', "python-version: 3.10"),
    lambda job: job.replace('          python-version: "3.10"\n', ""),
    lambda job: job.replace('python-version: "3.10"', "python-version: ${{ matrix.python }}"),
]


@pytest.mark.parametrize("name", FLOORS_JOBS)
@pytest.mark.parametrize(
    "edit", FLOORS_PYTHON_EDITS, ids=["python-3.13", "unquoted", "no-python", "from-a-matrix"]
)
def test_a_planted_floors_job_on_another_python_is_named(name: str, edit: Edit) -> None:
    job = floors_jobs()[name]
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    assert floors_python_problems(edited) != []


# --- the required check is a gate ---------------------------------------------------------------


def rendered_names(job: str) -> list[str]:
    """A job's check names: its `name:` with each `${{ matrix.<key> }}` filled from the matrix."""
    name = re.search(r"^    name: (.*)$", job, re.MULTILINE)
    assert name is not None
    template = name.group(1).strip()
    keys = re.findall(r"\$\{\{ matrix\.([\w-]+) \}\}", template)
    if not keys:
        return [template]
    (key,) = keys
    listed = re.search(rf"^        {key}: \[(.*)\]$", job, re.MULTILINE)
    if listed:
        values = [value.strip().strip('"') for value in listed.group(1).split(",")]
    else:
        values = re.findall(rf"^          - {key}: (\S+)$", job, re.MULTILINE)
    assert values, f"no matrix values for {key}"
    return [template.replace(f"${{{{ matrix.{key} }}}}", value) for value in values]


def test_every_required_check_name_is_still_a_job_name() -> None:
    names = [name for job in jobs(TEST).values() for name in rendered_names(job)]

    assert [check for check in REQUIRED_CHECKS if check not in names] == []
    assert names.count(GATE_NAME) == 1


def test_no_leg_of_the_matrix_carries_a_required_check_name() -> None:
    names = rendered_names(e2e_job())

    assert len(names) >= FEWEST_LINES
    assert set(names).isdisjoint(REQUIRED_CHECKS)


def test_the_name_renderer_reads_both_matrix_shapes() -> None:
    unit = jobs(TEST)["unit"]

    assert rendered_names(unit)[0] == "unit (py3.10)"
    assert "e2e (newest)" in rendered_names(e2e_job())


def gate() -> str:
    found = [job for job in jobs(TEST).values() if f"    name: {GATE_NAME}\n" in job]
    assert len(found) == 1
    return found[0]


GATE_RESULTS = (("E2E_RESULT", MATRIX_JOB), ("E2E_FLOORS_RESULT", FLOORS_JOB))
"""Each result the gate reads: the variable it lands in, and the job it comes from."""


def result_problems(variable: str, needed: str, job: str, script: Sequence[str]) -> list[str]:
    """Every way the gate could ignore, or pass on, the result of one job it needs."""
    problems: list[str] = []
    if f"{variable}: ${{{{ needs.{needed}.result }}}}\n" not in job:
        problems.append(f"does not read needs.{needed}.result")
    condition = f'if [ "${variable}" != "success" ]; then'
    if condition not in script:
        return [*problems, f"does not test {variable} against success"]
    after = script[script.index(condition) + 1 :]
    if "exit 1" not in after or "fi" not in after or after.index("exit 1") > after.index("fi"):
        problems.append(f"does not exit 1 when {variable} is not success")
    return problems


def gate_problems(job: str) -> list[str]:
    """Every way the gate could report success while a leg, or the floors job, did not pass."""
    problems: list[str] = []
    needs = re.search(r"^    needs: \[(.*)\]$", job, re.MULTILINE)
    listed: set[str] = {part.strip() for part in needs.group(1).split(",")} if needs else set()
    if listed != {MATRIX_JOB, FLOORS_JOB}:
        problems.append(f"does not need exactly {MATRIX_JOB} and {FLOORS_JOB}: {sorted(listed)}")
    if not re.search(r"^    if: always\(\)$", job, re.MULTILINE):
        problems.append("does not run with if: always()")
    if "continue-on-error" in job:
        problems.append("may fail without failing")
    blocks = [block for step in steps(job) for block in run_blocks(step)]
    script = [line.strip() for block in blocks for line in block.splitlines() if line.strip()]
    for variable, needed in GATE_RESULTS:
        problems += result_problems(variable, needed, job, script)
    if [line for line in script if "exit" in line and line != "exit 1"]:
        problems.append("exits some other way")
    if "".join(steps(job)).rstrip("\n") != GATE_STEPS:
        problems.append("its steps are not the gate's own, word for word")
    return problems


GATE_STEP_NAME = "      - name: Every backend line and the floors job passed\n"
GATE_STEPS = """      - name: Every backend line and the floors job passed
        env:
          E2E_RESULT: ${{ needs.e2e.result }}
          E2E_FLOORS_RESULT: ${{ needs.e2e-floors.result }}
        run: |
          echo "the e2e matrix job's result: $E2E_RESULT"
          echo "the e2e-floors job's result: $E2E_FLOORS_RESULT"
          if [ "$E2E_RESULT" != "success" ]; then
            echo "::error::an e2e leg did not pass (result: $E2E_RESULT)"
            exit 1
          fi
          if [ "$E2E_FLOORS_RESULT" != "success" ]; then
            echo "::error::the e2e-floors job did not pass (result: $E2E_FLOORS_RESULT)"
            exit 1
          fi"""
"""The gate's one step, whole: any condition, overwrite or extra step changes this text."""
FLOORS_CHECK = """          if [ "$E2E_FLOORS_RESULT" != "success" ]; then
            echo "::error::the e2e-floors job did not pass (result: $E2E_FLOORS_RESULT)"
            exit 1
          fi"""


def test_the_required_check_fails_unless_every_leg_passed() -> None:
    """GitHub reports a skipped job as "Success" for a required check, and skips a job whose
    `needs` failed unless it runs on `always()`: without this gate, a red leg would merge."""
    job = gate()

    assert gate_problems(job) == []
    assert re.search(r"^    runs-on: ", job, re.MULTILINE)
    assert "actions/checkout" not in job, "the gate runs no project code"


GATE_EDITS: list[tuple[Edit, str]] = [
    (lambda job: job.replace("    if: always()\n", ""), "does not run with if: always()"),
    (lambda job: job.replace("    if: always()\n", "    if: success()\n"), "always()"),
    (
        lambda job: job.replace(f"    needs: [{MATRIX_JOB}, {FLOORS_JOB}]\n", "    needs: unit\n"),
        "need",
    ),
    (
        lambda job: job.replace(
            f"    needs: [{MATRIX_JOB}, {FLOORS_JOB}]\n", f"    needs: {MATRIX_JOB}\n"
        ),
        "does not need exactly",
    ),
    (
        lambda job: job.replace(
            f"    needs: [{MATRIX_JOB}, {FLOORS_JOB}]\n", f"    needs: [{FLOORS_JOB}]\n"
        ),
        "does not need exactly",
    ),
    (lambda job: job.replace('!= "success"', '= "failure"'), "against success"),
    (
        lambda job: job.replace(
            '"$E2E_FLOORS_RESULT" != "success"', '"$E2E_FLOORS_RESULT" = "failure"'
        ),
        "E2E_FLOORS_RESULT against success",
    ),
    (lambda job: job.replace(FLOORS_CHECK, ""), "E2E_FLOORS_RESULT against success"),
    (
        lambda job: job.replace(
            'floors job did not pass (result: $E2E_FLOORS_RESULT)"\n            exit 1',
            'floors job did not pass (result: $E2E_FLOORS_RESULT)"\n            exit 0',
        ),
        "does not exit 1 when E2E_FLOORS_RESULT",
    ),
    (lambda job: job.replace("exit 1", "exit 0"), "exit"),
    (lambda job: job.replace("needs.e2e.result", "needs.unit.result"), "result"),
    (
        lambda job: job.replace("needs.e2e-floors.result", "needs.e2e.result"),
        "does not read needs.e2e-floors.result",
    ),
    (
        lambda job: job.replace(
            "    if: always()\n", "    if: always()\n    continue-on-error: true\n"
        ),
        "may fail without failing",
    ),
    (insert_after(GATE_STEP_NAME, "        if: false\n"), "steps"),
    (
        insert_after(
            '          echo "the e2e matrix job\'s result: $E2E_RESULT"\n',
            "          E2E_RESULT=success\n",
        ),
        "steps",
    ),
    (
        insert_after(
            '          echo "the e2e-floors job\'s result: $E2E_FLOORS_RESULT"\n',
            "          E2E_FLOORS_RESULT=success\n",
        ),
        "steps",
    ),
]


@pytest.mark.parametrize(
    ("edit", "expected"),
    GATE_EDITS,
    ids=[
        "no-always",
        "success-only",
        "wrong-needs",
        "needs-only-the-matrix",
        "needs-only-the-floors-job",
        "inverted",
        "floors-inverted",
        "floors-check-dropped",
        "floors-exit-0",
        "exit-0",
        "wrong-result",
        "floors-result-from-the-matrix",
        "coe",
        "step-if-false",
        "result-overwritten",
        "floors-result-overwritten",
    ],
)
def test_a_planted_gate_that_could_pass_a_red_leg_is_named(
    edit: Callable[[str], str], expected: str
) -> None:
    job = gate()
    edited = edit(job)
    assert edited != job, "the planted edit did not apply"

    assert any(expected in problem for problem in gate_problems(edited)), gate_problems(edited)
