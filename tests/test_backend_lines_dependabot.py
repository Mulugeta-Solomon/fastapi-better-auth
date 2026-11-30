"""Dependabot keeps every backend line current without moving a line it must hold.

The default line (`/harness`) and each held line take patches and new digests, never a new
Postgres major or Redis major or minor; `newest` takes everything. One block per directory,
so each directory holds one version of each image, and `/harness` skips `backends/`, whose
lines have blocks of their own. Every rule is also driven against a planted config.
"""

from __future__ import annotations

import pathlib
import re
from typing import cast

import pytest

from tests.script_loader import load_script_module
from tests.test_backend_lines import FEWEST_LINES, ROOT, Edit, Script, compose_files, plant

DEPENDABOT = ROOT / ".github" / "dependabot.yml"
POSTGRES_HELD = ["version-update:semver-major"]
REDIS_HELD = ["version-update:semver-major", "version-update:semver-minor"]


@pytest.fixture(scope="module")
def script() -> Script:
    return cast(Script, load_script_module("harness_backend_versions"))


def compose_blocks(text: str) -> dict[str, str]:
    """Each `docker-compose` update block's text, keyed by its directory."""
    blocks = text.split("\n  - package-ecosystem: ")[1:]
    found: dict[str, str] = {}
    for block in blocks:
        if not block.startswith("docker-compose\n"):
            continue
        directory = re.search(r"^    directory: (\S+)$", block, re.MULTILINE)
        assert directory is not None, block
        assert directory.group(1) not in found, f"two blocks for {directory.group(1)}"
        found[directory.group(1)] = block
    return found


def ignores(block: str) -> dict[str, list[str]]:
    """Each ignored dependency and the update types it ignores, in the block's own order."""
    rules = re.findall(
        r'^      - dependency-name: "(?P<name>[^"]+)"\n        update-types: \[(?P<types>[^]]*)\]$',
        block,
        re.MULTILINE,
    )
    return {name: [t.strip().strip('"') for t in types.split(",")] for name, types in rules}


def directories_with_compose_files(root: pathlib.Path) -> set[str]:
    return {
        "/" + path.parent.relative_to(root).as_posix() for path in compose_files(root / "harness")
    }


def dependabot_problems(text: str, root: pathlib.Path, newest: str) -> list[str]:
    blocks = compose_blocks(text)
    wanted = directories_with_compose_files(root)
    problems = [f"no docker-compose block watches {d}" for d in sorted(wanted - set(blocks))]
    problems += [f"a block watches {d}, which holds no compose file" for d in set(blocks) - wanted]
    for directory, block in blocks.items():
        rules = ignores(block)
        if directory.endswith(f"/{newest}"):
            if "ignore:" in block:
                problems.append(f"{directory} ignores updates, so the newest line cannot move")
            continue
        if rules != {"postgres": POSTGRES_HELD, "redis": REDIS_HELD}:
            problems.append(f"{directory} does not hold its line: {rules}")
    harness = blocks.get("/harness", "")
    if '    exclude-paths:\n      - "backends/**"\n' not in harness:
        problems.append("/harness does not exclude backends/**, whose lines have their own rules")
    return problems


def test_dependabot_watches_every_line_holds_the_held_ones_and_lets_newest_move(
    script: Script,
) -> None:
    text = DEPENDABOT.read_text(encoding="utf-8")

    assert len(compose_blocks(text)) >= FEWEST_LINES
    assert dependabot_problems(text, ROOT, script.NEWEST) == []


DEPENDABOT_EDITS: list[tuple[Edit, str]] = [
    (
        lambda text: text.replace(
            '\n      - dependency-name: "redis"\n'
            '        update-types: ["version-update:semver-major", "version-update:semver-minor"]',
            '\n      - dependency-name: "redis"\n'
            '        update-types: ["version-update:semver-major"]',
            1,
        ),
        "/harness does not hold its line",
    ),
    (
        lambda text: text.replace(
            "directory: /harness/backends/newest\n    schedule:\n      interval: weekly\n",
            "directory: /harness/backends/newest\n    schedule:\n      interval: weekly\n"
            '    ignore:\n      - dependency-name: "postgres"\n'
            '        update-types: ["version-update:semver-major"]\n',
        ),
        "/harness/backends/newest ignores updates",
    ),
    (
        lambda text: text.replace(
            "directory: /harness/backends/newest", "directory: /harness/newest"
        ),
        "no docker-compose block watches /harness/backends/newest",
    ),
    (
        lambda text: text.replace('    exclude-paths:\n      - "backends/**"\n', ""),
        "/harness does not exclude backends/**",
    ),
]


@pytest.mark.parametrize(
    ("edit", "expected"),
    DEPENDABOT_EDITS,
    ids=["held-redis-may-move", "newest-held", "newest-unwatched", "base-scans-backends"],
)
def test_a_planted_dependabot_config_that_loses_a_line_is_named(
    script: Script, edit: Edit, expected: str
) -> None:
    text = DEPENDABOT.read_text(encoding="utf-8")
    edited = edit(text)
    assert edited != text, "the planted edit did not apply"

    problems = dependabot_problems(edited, ROOT, script.NEWEST)

    assert any(problem.startswith(expected) for problem in problems), problems


def test_a_line_added_without_a_dependabot_block_is_named(
    script: Script, tmp_path: pathlib.Path
) -> None:
    backends = {
        "postgres-17-redis-7.4": ("17.12", "7.4"),
        "postgres-16-redis-7.2": ("16.9", "7.2"),
        "newest": ("19.0", "8.12"),
    }
    root = plant(tmp_path, backends=backends)

    problems = dependabot_problems(DEPENDABOT.read_text(encoding="utf-8"), root, script.NEWEST)

    assert problems == ["no docker-compose block watches /harness/backends/postgres-16-redis-7.2"]
