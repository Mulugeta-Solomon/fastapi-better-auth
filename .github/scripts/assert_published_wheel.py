"""Assert the library under test is the wheel installed from the package index.

Exits non-zero unless the imported module lives in site-packages, outside the checkout,
and its distribution carries no PEP 610 direct_url.json (i.e. it came from an index). Given
`--expect-version` (a dispatched canary's `wheel-version` input), it also exits non-zero when
the installed version is any other: right after a publish a stale index can still serve the
previous wheel, and a leg that tested that one says nothing about the new release. The version
found is published as the step output `version` either way, so the leg's record names it; a
version that is not a plausible one (`VERSION` below, the same pattern as the canary's own for a
recorded wheel version) is neither printed nor published, and fails the check. The script imports
no sibling: the published-wheel lane depends on as little of the checkout as it can.
"""

from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import os
import pathlib
import re
import sys
from collections.abc import Sequence

DIST = "fastapi-better-auth-bridge"
MODULE = "fastapi_better_auth"
SITE_DIRS = frozenset({"site-packages", "dist-packages"})
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECKOUT_SRC = REPO_ROOT / "src"
VERSION = re.compile(r"[0-9][0-9A-Za-z.+!-]{0,63}")
"""A plausible distribution version: it reaches an annotation and the job log."""
SHOWN = 80
"""How much of a version that is not plausible a problem line quotes."""


def emit_output(name: str, value: str) -> None:
    """Publish a step output so a later step can name the artifact that was tested.

    One `name=value` line, or none: a newline in a version string read out of installed
    metadata would forge arbitrary step outputs.
    """
    for part, what in ((name, "name"), (value, "value")):
        if "\n" in part or "\r" in part:
            raise SystemExit(f"::error::refusing a step output whose {what} spans lines: {part!r}")
    destination = os.environ.get("GITHUB_OUTPUT")
    if not destination:
        return
    with open(destination, "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def imported_module_file(module_name: str) -> pathlib.Path:
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise SystemExit(f"::error::cannot import {module_name}: {exc}") from exc
    origin = getattr(module, "__file__", None)
    if origin is None:
        raise SystemExit(f"::error::{module_name} has no __file__; its origin is unverifiable")
    return pathlib.Path(origin).resolve()


def location_problems(module_name: str, module_file: pathlib.Path) -> list[str]:
    """Where the imported module lives: installed into site-packages, not the checkout."""
    problems: list[str] = []
    if module_file.is_relative_to(CHECKOUT_SRC):
        problems.append(
            f"{module_name} resolves into the checkout at {module_file}; this lane would "
            f"re-test HEAD, not the published wheel"
        )
    if not SITE_DIRS & set(module_file.parts):
        problems.append(
            f"{module_name} at {module_file} is not inside a site-packages directory; "
            f"it was not installed, it was found on the path"
        )
    # pytest runs from this directory, and `python -m` puts it first on sys.path.
    shadow = pathlib.Path.cwd() / module_name
    if shadow.exists():
        problems.append(f"{shadow} would shadow the installed package when pytest runs here")
    return problems


def check(dist_name: str, module_name: str, expected_version: str = "") -> list[str]:
    module_file = imported_module_file(module_name)
    print(f"{module_name}.__file__ -> {module_file}")
    problems = location_problems(module_name, module_file)

    try:
        dist = importlib.metadata.distribution(dist_name)
    except importlib.metadata.PackageNotFoundError:
        problems.append(f"no installed distribution named {dist_name}")
        return problems

    version: str | None = dist.version  # None when the metadata has no `Version`
    if version is None or not VERSION.fullmatch(version):
        # The metadata is the package's own text: it is neither printed nor emitted, and no later
        # problem line may repeat it, so the check ends here.
        quoted = None if version is None else version[:SHOWN]
        problems.append(f"{dist_name} reports a version that is not a plausible one: {quoted!r}")
        return problems
    print(f"{dist_name} == {version}")
    emit_output("version", version)

    if expected_version and version != expected_version:
        problems.append(
            f"{dist_name} {version} is installed, but this run must find {expected_version}; "
            f"the index may still be serving an older wheel"
        )

    if dist.read_text("direct_url.json") is not None:
        problems.append(
            f"{dist_name} {version} carries direct_url.json; it was installed from a local "
            f"path, a VCS or a direct URL, not from the package index"
        )

    # A package's __file__ is its __init__.py; a single-file module IS the file.
    is_package = module_file.name == "__init__.py"
    entry = module_name if is_package else f"{module_name}.py"
    imported_at = module_file.parent if is_package else module_file
    recorded_at = pathlib.Path(str(dist.locate_file(entry))).resolve()
    if recorded_at != imported_at:
        problems.append(
            f"{dist_name} {version} records {entry} at {recorded_at} but {module_name} imported "
            f"from {imported_at}; two copies are on the path"
        )
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", default=DIST, help=f"distribution name (default: {DIST})")
    parser.add_argument("--module", default=MODULE, help=f"import package (default: {MODULE})")
    parser.add_argument(
        "--expect-version",
        default="",
        help="the version the installed wheel must be (default: empty, any version)",
    )
    args = parser.parse_args(argv)
    expected: str = args.expect_version
    if expected and not VERSION.fullmatch(expected):
        raise SystemExit(f"::error::--expect-version is not a plausible version: {expected!r}")
    # Every leg's log carries the expectation it ran under: an empty dispatch input and one that
    # never reached this step would otherwise look the same.
    print(
        f"required wheel version: {expected}"
        if expected
        else "no wheel version was required (wheel-version was empty)"
    )

    problems = check(args.dist, args.module, expected)
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if problems:
        print(f"FAILED: {len(problems)} instrument check(s)", file=sys.stderr)
        return 1
    print(f"OK: the conformance lane runs against the published {args.dist} wheel")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
