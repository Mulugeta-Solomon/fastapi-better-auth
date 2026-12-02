"""The backend-line check reads ASCII digits only, and a bounded number of them.

`.github/scripts/harness_backend_versions.py` reads a line's name, an image tag, Postgres's
`server_version` and Redis's `redis_version`, and turns each number into an `int`. Its inputs are
the repository's own compose files and directory names and the output of its own pinned
containers, so nothing hostile is expected; the patterns are `[0-9]` with a bound all the same,
so that no script under `.github/scripts/` uses the digit class that matches every script's
digits (`test_canary_ascii_patterns.py` holds that), and an absurd number is a refusal and not a
conversion.

A refusal here is the script's own: `line_from_name` gives `None` (the caller then names the line
as unknown), and a tag or a server's answer raises `LineError`.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.script_loader import load_script_module

FULLWIDTH = 0xFF10
ARABIC_INDIC = 0x0660
OTHER_DIGITS = pytest.mark.parametrize(
    "zero", [FULLWIDTH, ARABIC_INDIC], ids=["fullwidth", "arabic-indic"]
)
DIGEST = "a" * 64


def spelled(text: str, zero: int) -> str:
    return "".join(chr(zero + int(char)) if char in "0123456789" else char for char in text)


@pytest.fixture(scope="module")
def script() -> Any:
    return load_script_module("harness_backend_versions")


# --- the line's name --------------------------------------------------------------------------


def test_a_real_line_name_is_read(script: Any) -> None:
    line = script.line_from_name("postgres-18-redis-8.10")

    assert (line.postgres, line.redis) == (18, (8, 10))


@OTHER_DIGITS
@pytest.mark.parametrize(
    ("template", "number"),
    [
        ("postgres-{}-redis-8.10", "18"),
        ("postgres-18-redis-{}.10", "8"),
        ("postgres-18-redis-8.{}", "10"),
    ],
    ids=["postgres-major", "redis-major", "redis-minor"],
)
def test_a_line_name_in_another_scripts_digits_names_no_line(
    script: Any, zero: int, template: str, number: str
) -> None:
    assert script.line_from_name(template.format(spelled(number, zero))) is None


@pytest.mark.parametrize(
    "name",
    [
        "postgres-1234567-redis-8.10",
        "postgres-18-redis-1234567.10",
        "postgres-18-redis-8.1234567",
    ],
    ids=["postgres-major", "redis-major", "redis-minor"],
)
def test_a_line_name_with_a_number_of_seven_digits_names_no_line(script: Any, name: str) -> None:
    assert script.line_from_name(name) is None


def test_a_line_name_with_numbers_of_six_digits_is_read(script: Any) -> None:
    assert script.line_from_name("postgres-123456-redis-123456.123456") is not None


# --- an image tag -----------------------------------------------------------------------------


@pytest.mark.parametrize("service", ["postgres", "redis"])
def test_a_real_tag_is_read(script: Any, service: str) -> None:
    tag = script.parse_tag(service, f"{service}:18.7-alpine@sha256:{DIGEST}", "base")

    assert (tag.major, tag.minor) == (18, 7)


@OTHER_DIGITS
@pytest.mark.parametrize("service", ["postgres", "redis"])
@pytest.mark.parametrize(
    ("template", "number"), [("{}.7", "18"), ("18.{}", "7")], ids=["major", "minor"]
)
def test_a_tag_in_another_scripts_digits_is_refused(
    script: Any, zero: int, service: str, template: str, number: str
) -> None:
    image = f"{service}:{template.format(spelled(number, zero))}-alpine@sha256:{DIGEST}"

    with pytest.raises(script.LineError, match="is not"):
        script.parse_tag(service, image, "base")


@pytest.mark.parametrize("service", ["postgres", "redis"])
@pytest.mark.parametrize("version", ["1234567.7", "18.1234567"], ids=["major", "minor"])
def test_a_tag_with_a_number_of_seven_digits_is_refused(
    script: Any, service: str, version: str
) -> None:
    with pytest.raises(script.LineError, match="is not"):
        script.parse_tag(service, f"{service}:{version}-alpine@sha256:{DIGEST}", "base")


# --- what the servers answer ------------------------------------------------------------------


@OTHER_DIGITS
@pytest.mark.parametrize(
    ("template", "number"), [("{}.7", "18"), ("18.{}", "7")], ids=["major", "minor"]
)
def test_a_postgres_version_in_another_scripts_digits_is_refused(
    script: Any, zero: int, template: str, number: str
) -> None:
    with pytest.raises(script.LineError, match="cannot read postgres's server_version"):
        script.parse_postgres(template.format(spelled(number, zero)))


@pytest.mark.parametrize("output", ["1234567.7", "18.1234567"], ids=["major", "minor"])
def test_a_postgres_version_with_a_number_of_seven_digits_is_refused(
    script: Any, output: str
) -> None:
    with pytest.raises(script.LineError, match="cannot read postgres's server_version"):
        script.parse_postgres(output)


@OTHER_DIGITS
@pytest.mark.parametrize("part", [0, 1, 2], ids=["major", "minor", "patch"])
def test_a_redis_version_in_another_scripts_digits_is_refused(
    script: Any, zero: int, part: int
) -> None:
    numbers = ["8", "10", "2"]
    numbers[part] = spelled(numbers[part], zero)

    with pytest.raises(script.LineError, match="cannot read redis's redis_version"):
        script.parse_redis(f"redis_version:{'.'.join(numbers)}\r\n")


@pytest.mark.parametrize("part", [0, 1, 2], ids=["major", "minor", "patch"])
def test_a_redis_version_with_a_number_of_seven_digits_is_refused(script: Any, part: int) -> None:
    numbers = ["8", "10", "2"]
    numbers[part] = "1234567"

    with pytest.raises(script.LineError, match="cannot read redis's redis_version"):
        script.parse_redis(f"redis_version:{'.'.join(numbers)}\r\n")


def test_real_server_answers_are_read(script: Any) -> None:
    assert script.parse_postgres("18.7") == (18, 7)
    assert script.parse_postgres("17.12 (Debian 17.12-1.pgdg13+1)") == (17, 12)
    assert script.parse_redis("# Server\r\nredis_version:8.10.2\r\n") == (8, 10, 2)
