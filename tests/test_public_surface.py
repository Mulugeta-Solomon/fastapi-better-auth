"""The shape of the public surface is held in `public_surface.json`, beside this file.

`test_public_api.py` holds the list of names. This holds what a caller writes against them:
argument names, kinds, defaults and annotations, methods, properties, attributes, model fields
and the responses of the errors. The reader is `.github/scripts/public_surface.py`; the small
classes below go through that same reader, so each kind of change is proven to be noticed.
"""

from __future__ import annotations

import contextlib
import dataclasses
import enum
import functools
import json
import os
import pathlib
import subprocess
import sys
from collections.abc import AsyncGenerator, Mapping
from typing import ClassVar, Protocol, TypeVar

import pytest
from fastapi import HTTPException
from pydantic import BaseModel

from tests.script_loader import ROOT, load_script_module

script = load_script_module("public_surface")

BUILD = """
import sys
from tests.script_loader import load_script_module
script = load_script_module("public_surface")
sys.stdout.buffer.write(script.rendered(script.package_surface()))
"""


def differences(before: object, after: object) -> list[str]:
    """What the check says when the export `Thing` goes from `before` to `after`."""
    old = script.read_names({"Thing": before}, root=__name__)
    new = script.read_names({"Thing": after}, root=__name__)
    return script.differences(old, new)


def test_the_committed_file_is_the_surface_of_the_installed_package() -> None:
    committed = script.SURFACE_FILE.read_bytes()
    built = script.package_surface()

    if committed != script.rendered(built):
        pytest.fail(script.failure(committed, built), pytrace=False)


def test_a_new_process_with_another_environment_builds_the_same_bytes() -> None:
    """A default read from the environment as a module is imported would differ here."""
    environment = {
        **os.environ,
        "BETTER_AUTH_URL": "https://sentinel.invalid",
        "BETTER_AUTH_SECRET": "sentinel-" * 6,
        "PYTHONHASHSEED": "1",
    }
    built = subprocess.run(
        [sys.executable, "-c", BUILD], cwd=ROOT, env=environment, capture_output=True, check=True
    ).stdout

    assert built == script.SURFACE_FILE.read_bytes()
    assert b"sentinel" not in built
    assert b" at 0x" not in built


def test_a_renamed_parameter_is_named() -> None:
    class Before:
        def run(self, *, timeout: float = 1.0) -> None: ...

    class After:
        def run(self, *, deadline: float = 1.0) -> None: ...

    assert differences(Before, After) == [
        "added: Thing > run > parameter deadline",
        "removed: Thing > run > parameter timeout",
    ]


def test_a_changed_default_is_shown_with_both_values() -> None:
    class Before:
        def __init__(self, size: int = 8) -> None: ...

    class After:
        def __init__(self, size: int = 9) -> None: ...

    assert differences(Before, After) == [
        "changed: Thing > constructor > parameter size > default: '8' -> '9'"
    ]


def test_a_default_taken_away_is_a_removal() -> None:
    def before(size: int = 8) -> None: ...

    def after(size: int) -> None: ...

    assert differences(before, after) == ["removed: Thing > parameter size > default"]


def test_a_removed_method_is_named() -> None:
    class Before:
        def close(self) -> None: ...

    class After:
        pass

    assert differences(Before, After) == ["removed: Thing > close"]


def test_an_added_parameter_is_named() -> None:
    def before(url: str) -> None: ...

    def after(url: str, *, field: str = "base_url") -> None: ...

    assert differences(before, after) == ["added: Thing > parameter field"]


def test_a_changed_response_status_is_shown() -> None:
    class Before(Exception):
        response_status: ClassVar[int] = 401
        response_detail: ClassVar[str] = "Not authenticated"
        response_headers: ClassVar[Mapping[str, str] | None] = None

    class After(Exception):
        response_status: ClassVar[int] = 403
        response_detail: ClassVar[str] = "Not authenticated"
        response_headers: ClassVar[Mapping[str, str] | None] = None

    assert differences(Before, After) == ["changed: Thing > response > status: 401 -> 403"]


def test_a_protocol_that_gains_a_required_member_is_named() -> None:
    class Before(Protocol):
        def check(self) -> None: ...

    class After(Protocol):
        source: str

        def check(self) -> None: ...

    assert differences(Before, After) == ["added: Thing > source"]


def test_a_class_that_stops_being_an_http_exception_is_shown() -> None:
    class Before(HTTPException):
        pass

    class After(Exception):
        pass

    assert differences(Before, After) == [
        "changed: Thing > bases: ['fastapi.HTTPException'] -> ['builtins.Exception']"
    ]


def test_a_base_of_ours_that_is_not_exported_can_be_renamed() -> None:
    class Core(Exception):
        pass

    class Kernel(Exception):
        pass

    class Before(Core):
        pass

    class After(Kernel):
        pass

    assert differences(Before, After) == []


def test_positional_parameters_that_swap_places_are_named() -> None:
    def before(token: str, secret: str) -> None: ...

    def after(secret: str, token: str) -> None: ...

    assert differences(before, after) == [
        "changed: Thing > parameter order: 'token, secret' -> 'secret, token'"
    ]


def test_a_changed_annotation_and_a_changed_kind_are_shown() -> None:
    def before(value: str) -> str: ...

    async def after(*, value: str | None) -> str: ...

    assert differences(before, after) == [
        "changed: Thing > form: 'def' -> 'async def'",
        "changed: Thing > parameter value > annotation: 'str' -> 'str | None'",
        "changed: Thing > parameter value > kind: 'positional_or_keyword' -> 'keyword_only'",
    ]


def test_an_attribute_that_only_the_constructor_sets_is_held() -> None:
    class Before:
        def __init__(self) -> None:
            self.source = "header"
            self._private = 1

    class After:
        def __init__(self) -> None:
            self._private = 1

    assert differences(Before, After) == ["removed: Thing > source"]


def test_a_property_a_cached_property_and_a_dataclass_field_are_held() -> None:
    @dataclasses.dataclass(frozen=True)
    class Before:
        token: str = dataclasses.field(repr=False)
        user: str | None = None

        @property
        def size(self) -> int: ...

        @functools.cached_property
        def engine(self) -> str: ...

    @dataclasses.dataclass(frozen=True)
    class After:
        token: str = dataclasses.field(repr=False)

    assert differences(Before, After) == [
        "removed: Thing > constructor > parameter user",
        "removed: Thing > engine",
        "removed: Thing > size",
        "removed: Thing > user",
    ]


def test_a_context_manager_that_loses_its_decorator_is_shown() -> None:
    @contextlib.asynccontextmanager
    async def before() -> AsyncGenerator[None]:
        yield

    async def after() -> AsyncGenerator[None]:
        yield

    assert differences(before, after) == [
        "changed: Thing > form: 'async context manager' -> 'async generator'"
    ]


def test_a_model_field_that_changes_its_default_or_alias_is_shown() -> None:
    class Before(BaseModel):
        role: str | None = None

    class After(BaseModel):
        role: str | None = "admin"

    class Renamed(BaseModel):
        model_config = {"alias_generator": str.upper}
        role: str | None = None

    assert differences(Before, Renamed) == [
        "changed: Thing > fields > role > alias: None -> 'ROLE'"
    ]
    assert differences(Before, After) == [
        "changed: Thing > fields > role > default: 'None' -> \"'admin'\""
    ]


def test_an_enum_member_is_held() -> None:
    class Before(enum.Enum):
        TEXT = "text"
        UUID = "uuid"

    class After(enum.Enum):
        TEXT = "string"

    assert differences(Before, After) == [
        "changed: Thing > values > TEXT: \"'text'\" -> \"'string'\"",
        "removed: Thing > values > UUID",
    ]


def test_a_type_variable_is_held_by_its_bound_and_variance() -> None:
    before_co = TypeVar("before_co", bound=int, covariant=True)
    after = TypeVar("after", bound=str)

    assert differences(before_co, after) == [
        "changed: Thing > bound: 'int' -> 'str'",
        "changed: Thing > variance: 'covariant' -> 'invariant'",
    ]


def test_a_default_with_no_stable_text_is_refused_rather_than_written() -> None:
    def holds_an_object(value: object = object()) -> None: ...

    with pytest.raises(TypeError, match="no stable text"):
        script.read_names({"Thing": holds_an_object}, root=__name__)


def test_a_decorator_that_shows_the_parameters_of_the_function_beneath_is_refused() -> None:
    def beneath(value: str, *, field: str = "url") -> None: ...

    @functools.wraps(beneath)
    def outer(value: str) -> None: ...

    with pytest.raises(TypeError, match="wrapped by a decorator"):
        script.read_names({"Thing": outer}, root=__name__)


def test_an_annotation_that_is_not_source_text_is_refused() -> None:
    def evaluated(value) -> None: ...  # type: ignore[no-untyped-def]

    evaluated.__annotations__ = {"value": int}

    with pytest.raises(TypeError, match="from __future__ import annotations"):
        script.read_names({"Thing": evaluated}, root=__name__)


def test_a_logger_under_another_name_is_listed(tmp_path: pathlib.Path) -> None:
    (tmp_path / "one.py").write_text('import logging\nlogging.getLogger("package")\n', "utf-8")
    (tmp_path / "two.py").write_text("import logging\nlogging.getLogger(__name__)\n", "utf-8")

    assert script.logger_names(tmp_path) == ["__name__", "package"]


def test_the_failure_says_what_to_do() -> None:
    built = script.package_surface()
    built["names"]["BetterAuth"]["members"].pop("startup")
    said = script.failure(script.SURFACE_FILE.read_bytes(), built)

    assert "removed: BetterAuth > startup" in said
    assert "uv run python .github/scripts/public_surface.py" in said
    assert "CHANGELOG.md" in said
    assert "Upgrade notes" in said


def test_a_long_list_is_cut_and_a_change_of_layout_alone_is_said() -> None:
    built = script.package_surface()
    committed = script.SURFACE_FILE.read_bytes()

    assert "only the file's layout" in script.failure(committed + b"\n", built)

    empty: dict[str, dict[str, object]] = {"names": {}, "package": {}}
    beyond = len(script.differences(empty, built)) - script.MAX_LINES
    assert beyond > 0
    assert f"... and {beyond} more" in script.failure(json.dumps(empty).encode(), built)


def test_the_command_writes_the_file_it_is_compared_with(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    target = tmp_path / "public_surface.json"
    monkeypatch.setattr(script, "SURFACE_FILE", target)

    assert script.main([]) == 0
    assert target.read_bytes() == script.rendered(script.package_surface())
    assert b"\r" not in target.read_bytes()
