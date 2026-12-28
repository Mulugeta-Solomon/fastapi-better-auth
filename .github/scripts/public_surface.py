"""The shape of the public surface, as text: write it, and say how it differs.

A caller's code holds on to more than the names in `__all__`: argument names, their kinds and
defaults, methods, properties, attributes, model fields and the response an error gives.
`tests/public_surface.json` records all of that, and `tests/test_public_surface.py` compares it
with the installed package. Run this to rewrite the file, from the repository root:
`uv run python .github/scripts/public_surface.py`.

The bytes must be the same on every Python, platform and dependency version the tests run on.
So an annotation is the source text (`from __future__ import annotations` keeps it as a string,
and anything evaluated is refused), a default is written only for the types `text_of` knows (no
`repr` of an object, which could hold an address, a path or a secret), and nothing a dependency
puts on a class is read.

What a name in an annotation stands for (`UserId`, `UpstreamDatetime`) is not recorded, nor what a
model or a dataclass is set to do, such as `extra` or `frozen`: other tests hold those.
"""

from __future__ import annotations

import argparse
import ast
import enum
import functools
import importlib
import inspect
import json
import pathlib
import sys
import textwrap
from abc import ABC
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Generic, Protocol, TypeVar, cast

from pydantic import BaseModel

PACKAGE = "fastapi_better_auth"
SURFACE_FILE = pathlib.Path(__file__).resolve().parents[2] / "tests" / "public_surface.json"
UNRECORDED_VALUES = frozenset({"VERIFIED_BETTER_AUTH"})
"""Exports whose value is left out: it changes with every compatibility record."""
SCHEME_NAMES = ("BEARER_SCHEME_NAME", "COOKIE_SCHEME_NAME")
SILENT_BASES: tuple[object, ...] = (object, Protocol, Generic, ABC)
"""Bases that tell a caller nothing to catch or check by."""
PUBLIC_DUNDERS = frozenset(
    {
        "__aenter__",
        "__aexit__",
        "__aiter__",
        "__anext__",
        "__await__",
        "__call__",
        "__enter__",
        "__exit__",
        "__iter__",
        "__next__",
    }
)
MAX_LINES = 40
COMMAND = "uv run python .github/scripts/public_surface.py"
UNSAID = frozenset({(0, "names"), (2, "members")})
"""Where the file's own keys sit in a path. A difference leaves them out: the names say enough."""

Surface = dict[str, Any]


def text_of(value: object) -> str:
    """A default or a member's value as text that is the same everywhere, or `TypeError`."""
    if isinstance(value, enum.Enum):
        return f"{type(value).__name__}.{value.name}"
    if value is None or type(value) in (bool, int, float, str, bytes):
        return repr(value)
    if isinstance(value, tuple):
        items = [text_of(item) for item in cast("tuple[object, ...]", value)]
        return f"({', '.join(items)}{',' if len(items) == 1 else ''})"
    if isinstance(value, type):
        return f"class {value.__name__}"
    if inspect.isroutine(value):
        module = value.__module__
        ours = module.split(".")[0] == PACKAGE
        return f"function {value.__name__ if ours else f'{module}.{value.__qualname__}'}"
    raise TypeError(
        f"no stable text for a value of type {type(value).__name__}: teach text_of() in"
        " .github/scripts/public_surface.py about it, without writing the object's repr"
    )


def annotation_of(annotation: object, where: str) -> str:
    if not isinstance(annotation, str):
        raise TypeError(
            f"the annotation of {where} is not source text; add `from __future__ import"
            " annotations` to its module"
        )
    return annotation


def parameters_of(function: Callable[..., object], *, skip_first: bool) -> list[Surface]:
    """In order, because a positional argument's place is part of the surface."""
    found = list(inspect.signature(function).parameters.values())
    rows: list[Surface] = []
    for parameter in found[1:] if skip_first else found:
        if parameter.name.startswith("_"):
            continue
        row: Surface = {"name": parameter.name, "kind": parameter.kind.name.lower()}
        if parameter.annotation is not inspect.Parameter.empty:
            row["annotation"] = annotation_of(parameter.annotation, parameter.name)
        if parameter.default is not inspect.Parameter.empty:
            row["default"] = text_of(parameter.default)
        rows.append(row)
    return rows


def form_of(function: Callable[..., object]) -> str:
    """How a caller has to call it. A decorator hides the shape, so it is unwrapped to tell."""
    if inspect.iscoroutinefunction(function):
        return "async def"
    if inspect.isasyncgenfunction(function):
        return "async generator"
    inner = inspect.unwrap(function)
    if inner is not function and inspect.isasyncgenfunction(inner):
        return "async context manager"
    if inner is not function and inspect.isgeneratorfunction(inner):
        return "context manager"
    return "def"


def function_entry(function: Callable[..., object], *, skip_first: bool) -> Surface:
    form = form_of(function)
    if hasattr(function, "__wrapped__") and not form.endswith("context manager"):
        raise TypeError(
            f"{function.__name__} is wrapped by a decorator, so its signature is that of the"
            " function beneath and may not be what it accepts: write the parameters out"
        )
    entry: Surface = {
        "form": form,
        "parameters": parameters_of(function, skip_first=skip_first),
    }
    returns = inspect.signature(function).return_annotation
    if returns is not inspect.Signature.empty:
        entry["returns"] = annotation_of(returns, f"{function.__name__}'s return")
    return entry


def is_ours(cls: type, root: str) -> bool:
    return cls.__module__ == root or cls.__module__.startswith(f"{root}.")


def our_classes(cls: type, root: str) -> list[type]:
    """The class and its ancestors that are ours, the most general first."""
    return [owner for owner in reversed(cls.__mro__) if is_ours(owner, root)]


def is_protocol(cls: type) -> bool:
    return bool(vars(cls).get("_is_protocol", False))


def kind_of(cls: type) -> str:
    if is_protocol(cls):
        return "protocol"
    if issubclass(cls, BaseException):
        return "exception"
    return "enum" if issubclass(cls, enum.Enum) else "class"


def constructor_of(cls: type, root: str) -> Surface | None:
    """The nearest `__init__` of ours; `None` when the class takes what a dependency gives it."""
    for owner in reversed(our_classes(cls, root)):
        init = vars(owner).get("__init__")
        if inspect.isfunction(init) and not is_protocol(owner):
            return {"parameters": parameters_of(init, skip_first=True)}
    return None


def member_of(value: object) -> Surface:
    if isinstance(value, (property, functools.cached_property)):
        descriptor = cast("Any", value)
        getter = descriptor.fget if isinstance(value, property) else descriptor.func
        returns = function_entry(getter, skip_first=True).get("returns", "")
        return {"kind": "property", "returns": returns}
    if isinstance(value, (classmethod, staticmethod)):
        wrapper = cast("Any", value)
        kind = "classmethod" if isinstance(value, classmethod) else "staticmethod"
        return {"kind": kind, **function_entry(wrapper.__func__, skip_first=kind == "classmethod")}
    if inspect.isfunction(value):
        return {"kind": "method", **function_entry(value, skip_first=True)}
    return {"kind": "attribute"}


def assigned_on_self(cls: type) -> set[str]:
    """The public names the class's own code assigns on `self`: an attribute nobody declares."""
    source = textwrap.dedent(inspect.getsource(cls))
    return {
        node.attr
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Store)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
        and not node.attr.startswith("_")
    }


def is_public(cls: type, name: str) -> bool:
    if name.startswith("_"):
        return name in PUBLIC_DUNDERS
    # pydantic's own `model_*`, and whatever else it sets on a model, is its surface, not ours.
    return not (issubclass(cls, BaseModel) and hasattr(BaseModel, name))


def members_of(cls: type, root: str) -> Surface:
    found: Surface = {}
    for owner in our_classes(cls, root):
        for name, value in vars(owner).items():
            if is_public(cls, name) and not (
                issubclass(cls, enum.Enum) and name in cls.__members__
            ):
                found[name] = member_of(value)
        for name, annotation in inspect.get_annotations(owner).items():
            if is_public(cls, name) and found.get(name, {}).get("kind") in (None, "attribute"):
                text = annotation_of(annotation, f"{owner.__name__}.{name}")
                found[name] = {"kind": "attribute", "annotation": text}
        for name in assigned_on_self(owner):
            if is_public(cls, name):
                found.setdefault(name, {"kind": "attribute"})
    return found


def alias_of(alias: object) -> str | None:
    if alias is None or isinstance(alias, str):
        return alias
    return text_of(alias)


def fields_of(model: type[BaseModel], root: str) -> Surface:
    declared: dict[str, object] = {}
    for owner in our_classes(model, root):
        declared.update(inspect.get_annotations(owner))
    found: Surface = {}
    for name, info in model.model_fields.items():
        row: Surface = {
            "annotation": annotation_of(declared.get(name), f"{model.__name__}.{name}"),
            "alias": alias_of(info.validation_alias),
        }
        if info.default_factory is not None:
            row["default"] = text_of(info.default_factory)
        elif not info.is_required():
            row["default"] = text_of(info.default)
        found[name] = row
    return found


def response_of(error: type) -> Surface:
    headers = cast("Mapping[str, str] | None", getattr(error, "response_headers", None))
    return {
        "status": getattr(error, "response_status", None),
        "detail": getattr(error, "response_detail", None),
        "headers": None if headers is None else dict(headers),
    }


def bases_of(cls: type, root: str, exported: Mapping[type, str]) -> list[str]:
    """Our ancestors a caller can import, then what our own classes name from elsewhere.

    Never a dependency's own chain, and only the top-level package of an outside base: both
    change between a dependency's versions.
    """
    ours = [exported[owner] for owner in cls.__mro__[1:] if owner in exported]
    outside = [
        f"{base.__module__.split('.')[0]}.{base.__name__}"
        for owner in reversed(our_classes(cls, root))
        for base in owner.__bases__
        if not is_ours(base, root) and base not in SILENT_BASES
    ]
    return ours + list(dict.fromkeys(outside))


def class_entry(cls: type, root: str, exported: Mapping[type, str]) -> Surface:
    entry: Surface = {
        "kind": kind_of(cls),
        "bases": bases_of(cls, root, exported),
        "members": members_of(cls, root),
    }
    if issubclass(cls, BaseModel):
        entry["fields"] = fields_of(cls, root)
        # A model's constructor is its fields; its members repeat them as bare attributes.
        entry["members"] = {
            name: member
            for name, member in entry["members"].items()
            if name not in cls.model_fields
        }
    elif not is_protocol(cls):
        entry["constructor"] = constructor_of(cls, root)
    if issubclass(cls, enum.Enum):
        entry["values"] = {name: text_of(each.value) for name, each in cls.__members__.items()}
    if issubclass(cls, BaseException) and hasattr(cls, "response_status"):
        entry["response"] = response_of(cls)
    return entry


def type_variable_entry(variable: TypeVar) -> Surface:
    bound = variable.__bound__
    variance = "covariant" if variable.__covariant__ else "invariant"
    if variable.__contravariant__:
        variance = "contravariant"
    return {
        "kind": "value",
        "type": "TypeVar",
        "bound": None if bound is None else getattr(bound, "__name__", str(bound)),
        "variance": variance,
    }


def value_entry(name: str, value: object) -> Surface:
    entry: Surface = {"kind": "value", "type": type(value).__name__}
    if name in UNRECORDED_VALUES:
        return entry
    if isinstance(value, Mapping):
        items = cast("Mapping[str, object]", value)
        entry["value"] = {key: text_of(item) for key, item in items.items()}
    else:
        entry["value"] = text_of(value)
    return entry


def read_names(names: Mapping[str, object], *, root: str) -> Surface:
    """The surface of each export. `root` is the module whose classes count as our own."""
    found: Surface = {}
    exported = {value: name for name, value in names.items() if isinstance(value, type)}
    for name, value in names.items():
        if isinstance(value, type):
            found[name] = class_entry(value, root, exported)
        elif isinstance(value, TypeVar):
            found[name] = type_variable_entry(value)
        elif inspect.isfunction(value):
            found[name] = {"kind": "function", **function_entry(value, skip_first=False)}
        else:
            found[name] = value_entry(name, value)
    return {"names": found}


def logger_names(package_directory: pathlib.Path) -> list[str]:
    """Read from the source, so the answer does not hang on which modules are imported yet."""
    found: set[str] = set()
    for path in sorted(package_directory.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and ast.unparse(node.func).endswith("getLogger"):
                name = node.args[0]
                found.add(str(name.value) if isinstance(name, ast.Constant) else ast.unparse(name))
    return sorted(found)


def package_surface() -> Surface:
    package = importlib.import_module(PACKAGE)
    openapi = importlib.import_module(f"{PACKAGE}._internal.openapi")
    names = {name: getattr(package, name) for name in package.__all__}
    return {
        **read_names(names, root=PACKAGE),
        "package": {
            "loggers": logger_names(pathlib.Path(cast("str", package.__file__)).parent),
            "openapi_security_schemes": [getattr(openapi, name) for name in SCHEME_NAMES],
        },
    }


def rendered(surface: Surface) -> bytes:
    text = json.dumps(surface, indent=1, sort_keys=True, ensure_ascii=True)
    return f"{text}\n".encode("ascii")


def _by_name(value: object) -> object:
    """A parameter list as one key for each parameter, so that a difference names it."""
    if not isinstance(value, dict):
        return value
    entry = cast("Surface", value)
    rows = entry.get("parameters")
    if not isinstance(rows, list):
        return entry
    named = {
        f"parameter {row['name']}": {key: item for key, item in row.items() if key != "name"}
        for row in cast("list[Surface]", rows)
    }
    return {**{key: item for key, item in entry.items() if key != "parameters"}, **named}


def _said(path: tuple[str, ...]) -> str:
    return " > ".join(part for index, part in enumerate(path) if (index, part) not in UNSAID)


def _order_change(old: object, new: object, where: str) -> list[str]:
    if not (isinstance(old, dict) and isinstance(new, dict)):
        return []
    before = [row["name"] for row in cast("Surface", old).get("parameters", [])]
    after = [row["name"] for row in cast("Surface", new).get("parameters", [])]
    kept_before = [name for name in before if name in after]
    kept_after = [name for name in after if name in before]
    if kept_before == kept_after:
        return []
    said = f"{', '.join(kept_before)!r} -> {', '.join(kept_after)!r}"
    return [f"changed: {where} > parameter order: {said}"]


def differences(old: object, new: object, path: tuple[str, ...] = ()) -> list[str]:
    """One line for each thing removed, added or changed between two surfaces."""
    where = _said(path)
    lines = _order_change(old, new, where)
    old, new = _by_name(old), _by_name(new)
    if not (isinstance(old, dict) and isinstance(new, dict)):
        if type(old) is type(new) and old == new:
            return lines
        return [*lines, f"changed: {where}: {old!r} -> {new!r}"]
    before, after = cast("Surface", old), cast("Surface", new)
    for key in sorted(before.keys() | after.keys()):
        if key not in after:
            lines.append(f"removed: {_said((*path, key))}")
        elif key not in before:
            lines.append(f"added: {_said((*path, key))}")
        else:
            lines += differences(before[key], after[key], (*path, key))
    return lines


def failure(committed: bytes, built: Surface) -> str:
    """What the test says when the committed file is not the surface that was built."""
    lines = differences(json.loads(committed), built)
    shown = lines[:MAX_LINES] or ["no name or value differs, only the file's layout"]
    if len(lines) > MAX_LINES:
        shown.append(f"... and {len(lines) - MAX_LINES} more")
    return "\n".join(
        [
            f"The public surface of {PACKAGE} is not what tests/{SURFACE_FILE.name} records:",
            *(f"  {line}" for line in shown),
            "",
            "If the change is not meant, undo it. If it is meant:",
            f"  1. run `{COMMAND}` and commit the file;",
            (
                '  2. add a CHANGELOG.md entry under "Unreleased". A removed or renamed name or'
                ' parameter, or a changed default, needs its entry under "Upgrade notes".'
            ),
        ]
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rewrite tests/public_surface.json.")
    parser.parse_args(argv)
    built = package_surface()
    SURFACE_FILE.write_bytes(rendered(built))
    print(f"wrote {SURFACE_FILE.name}: {len(built['names'])} public names")
    return 0


if __name__ == "__main__":
    sys.exit(main())
