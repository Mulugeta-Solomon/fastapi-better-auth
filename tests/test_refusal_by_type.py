"""A refusal, and an exception group, is known by its type, as an `except` clause knows it.

`isinstance` also believes an error's own `__class__`, which any class can answer with another. An
ordinary error that only claims to be a refusal is an accident like any other: it is contained, with
the uniform answer and one record with its stack. These rows raise such errors at each of the four
places that contain one, bare and as a task group's one leaf, and hold `UnavailablePolicy` to the
same rule on its own. An error whose type really is a refusal's keeps its path, whatever its
`__class__` answers.
"""

from __future__ import annotations

import ast
import importlib
import pathlib
from typing import Any, cast

import pytest

from fastapi_better_auth import (
    AuthorizationRefused,
    AuthServiceUnavailable,
    BetterAuthError,
    ConfigurationError,
    InvalidCredential,
    SessionError,
    SessionRevoked,
)
from fastapi_better_auth._internal import containment
from fastapi_better_auth._internal.containment import GROUP_TYPES, unwrapped
from fastapi_better_auth._internal.unavailable import (
    AuthServiceUnavailable503,
    UnavailablePolicy,
)
from tests.test_memory_contained import (
    GROUPED,
    PLACES,
    Failing,
    contained,
    in_a_group,
    left_the_gate,
    left_the_request,
    once_raised,
)

INTERNAL = pathlib.Path(containment.__file__).resolve().parent
RETRY_AFTER = 7
OPT_IN: dict[str, Any] = {"unavailable_status": 503, "unavailable_retry_after": RETRY_AFTER}
DEFAULT = UnavailablePolicy(retry_after=None)
OPTED_IN = UnavailablePolicy(retry_after=RETRY_AFTER)


class OnlyClaims(Exception):
    """An ordinary error whose `__class__` answers `claimed`."""

    def __init__(self, claimed: type[BaseException]) -> None:
        super().__init__()
        self.claimed = claimed

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return self.claimed


class OnlyClaimsWithMembers(OnlyClaims):
    """One that claims to be a group, and has the `exceptions` a group has."""

    def __init__(self, *members: Exception) -> None:
        super().__init__(GROUP_TYPES[0])
        self.exceptions = members


class RevokedThatDeniesIt(SessionRevoked):
    """A real refusal whose `__class__` answers an ordinary error's."""

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return RuntimeError


class RefusedThatDeniesIt(AuthorizationRefused):
    """A rule's real refusal whose `__class__` answers an ordinary error's."""

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return RuntimeError


class UnavailableThatClaimsThe503(AuthServiceUnavailable):
    """A real `AuthServiceUnavailable` whose `__class__` answers the 503 form's."""

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return AuthServiceUnavailable503


CLAIMS: dict[str, tuple[type[BaseException], dict[str, Any]]] = {
    "the base error": (BetterAuthError, {}),
    "a session refusal": (SessionError, {}),
    "a rule's refusal": (AuthorizationRefused, {}),
    "unavailable": (AuthServiceUnavailable, {}),
    "unavailable, with the 503 opted in": (AuthServiceUnavailable, OPT_IN),
    "the 503 form": (AuthServiceUnavailable503, {}),
}


# ---------------------------------------------------------------- at the four places


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("claim", list(CLAIMS))
@GROUPED
async def test_an_error_that_only_claims_to_be_a_refusal_is_contained_with_its_stack(
    place: str, claim: str, grouped: bool
) -> None:
    claimed, options = CLAIMS[claim]
    error = once_raised(OnlyClaims(claimed))
    assert isinstance(error, claimed) and not issubclass(type(error), claimed)
    raised = in_a_group(error) if grouped else error

    record = await contained(place, raised, "OnlyClaims", **options)

    assert record.logged is raised
    assert record.record_traceback


@pytest.mark.anyio
@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("policy", [{}, OPT_IN], ids=["the default", "the 503 opted in"])
@GROUPED
async def test_an_error_that_only_claims_to_be_a_group_is_contained_as_itself(
    place: str, policy: dict[str, Any], grouped: bool
) -> None:
    """It has an `exceptions` that holds one refusal, which is not read as its answer."""
    honoured = (
        ConfigurationError("not raised")
        if place == "extract"
        else AuthServiceUnavailable(reason="not raised")
    )
    error = OnlyClaimsWithMembers(honoured)
    assert isinstance(error, GROUP_TYPES) and not issubclass(type(error), GROUP_TYPES)
    raised = in_a_group(error) if grouped else error

    record = await contained(place, raised, "OnlyClaimsWithMembers", **policy)

    assert record.logged is raised
    assert record.record_traceback


@pytest.mark.parametrize(
    "error",
    [OnlyClaims(GROUP_TYPES[0]), OnlyClaimsWithMembers(SessionRevoked(reason="not raised"))],
    ids=["bare", "with members"],
)
def test_only_a_real_group_is_unwrapped(error: Exception) -> None:
    assert unwrapped(error) is error
    assert unwrapped(in_a_group(error)) is error


@pytest.mark.anyio
@pytest.mark.parametrize("place", ["verify", "predicate", "lookup"])
@GROUPED
async def test_a_real_refusal_keeps_its_path_whatever_its_class_answers(
    place: str, grouped: bool
) -> None:
    refusal = (
        RevokedThatDeniesIt(reason="revoked on purpose")
        if place == "verify"
        else RefusedThatDeniesIt(status_code=403, detail="not this organization")
    )
    raised = in_a_group(refusal) if grouped else refusal

    if place == "verify":
        left = await left_the_request(Failing(place, raised))
    else:
        left = await left_the_gate(place, raised)

    assert left is refusal


# ---------------------------------------------------------------- the policy on its own


@pytest.mark.parametrize("policy", [DEFAULT, OPTED_IN], ids=["the default", "the opt-in"])
@pytest.mark.parametrize("claimed", [AuthServiceUnavailable, AuthServiceUnavailable503])
def test_the_policy_replaces_no_error_that_only_claims_to_be_unavailable(
    policy: UnavailablePolicy, claimed: type[BaseException]
) -> None:
    assert policy.replacing(OnlyClaims(claimed)) is None


def test_the_default_policy_leaves_a_refusal_that_only_claims_to_be_the_503_form() -> None:
    assert DEFAULT.replacing(UnavailableThatClaimsThe503(reason="the store is away")) is None


def test_the_policy_still_replaces_what_really_is_unavailable() -> None:
    plain = AuthServiceUnavailable(reason="the store is away")
    loud = AuthServiceUnavailable503(reason="the store is away", retry_after=1)

    opted = OPTED_IN.replacing(plain)
    default = DEFAULT.replacing(loud)

    assert (type(opted), type(default)) == (AuthServiceUnavailable503, AuthServiceUnavailable)
    assert opted is not None and default is not None
    assert (opted.reason, default.reason) == ("the store is away", "the store is away")
    assert DEFAULT.replacing(plain) is None
    assert OPTED_IN.replacing(InvalidCredential(reason="not unavailable")) is None


# ---------------------------------------------------------------- the source

GUIDE = (
    "`isinstance` believes an error's own `__class__`. Ask `containment.caught_as`, which asks the"
    " type as an `except` clause does"
)


def asks_the_instance(source: str, names: dict[str, Any]) -> list[str]:
    """Every `isinstance` in `source` whose classes are exceptions: by value where the module
    knows them (`names`), else by the annotation of the parameter that carries them."""
    tree = ast.parse(source)
    annotated = {
        each.arg: ast.unparse(each.annotation)
        for each in ast.walk(tree)
        if isinstance(each, ast.arg) and each.annotation is not None
    }

    def exceptions(classes: ast.expr) -> bool:
        try:
            value: Any = eval(ast.unparse(classes), dict(names))
        except NameError as unknown:
            return "BaseException" in annotated.get(str(unknown.name), "")
        kinds = cast("tuple[object, ...]", value if type(value) is tuple else (value,))
        return any(isinstance(kind, type) and issubclass(kind, BaseException) for kind in kinds)

    return [
        ast.unparse(node)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) == "isinstance"
        and exceptions(node.args[1])
    ]


def test_no_module_asks_isinstance_whether_an_error_is_a_refusal_or_a_group() -> None:
    package = containment.__name__.rpartition(".")[0]
    found: dict[str, list[str]] = {}
    for path in sorted(INTERNAL.rglob("*.py")):
        parts = path.relative_to(INTERNAL).with_suffix("").parts
        module = importlib.import_module(".".join((package, *parts)))
        found[path.name] = asks_the_instance(path.read_text(encoding="utf-8"), vars(module))

    assert len(found) > 40, "the modules were not found"
    assert {file: calls for file, calls in found.items() if calls} == {}, GUIDE


def test_the_source_rule_sees_a_class_a_tuple_and_a_parameter() -> None:
    source = (
        "def decide(leaf, honoured: tuple[type[BaseException], ...], kind: type[int]):\n"
        "    return (isinstance(leaf, Refusal), isinstance(leaf, HONOURED),\n"
        "        isinstance(leaf, (int, Refusal)), isinstance(leaf, honoured),\n"
        "        isinstance(leaf, int), isinstance(leaf, kind),\n"
        "        issubclass(type(leaf), Refusal))\n"
    )
    names = {"Refusal": SessionError, "HONOURED": (SessionError, BetterAuthError)}

    assert asks_the_instance(source, names) == [
        "isinstance(leaf, Refusal)",
        "isinstance(leaf, HONOURED)",
        "isinstance(leaf, (int, Refusal))",
        "isinstance(leaf, honoured)",
    ]
