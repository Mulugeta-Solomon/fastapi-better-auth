"""The rule the source keeps beside the clean-up of `own_frames.py`.

Before a contained accident is logged, this library empties its own finished frames on the
traceback. Below Python 3.13 it leaves a coroutine's and a generator's frame alone, because
clearing one that is only suspended closes it. So in `src/`:

* there is no generator expression: it runs in a generator's frame, which holds the value it is
  on. A list comprehension has a plain frame below 3.12 and none of its own from 3.12;
* a coroutine or a generator makes no call, awaits nothing and enters no `with` outside the body
  and the handlers of a `try` that has a `finally`, which is where it drops what it was handed. In
  the `finally` itself a call comes after the last drop: one that raises skips what follows it.
  What a `finally` drops is not read here: the rows of `test_logged_own_frames.py` are for that.

A function is exempt by name, with what it holds there and how many places the exemption covers. One
place more or one less fails here, so what is added to an exempt function is read against its
reason, and the tables stay true.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator

import pytest

from tests.test_memory_tripwire import Function, functions, src_functions

GENERATOR_GUIDE = (
    "a generator expression runs in a generator's frame, which is left alone while an accident is"
    " logged below Python 3.13. Write a list comprehension, or name the function in"
    " GENERATOR_EXPRESSIONS with what it walks if that is nothing a request carries"
)
CALL_GUIDE = (
    "a coroutine's frame is left alone while an accident is logged below Python 3.13, so an error"
    " from a call no `finally` covers leaves with everything the frame holds. Move the call inside"
    " the `try` whose `finally` drops those locals, or name the function in UNCOVERED_CALLS with"
    " what it holds there if that is nothing a request carries"
)

COUNT_GUIDE = (
    "an exempt function changed. If a place was added, read what the frame holds there: write it as"
    " an unlisted function would have to, or, if the reason beside the entry is true of it too,"
    " raise the count. If one went, lower the count, and take the entry out at none"
)

COLUMNS = "column names"
CONFIGURED = "configuration, read while the application is built"
REVERSED = "run by the code that reverses the view; nothing in this package does"
PROBE = "the readiness probe's own request, which carries no credential"
QUEUE = "its place in the queue"
RELEASES = "the lock it releases, and the error that ended the `async with` block"
CLIENT = "a client it closes"
LEAVES = "a client it closes, and the error that ended the `async with` block"
REQUEST = "the request itself, handed on to `_authenticate`"
CONNECTION = "the connection it closes, no parameter and no row"
SCHEMA = "table and column names, and a connection no lookup has used"
Named = tuple[str, str]
Exempt = tuple[int, str]

GENERATOR_EXPRESSIONS: dict[Named, Exempt] = {
    ("construction.py", "_reject_collision"): (1, CONFIGURED),
    ("construction.py", "validated_verifiers"): (1, CONFIGURED),
    ("cookie_verifier.py", "CookieVerifier._observe_session_data"): (1, "cookie names, no value"),
    ("core.py", "_nothing_presented"): (1, CONFIGURED),
    ("csrf.py", "_encoded"): (1, CONFIGURED),
    ("diagnostics.py", "drifted"): (1, COLUMNS),
    ("errors.py", "_field_breach"): (2, "the headers an application put on its own refusal"),
    ("errors.py", "_text_pairs"): (1, "the headers an application put on its own refusal"),
    ("frozen.py", "ReadOnlyMapping.__repr__"): (1, "a row's keys, no value"),
    ("frozen.py", "_Items.__reversed__"): (1, REVERSED),
    ("frozen.py", "_Values.__reversed__"): (1, REVERSED),
    ("jwks.py", "JwksClient._parsed"): (1, "published keys"),
    ("labels.py", "_base"): (1, CONFIGURED),
    ("models.py", "_reject_unusable_id"): (1, "an id, not a credential"),
    ("openapi.py", "_reject_name_collision"): (1, CONFIGURED),
    ("openapi.py", "schemes_for"): (1, CONFIGURED),
    ("parsing.py", "_location"): (1, "a field's path, no value"),
    ("remote_config.py", "validated_base_path"): (1, CONFIGURED),
    ("sql_widths.py", "_mysql_range"): (1, "column types"),
    ("sqlalchemy_core.py", "_accepted"): (3, COLUMNS),
    ("sqlalchemy_core.py", "_extras"): (1, COLUMNS),
    ("sqlalchemy_core.py", "plan_for"): (2, COLUMNS),
    ("sqlalchemy_core.py", "reflected"): (1, COLUMNS),
    ("urls.py", "_as_text"): (1, CONFIGURED),
}
"""Every function with a generator expression: how many, and what they walk."""

UNCOVERED_CALLS: dict[Named, Exempt] = {
    ("authz.py", "granted"): (
        11,
        "the verified session, and what the application's lookup answered",
    ),
    ("cookie_verifier.py", "CookieVerifier._looked_up_user"): (1, "a user id, not a credential"),
    ("core.py", "BetterAuth._require.<locals>.require"): (
        1,
        "calls only when the session is `None`",
    ),
    ("core.py", "BetterAuth._resolve.<locals>.documented"): (2, REQUEST),
    ("core.py", "BetterAuth._resolve.<locals>.resolve"): (2, REQUEST),
    ("core.py", "BetterAuth.lifespan"): (2, "the application object"),
    ("httpx_transports.py", "_HttpxFamilyTransport.__aexit__"): (2, LEAVES),
    ("httpx_transports.py", "_HttpxFamilyTransport._fetch"): (
        2,
        "the method, the URL and the error's name: its `finally` has dropped the rest",
    ),
    ("httpx_transports.py", "_capped"): (
        2,
        "`_fetch` answers every error here with one of its own",
    ),
    ("jwks.py", "JwksClient._fetched"): (5, "published keys"),
    ("jwks.py", "JwksClient._refresh"): (2, "published keys"),
    ("jwks.py", "JwksClient._stale_hit"): (2, "a key id and published keys"),
    ("jwks.py", "JwksClient.key_for"): (13, "a key id and published keys"),
    ("jwks.py", "JwksClient.prove"): (16, "what the answer lacks, or an error's class; no key id"),
    ("jwt_verifier.py", "JwtVerifier._key_for"): (7, "a key id and a fingerprint"),
    ("newest_first.py", "NewestFirstLock.__aenter__"): (2, QUEUE),
    ("newest_first.py", "NewestFirstLock.__aexit__"): (1, RELEASES),
    ("newest_first.py", "NewestFirstLock.acquire"): (7, QUEUE),
    ("newest_first.py", "NewestThenOldestLock.acquire"): (
        7,
        "its place in the queue, and its task's id",
    ),
    ("redis_store.py", "read_a_watermark"): (7, "a made-up user id"),
    ("redis_store.py", "RedisSessionStore.__aexit__"): (2, LEAVES),
    ("redis_store.py", "RedisSessionStore.aclose"): (2, CLIENT),
    ("remote_probe.py", "_advise"): (10, "a made-up token"),
    ("remote_probe.py", "run_probe"): (
        6,
        "digests of the cookie names the bare answer set, and the secrets, which show no value",
    ),
    ("remote_verifier.py", "RemoteVerifier._acquire"): (6, "a limiter"),
    ("remote_verifier.py", "RemoteVerifier._attempt_probe"): (6, PROBE),
    ("remote_verifier.py", "RemoteVerifier._ready"): (7, PROBE),
    ("sqlalchemy_store.py", "CoreStore._ready"): (4, SCHEMA),
    ("sqlalchemy_store.py", "SqlAlchemySessionStore._bounded"): (
        11,
        "the bound's own settings, sent before the lookup",
    ),
    ("sqlalchemy_store.py", "SqlAlchemySessionStore._columns"): (2, SCHEMA),
    ("sqlalchemy_store.py", "SqlAlchemySessionStore._inspected"): (2, SCHEMA),
    ("sqlalchemy_store.py", "_closed_again"): (2, CONNECTION),
    ("sqlalchemy_store.py", "_returned"): (4, CONNECTION),
    ("store_proof.py", "prove"): (7, "a made-up token"),
    ("sync_store.py", "SyncStoreAdapter._columns"): (3, SCHEMA),
    ("task_handoff.py", "TaskHandoff.settled"): (3, "tasks, none of which it reads"),
}
"""Every coroutine and generator that runs code no `finally` covers: in how many places (a call,
an `await`, a `with`, an `async for`), and what it holds there."""


def _beneath(node: ast.AST) -> Iterator[ast.AST]:
    """What runs in the same frame as `node`. Of a function defined there that is its decorators
    and its defaults: its body is a function of its own."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        yield from ast.iter_child_nodes(node)
        return
    yield from node.args.defaults
    yield from (default for default in node.args.kw_defaults if default is not None)
    if not isinstance(node, ast.Lambda):
        yield from node.decorator_list


def _own(node: ast.AST) -> Iterator[ast.AST]:
    yield node
    for child in _beneath(node):
        yield from _own(child)


def _up_to_the_last_drop(finalbody: list[ast.stmt]) -> list[ast.stmt]:
    drops = [at for at, each in enumerate(finalbody) if isinstance(each, (ast.Assign, ast.Delete))]
    return finalbody[: drops[-1] + 1] if drops else []


def _uncovered(node: ast.AST) -> Iterator[ast.AST]:
    """`_own`, less the body and the handlers of every `try` that has a `finally`, and less what
    that `finally` does once it has dropped the last of its locals."""
    if isinstance(node, ast.Try) and node.finalbody:
        for statement in (*node.orelse, *_up_to_the_last_drop(node.finalbody)):
            yield from _uncovered(statement)
        return
    yield node
    for child in _beneath(node):
        yield from _uncovered(child)


def generator_expressions(function: Function) -> list[int]:
    return [
        node.lineno
        for statement in function.node.body
        for node in _own(statement)
        if isinstance(node, ast.GeneratorExp)
    ]


SUSPENDS = (ast.Yield, ast.YieldFrom)
RUNS_CODE = (ast.Call, ast.Await, ast.With, ast.AsyncWith, ast.AsyncFor)


def uncovered_calls(function: Function) -> list[int]:
    """Where a coroutine or a generator runs other code with no `finally` to cover it: one line
    number for each place, so a line with two of them is there twice."""
    body = function.node.body
    suspends = isinstance(function.node, ast.AsyncFunctionDef) or any(
        isinstance(node, SUSPENDS) for statement in body for node in _own(statement)
    )
    if not suspends:
        return []
    return [
        node.lineno
        for statement in body
        for node in _uncovered(statement)
        if isinstance(node, RUNS_CODE)
    ]


FOUND = src_functions()


def test_no_generator_expression_walks_what_a_request_carries() -> None:
    found = {name: lines for name, each in FOUND.items() if (lines := generator_expressions(each))}
    unnamed = {name: found[name] for name in found.keys() - GENERATOR_EXPRESSIONS.keys()}
    assert unnamed == {}, GENERATOR_GUIDE


def test_no_coroutine_runs_code_that_no_finally_covers() -> None:
    found = {name: lines for name, each in FOUND.items() if (lines := uncovered_calls(each))}
    unnamed = {name: found[name] for name in found.keys() - UNCOVERED_CALLS.keys()}
    assert unnamed == {}, CALL_GUIDE


def miscounted(
    table: dict[Named, Exempt], places: Callable[[Function], list[int]]
) -> dict[Named, str]:
    """The entries whose function has more places than the table says, or fewer, or none."""
    wrong: dict[Named, str] = {}
    for name, (count, _) in table.items():
        lines = places(FOUND[name]) if name in FOUND else []
        if len(lines) != count:
            wrong[name] = f"the table says {count}, the function has {len(lines)}: lines {lines}"
    return wrong


def test_every_exemption_covers_as_many_places_as_it_says() -> None:
    assert miscounted(GENERATOR_EXPRESSIONS, generator_expressions) == {}, COUNT_GUIDE
    assert miscounted(UNCOVERED_CALLS, uncovered_calls) == {}, COUNT_GUIDE


def judged(source: str) -> tuple[list[int], list[int]]:
    [first, *_] = functions(ast.parse(source), "made_up.py")
    return generator_expressions(first), uncovered_calls(first)


JUDGED: list[tuple[str, tuple[list[int], list[int]]]] = [
    ("def f(x):\n return tuple(y for y in x)", ([2], [])),
    ("def f(x):\n return [y for y in x]", ([], [])),
    ("def f(x):\n return g(x)", ([], [])),
    ("def f(x):\n def g():\n  return tuple(y for y in x)\n return g", ([], [])),
    ("async def f(x):\n y = g()\n try:\n  return y\n finally:\n  del x", ([], [2])),
    ("async def f(x):\n y = 1\n try:\n  return g()\n finally:\n  del x", ([], [])),
    ("async def f(x):\n return await x", ([], [2])),
    ("async def f(x):\n async with x:\n  return 1", ([], [2])),
    ("async def f(x):\n return x", ([], [])),
    ("async def f(x):\n if x:\n  raise E(1)\n try:\n  pass\n finally:\n  del x", ([], [3])),
    ("def f(x):\n g(x)\n yield x", ([], [2])),
    ("async def f(x):\n try:\n  g(x)\n except E:\n  del x", ([], [3])),
    ("async def f(x):\n try:\n  pass\n except E:\n  g(x)\n finally:\n  del x", ([], [])),
    ("async def f(x):\n try:\n  pass\n finally:\n  del x\n g()", ([], [6])),
    ("async def f(x):\n try:\n  pass\n finally:\n  g()\n  del x", ([], [5])),
    ("async def f(x):\n try:\n  pass\n finally:\n  del x\n  g()", ([], [])),
    ("async def f(x):\n if x:\n  try:\n   g(x)\n  finally:\n   del x", ([], [])),
    ("async def f(x):\n def g(a=h(x), *, b=h(x)):\n  k(a)", ([], [2, 2])),
    ("async def f(x):\n @h(x)\n def g():\n  k()", ([], [2])),
    ("async def f(x):\n return lambda a=h(x): k(a)", ([], [2])),
    ("def f(x):\n def g(a=tuple(y for y in x)):\n  pass", ([2], [])),
]


@pytest.mark.parametrize(
    ("source", "expected"),
    JUDGED,
    ids=[
        "a generator expression",
        "a list comprehension",
        "a call in a plain function",
        "one in a function within",
        "a call before the try",
        "a call inside it",
        "an await and no try",
        "a context manager and no try",
        "no call at all",
        "a call in a branch before the try",
        "a generator function's call",
        "a call in a try with no finally",
        "a call in a handler of one that has it",
        "a call after the finally",
        "a call in the finally before a drop",
        "a call in the finally after the last",
        "a covered call in a branch",
        "a default of a function within",
        "a decorator of a function within",
        "a default of a lambda",
        "a generator expression in a default",
    ],
)
def test_the_rule_itself(source: str, expected: tuple[list[int], list[int]]) -> None:
    assert judged(source) == expected
