"""Declared dependency floors that exist for a security reason, pinned so nobody lowers one.

A floor in `pyproject.toml` is the only thing standing between a fresh install and a version
of a dependency with a known hole in it: the lockfile binds this repository's own runs, and a
consumer resolving `fastapi-better-auth-bridge` gets whatever the *requirement* permits. So the
requirement is what is asserted here, read out of the published metadata as text.

Python 3.10 ships no `tomllib`, and this suite runs on 3.10 - hence a regex over the dependency
line rather than a parse. `test_the_floor_reader_is_a_live_instrument` proves the reader in both
directions, because a matcher that quietly matched nothing would pass this file by vacuum.
"""

from __future__ import annotations

import pathlib
import re

import pytest

PYPROJECT = pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml"

PYJWT_FLOOR = (2, 15, 0)
"""The first PyJWT release with no known hole in the parse path this library calls.

Below 2.12.0 a token declaring unknown `crit` extensions is accepted (CVE-2026-32597). 2.14.0
is a security release whose fixes include nested and malformed JWS input and compact-encoding
checks, both inside `jwt.decode`. 2.15.0 wraps the `RecursionError` a deeply nested token
raises in `DecodeError`, so the parser's own failure is a refusal like any other.
"""


def _declared_floor(pyproject: str, distribution: str) -> tuple[int, ...]:
    """The `>=` lower bound the dependency list declares for `distribution`, as a tuple."""
    pattern = rf'"{re.escape(distribution)}>=(?P<floor>[0-9][0-9.]*)[^"]*"'
    found = re.search(pattern, pyproject)
    assert found is not None, f"no >= floor is declared for {distribution}"
    return tuple(int(part) for part in found.group("floor").split("."))


def test_the_pyjwt_floor_excludes_the_releases_with_known_holes() -> None:
    """Every PyJWT below `PYJWT_FLOOR` has a known hole in the path this library calls. The
    lockfile binds only this repository's own runs; a consumer gets whatever this requirement
    allows, so the requirement is the fix.
    """
    declared = _declared_floor(PYPROJECT.read_text(encoding="utf-8"), "pyjwt[crypto]")

    assert declared >= PYJWT_FLOOR, (
        f"pyjwt[crypto] is declared >={'.'.join(map(str, declared))}, which permits a release"
        f" with a known hole (see PYJWT_FLOOR); the floor is {'.'.join(map(str, PYJWT_FLOOR))}"
    )


SQLALCHEMY_FLOOR = (2, 0, 38)
"""The first SQLAlchemy release whose cancelled asyncio connection always leaves the server.

Two reasons, from two releases. `SqlAlchemySessionStore` cancels an abandoned lookup's database
call once, so that SQLAlchemy can close the connection in order - which is where asyncpg sends the
server its cancel request. Before 2.0.24 `terminate()` aborts the socket at once, the cancel
request never goes out, and Postgres keeps the abandoned statement running, holding a backend and
any lock it waits on (F20).

From 2.0.38 `terminate()` also shields asyncpg's own close. Before it, the store's backstop - the
second cancellation of a call whose clean-up does not end against a server that stopped answering -
cancels that close, and asyncpg below 0.32 then never drops the transport: the socket stays open
and the backend stays on the server, idle in a transaction, until the process exits. Measured
against a paused Postgres: left behind on 2.0.24, 2.0.30, 2.0.36 and 2.0.37 with asyncpg 0.30.0,
and on 2.0.24 with 0.31.0; clean on 2.0.38, 2.0.39, 2.0.40 and 2.1.9 with 0.30.0, and on 2.1.9
with 0.31.0. Nothing in this library can make an older release do either.
"""

SQLALCHEMY = "sqlalchemy[asyncio]"
SQLALCHEMY_DECLARATIONS = 2
"""The `[sqlalchemy]` extra a consumer installs, and the dev group every lane of ours runs."""


def _declared_floors(pyproject: str, distribution: str) -> list[tuple[int, ...]]:
    """Every `>=` lower bound declared for `distribution`, in the order they appear."""
    pattern = rf'"{re.escape(distribution)}>=(?P<floor>[0-9][0-9.]*)[^"]*"'
    return [
        tuple(int(part) for part in found.group("floor").split("."))
        for found in re.finditer(pattern, pyproject)
    ]


def test_the_sqlalchemy_floor_lets_an_abandoned_lookup_leave_nothing_on_the_server() -> None:
    """Both declarations: the extra is what a consumer resolves, and the dev group is what the
    declared-floors lane installs to prove the suite at that floor."""
    declared = _declared_floors(PYPROJECT.read_text(encoding="utf-8"), SQLALCHEMY)

    assert len(declared) == SQLALCHEMY_DECLARATIONS, f"{SQLALCHEMY} is declared {declared}"
    for floor in declared:
        assert floor >= SQLALCHEMY_FLOOR, (
            f"{SQLALCHEMY} is declared >={'.'.join(map(str, floor))}, which permits a release"
            " that leaves a cancelled connection's statement or backend on the server"
            f" (see SQLALCHEMY_FLOOR); the floor is {'.'.join(map(str, SQLALCHEMY_FLOOR))}"
        )


TRUSTSTORE_FLOOR = (0, 10, 5)
"""The first truststore release without GHSA-pmqj-r2x2-vx88.

Below it, connections opened at once on one TLS context can leave certificate verification switched
off on that context for good, on Windows and macOS. `Httpx2Transport` sends every connection of both
of its clients through one context. `httpx2` asks only for `truststore>=0.10`, so the extra has to
ask for this itself.
"""

ANYIO_FLOOR = (4, 15)
"""The oldest anyio whose `CapacityLimiter` keeps, on asyncio, the two promises this library makes
with it: a slot that comes back goes to the next in line, and no more calls run than the limit.

4.9 and older can lose the first, 4.14.1 and older the second; `tests/test_limiter_queue.py` holds
both, and was run on 4.5.0, 4.10.0, 4.14.1 and 4.15.0. It is also above 4.5, which httpx2 2.3.0 to
2.6.0 need (`fast_acquire=` of `anyio.Lock`) and ask for only in httpcore2's own `asyncio` extra.
"""

HTTPX2_FLOOR = (2, 3, 0)
"""The first httpx2 release for which `SECURITY.md` is true of the certificates it checks against
(the operating system's) and of `trust_env=False` keeping it from reading `SSLKEYLOGFILE`. 2.2.0
uses `certifi`'s bundle and writes the key log either way. Both were run on both releases.
"""

HTTPX2_DECLARATIONS = 2
"""The `[httpx2]` extra, and the dev group the declared-floors lane installs."""


def _extra(pyproject: str, name: str) -> str:
    """The requirements one extra declares, as written: what a consumer who names it resolves."""
    table = pyproject.partition("[project.optional-dependencies]\n")[2].partition("\n[")[0]
    found = re.search(rf"^{re.escape(name)} = \[(?P<body>[^]]*)\]$", table, re.MULTILINE)
    assert found is not None, f"no [{name}] extra is declared"
    return found.group("body")


def test_the_httpx2_extra_excludes_the_truststore_that_can_switch_verification_off() -> None:
    declared = _declared_floor(
        _extra(PYPROJECT.read_text(encoding="utf-8"), "httpx2"), "truststore"
    )

    assert declared >= TRUSTSTORE_FLOOR, (
        f"truststore is declared >={'.'.join(map(str, declared))}, which permits a release that can"
        " leave certificate verification off (see TRUSTSTORE_FLOOR); the floor is"
        f" {'.'.join(map(str, TRUSTSTORE_FLOOR))}"
    )


def test_the_anyio_floor_is_one_whose_limiter_keeps_its_promises() -> None:
    declared = _declared_floors(PYPROJECT.read_text(encoding="utf-8"), "anyio")

    assert len(declared) == 1, f"anyio is declared {declared}"
    assert declared[0] >= ANYIO_FLOOR, (
        f"anyio is declared >={'.'.join(map(str, declared[0]))}, which permits a release whose"
        " limiter can strand a queue or run one call too many (see ANYIO_FLOOR); the floor is"
        f" {'.'.join(map(str, ANYIO_FLOOR))}"
    )


def test_the_httpx2_floor_is_a_release_security_md_describes() -> None:
    pyproject = PYPROJECT.read_text(encoding="utf-8")
    declared = _declared_floors(pyproject, "httpx2")

    assert _declared_floor(_extra(pyproject, "httpx2"), "httpx2") in declared
    assert len(declared) == HTTPX2_DECLARATIONS, f"httpx2 is declared {declared}"
    for floor in declared:
        assert floor >= HTTPX2_FLOOR, (
            f"httpx2 is declared >={'.'.join(map(str, floor))}, which permits a release SECURITY.md"
            f" is untrue of (see HTTPX2_FLOOR); the floor is {'.'.join(map(str, HTTPX2_FLOOR))}"
        )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('"pyjwt[crypto]>=2.15.0",', (2, 15, 0)),
        ('"pyjwt[crypto]>=2.10",', (2, 10)),
        ('"pyjwt[crypto]>=3",', (3,)),
        ('"pyjwt[crypto]>=2.15.0,<3",', (2, 15, 0)),
    ],
    ids=["patched", "vulnerable", "major-only", "with-a-ceiling"],
)
def test_the_floor_reader_is_a_live_instrument(line: str, expected: tuple[int, ...]) -> None:
    """A guard that reads nothing passes by vacuum; this is the reader firing on planted text."""
    assert _declared_floor(line, "pyjwt[crypto]") == expected


def test_the_floors_reader_sees_every_declaration() -> None:
    """A reader that stopped at the first match would let the second declaration drift alone."""
    text = f'"{SQLALCHEMY}>=2.0.24",\n    "{SQLALCHEMY}>=2.0",\n    "sqlalchemy>=1.4",'
    assert _declared_floors(text, SQLALCHEMY) == [(2, 0, 24), (2, 0)]


def test_the_extra_reader_reads_the_extra_it_is_asked_for_and_nothing_else() -> None:
    """The dev group and the other extras declare the same names, and none of them is the extra."""
    text = (
        '[project.optional-dependencies]\na = ["x>=1"]\nb = ["x>=2", "y>=3"]\n'
        '\n[dependency-groups]\nc = ["x>=9"]\n'
    )

    assert _extra(text, "b") == '"x>=2", "y>=3"'
    with pytest.raises(AssertionError, match="no \\[c\\] extra"):
        _extra(text, "c")


def test_a_dependency_with_no_declared_floor_fails_loudly() -> None:
    """The other direction: a requirement that lost its `>=` must not read as satisfied."""
    with pytest.raises(AssertionError):
        _declared_floor('"pyjwt[crypto]",', "pyjwt[crypto]")
