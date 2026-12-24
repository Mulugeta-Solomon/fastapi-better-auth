"""The two SQL stores publish their engine and their statement bound, and a `CookieVerifier` says
so once when that bound cannot do its work (#206).

A bound that is not below `lookup_timeout` never ends a statement before the request has given up
on it, and the two numbers are set in different places. `store.statement_timeout` and
`store.engine` let an application test the pair; the `WARNING` covers one that does not. Only this
library's two stores are read: somebody else's `statement_timeout` may mean anything, and reading
it would run their code.

No server is reached. Building a Postgres engine opens no connection; a case that needs a driver
skips where it is absent.
"""

from __future__ import annotations

import logging
import pathlib
from collections.abc import Iterator
from typing import Any, NoReturn

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from fastapi_better_auth import (
    ConfigurationError,
    CookieVerifier,
    CsrfDisabled,
    SqlAlchemySessionStore,
    SyncStoreAdapter,
)
from tests.cookies import SECRET, FakeStore
from tests.log_hygiene import LIBRARY_LOGGER, broken_log_filter, capturing, rendered
from tests.stores import (
    SYNC_DRIVERS,
    TOKEN,
    async_engine,
    build_schema,
    postgres_engine,
    sync_engine,
    sync_postgres_engine,
)

USERNAME = "bridge-user"
PASSWORD = "pw-Hunter2-sekrit"
HOST = "db-host.invalid"
URL = f"postgresql+asyncpg://{USERNAME}:{PASSWORD}@{HOST}:5432/app"

STORES = ("async", *SYNC_DRIVERS)
"""`SqlAlchemySessionStore` on asyncpg, and `SyncStoreAdapter` on each synchronous driver."""


def built(kind: str, **options: Any) -> tuple[SqlAlchemySessionStore | SyncStoreAdapter, object]:
    """One of this library's stores on a never-connected Postgres engine, and that engine."""
    if kind == "async":
        engine = postgres_engine(URL)
        return SqlAlchemySessionStore(engine=engine, **options), engine
    sync = sync_postgres_engine(kind, URL)
    return SyncStoreAdapter(engine=sync, **options), sync


def verifier_for(store: Any, **options: Any) -> CookieVerifier:
    return CookieVerifier(
        secret=SECRET, store=store, csrf=CsrfDisabled(reason="no request is verified"), **options
    )


PUBLISHED = ("engine", "statement_timeout")

SHAPES = ("assigns-before", "assigns-after", "own-property", "class-attribute")
"""The ways a subclass written before these names existed may already use one of them."""


def subclass_of(base: Any, name: str, shape: str, theirs: object) -> Any:
    """A subclass of `base` for which `name` means `theirs`."""
    if shape == "class-attribute":
        return type("Theirs", (base,), {name: theirs})
    if shape == "own-property":
        return type("Theirs", (base,), {name: property(lambda _: theirs)})

    def __init__(self: Any, **options: Any) -> None:
        if shape == "assigns-before":
            setattr(self, name, theirs)
        base.__init__(self, **options)
        if shape == "assigns-after":
            setattr(self, name, theirs)

    return type("Theirs", (base,), {"__init__": __init__})


@pytest.fixture
def anyio_backend() -> str:
    """aiosqlite is an asyncio driver."""
    return "asyncio"


@pytest.fixture
def records() -> Iterator[list[logging.LogRecord]]:
    with capturing() as collected:
        yield collected


def said(records: list[logging.LogRecord]) -> list[logging.LogRecord]:
    return [record for record in records if record.name == LIBRARY_LOGGER]


@pytest.mark.parametrize("kind", STORES)
class TestThePublishedSettings:
    def test_the_engine_is_the_object_that_was_passed(self, kind: str) -> None:
        store, engine = built(kind)

        assert store.engine is engine

    @pytest.mark.parametrize(
        ("passed", "published"),
        [
            (3, 3.0),
            (2.5, 2.5),
            (16.1, 16.1),
            (0.0001, 0.001),
            (1.0004, 1.001),
            (4.9999, 5.0),
            (2147483.647, 2147483.647),
        ],
        ids=["int", "half", "no-float-drift", "below-1-ms", "rounded-up", "up-to-5", "maximum"],
    )
    def test_the_statement_timeout_is_the_seconds_that_are_applied(
        self, kind: str, passed: float, published: float
    ) -> None:
        store, _ = built(kind, statement_timeout=passed)

        assert store.statement_timeout == published
        assert type(store.statement_timeout) is float

    def test_an_unset_statement_timeout_is_none(self, kind: str) -> None:
        store, _ = built(kind)

        assert store.statement_timeout is None

    def test_assigning_either_changes_nothing_in_the_store(
        self, records: list[logging.LogRecord], kind: str
    ) -> None:
        """What the name answers is then the caller's; what the store applies is not."""
        store: Any
        store, _ = built(kind, statement_timeout=10)
        assert store.statement_timeout == 10.0

        store.statement_timeout = 1
        store.engine = None
        verifier_for(store)

        (record,) = said(records)
        assert record.args == (10.0, 5.0)

    @pytest.mark.parametrize("name", PUBLISHED)
    def test_a_read_before_the_store_is_built_is_not_remembered(self, kind: str, name: str) -> None:
        store, engine = built(kind)
        base: Any = type(store)

        class Eager(base):
            def __init__(self, **options: Any) -> None:
                self.early = getattr(self, name, None)
                base.__init__(self, **options)

        eager = Eager(engine=engine, statement_timeout=10)

        assert eager.early is None
        assert (eager.engine, eager.statement_timeout) == (engine, 10.0)

    @pytest.mark.parametrize("shape", SHAPES)
    @pytest.mark.parametrize("name", PUBLISHED)
    def test_a_subclass_with_that_name_of_its_own_is_measured_by_the_bound_it_applies(
        self, records: list[logging.LogRecord], kind: str, name: str, shape: str
    ) -> None:
        store, engine = built(kind)
        theirs = object()

        subclass = subclass_of(type(store), name, shape, theirs)
        theirs_store = subclass(engine=engine, statement_timeout=10)
        verifier_for(theirs_store)

        assert getattr(theirs_store, name) is theirs
        (record,) = said(records)
        assert record.args == (10.0, 5.0)


@pytest.mark.anyio
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("name", PUBLISHED)
@pytest.mark.parametrize("base", [SqlAlchemySessionStore, SyncStoreAdapter])
async def test_a_subclass_with_that_name_of_its_own_looks_up_as_before(
    tmp_path: pathlib.Path, base: type, name: str, shape: str
) -> None:
    path = tmp_path / "theirs.sqlite"
    build_schema(path)
    engine = async_engine(path) if base is SqlAlchemySessionStore else sync_engine(path)
    theirs = object()

    store = subclass_of(base, name, shape, theirs)(engine=engine)
    try:
        verifier_for(store)
        found = await store.fetch_session_by_token(TOKEN)
    finally:
        if isinstance(engine, AsyncEngine):
            await engine.dispose()
        else:
            engine.dispose()

    assert getattr(store, name) is theirs
    assert found is not None
    assert found.token == TOKEN


def test_the_properties_answer_on_an_engine_that_is_not_postgres(tmp_path: pathlib.Path) -> None:
    """The store that can only be unbounded still publishes both."""
    awaited, threaded = async_engine(tmp_path / "a.sqlite"), sync_engine(tmp_path / "b.sqlite")
    first, second = SqlAlchemySessionStore(engine=awaited), SyncStoreAdapter(engine=threaded)

    assert (first.engine, first.statement_timeout) == (awaited, None)
    assert (second.engine, second.statement_timeout) == (threaded, None)


@pytest.mark.parametrize("kind", STORES)
class TestTheWarning:
    @pytest.mark.parametrize(
        ("bound", "deadline", "applied"),
        [(10, 5.0, "10.0"), (5, 5.0, "5.0"), (4.9999, 5.0, "5.0"), (3, 2.5, "3.0")],
        ids=["above", "equal", "equal-once-rounded", "above-a-shorter-deadline"],
    )
    def test_a_bound_that_is_not_below_the_deadline_is_said(
        self,
        records: list[logging.LogRecord],
        kind: str,
        bound: float,
        deadline: float,
        applied: str,
    ) -> None:
        store, _ = built(kind, statement_timeout=bound)

        verifier_for(store, lookup_timeout=deadline)

        (record,) = said(records)
        assert record.levelno == logging.WARNING
        message = record.getMessage()
        assert f"statement_timeout ({applied} seconds)" in message
        assert f"lookup_timeout ({deadline} seconds)" in message
        assert "Set statement_timeout below lookup_timeout" in message

    @pytest.mark.parametrize(
        ("bound", "deadline"),
        [(3, 5.0), (4.999, 5.0), (None, 5.0), (10, None), (None, None)],
        ids=["below", "a-millisecond-below", "no-bound", "no-deadline", "neither"],
    )
    def test_nothing_is_said_otherwise(
        self,
        records: list[logging.LogRecord],
        kind: str,
        bound: float | None,
        deadline: float | None,
    ) -> None:
        store, _ = built(kind, statement_timeout=bound)

        verifier_for(store, lookup_timeout=deadline)

        assert said(records) == []

    def test_it_is_said_once_for_each_verifier(
        self, records: list[logging.LogRecord], kind: str
    ) -> None:
        store, _ = built(kind, statement_timeout=10)

        verifier_for(store)
        assert len(said(records)) == 1
        verifier_for(store)
        assert len(said(records)) == 2

    def test_the_record_holds_two_numbers_and_nothing_of_the_engine(
        self, records: list[logging.LogRecord], kind: str
    ) -> None:
        store, _ = built(kind, statement_timeout=10)

        verifier_for(store)

        (record,) = said(records)
        assert record.args == (10.0, 5.0)
        written = rendered(records)
        for secret in (PASSWORD, USERNAME, HOST, SECRET.get_secret_value()):
            assert secret not in written

    def test_a_log_filter_that_raises_does_not_stop_the_verifier_being_built(
        self, kind: str
    ) -> None:
        store, _ = built(kind, statement_timeout=10)

        with broken_log_filter():
            verifier_for(store)

    def test_a_refused_configuration_says_nothing_first(
        self, records: list[logging.LogRecord], kind: str
    ) -> None:
        store, _ = built(kind, statement_timeout=10)

        with pytest.raises(ConfigurationError):
            verifier_for(store, secure_prefix=5)

        assert said(records) == []

    def test_a_subclass_is_measured_by_the_bound_it_applies_without_running_its_code(
        self, records: list[logging.LogRecord], kind: str
    ) -> None:
        store, engine = built(kind)
        base: Any = type(store)

        class Overriding(base):
            @property
            def statement_timeout(self) -> NoReturn:
                raise AssertionError("the verifier ran the subclass's property")

        verifier_for(Overriding(engine=engine, statement_timeout=10))

        (record,) = said(records)
        assert record.args == (10.0, 5.0)


def unreadable(base: Any, how: str) -> Any:
    """A subclass of `base` whose instance dictionary cannot be had."""

    def refuses(_: object) -> NoReturn:
        raise RuntimeError("no dictionary for you")

    def __getattribute__(self: object, name: str) -> object:
        if name == "__dict__":
            refuses(self)
        return object.__getattribute__(self, name)

    members: dict[str, dict[str, object]] = {
        "dict-raises": {"__dict__": property(refuses)},
        "getattribute-raises": {"__getattribute__": __getattribute__},
        "dict-is-no-mapping": {"__dict__": property(lambda _: None)},
    }
    return type("Guarded", (base,), members[how])


@pytest.mark.parametrize("how", ["dict-raises", "getattribute-raises", "dict-is-no-mapping"])
@pytest.mark.parametrize("kind", STORES)
def test_a_store_whose_dictionary_cannot_be_read_is_built_on_and_says_nothing(
    records: list[logging.LogRecord], kind: str, how: str
) -> None:
    store, engine = built(kind)

    verifier_for(unreadable(type(store), how)(engine=engine, statement_timeout=10))

    assert said(records) == []


@pytest.mark.parametrize("kind", STORES)
def test_the_bound_is_read_from_the_instance_dictionary(
    records: list[logging.LogRecord], kind: str
) -> None:
    """No getter of a subclass's runs, one on the private name included."""
    store, engine = built(kind)
    base: Any = type(store)

    class Guarding(base):
        @property
        def _timeout(self) -> NoReturn:
            raise AssertionError("the verifier ran the subclass's getter")

        @_timeout.setter
        def _timeout(self, value: int | None) -> None:
            self.__dict__["_timeout"] = value

    verifier_for(Guarding(engine=engine, statement_timeout=10))

    (record,) = said(records)
    assert record.args == (10.0, 5.0)


class ForeignStore(FakeStore):
    """A store of somebody else's, with the same names meaning something else. It records a read
    rather than raising: the verifier contains whatever reading a store raises."""

    _timeout = 10_000

    def __init__(self) -> None:
        super().__init__()
        self.read: list[str] = []

    @property
    def statement_timeout(self) -> int:
        self.read.append("statement_timeout")
        return 10_000

    @property
    def engine(self) -> None:
        self.read.append("engine")


class ClaimsToBeOurs(ForeignStore):
    """Its `__class__` answers the shipped store's, which `isinstance` believes."""

    def __init__(self) -> None:
        super().__init__()
        self._timeout = 10_000

    @property
    def __class__(self) -> type[Any]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return SqlAlchemySessionStore


@pytest.mark.parametrize("foreign", [ForeignStore, ClaimsToBeOurs])
def test_a_store_of_somebody_elses_is_not_read(
    records: list[logging.LogRecord], foreign: type[ForeignStore]
) -> None:
    store = foreign()

    verifier_for(store)

    assert store.read == []
    assert said(records) == []


def test_a_subclass_that_never_ran_the_stores_constructor_still_builds(
    records: list[logging.LogRecord],
) -> None:
    """A test double of an application's own, built on the shipped class."""

    class Double(SqlAlchemySessionStore):
        def __init__(self) -> None:
            pass

    verifier_for(Double())

    assert said(records) == []
