"""One deployment for each line this library writes while it answers a request or starts up.

Each `Row` builds its deployment new, asks it the way an application does (a route's dependency,
`startup()`, `connect()`) and gives back everything it was answered and what was kept: the status
and body on the wire, the exception the application received with its `reason`, and how often
upstream or the database was asked. `test_log_changes_no_answer.py` runs each row under a working
log and under a broken one, and compares the two.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import create_model
from starlette.exceptions import HTTPException

from fastapi_better_auth import (
    AuthorizationRefused,
    BetterAuth,
    CsrfDisabled,
    JwtVerifier,
    RedisSessionStore,
    RemoteVerifier,
    Session,
    User,
)
from tests import cookies, remote_fixtures
from tests.deadlines import LONG
from tests.deadlines import verifier as cookie_verifier
from tests.fakes import FakeVerifier
from tests.jwks_fixtures import KEY_SET, SIGNER
from tests.log_hygiene import LogSite, manifest_site
from tests.remote_outage import NULL, Upstream
from tests.stores import (
    SESSION_ROW,
    TOKEN,
    USER_ROW,
    RecordingRedis,
    StoreFixture,
    stored,
    wire_session,
    wire_user,
)
from tests.tokens import ORIGIN, OUTLASTS_A_RUN, claims, ed25519_signer, weak_rsa_signer
from tests.transports import Reply, ScriptedTransport, json_reply

Headers = Mapping[str, str]


@dataclass(frozen=True)
class Answered:
    """What one request got: on the wire, and what the application's handlers were given."""

    status: int
    body: str
    headers: tuple[tuple[str, str], ...]
    raised: str | None = None
    reason: str | None = None
    linked: tuple[str, ...] = ()


@dataclass(frozen=True)
class Outcome:
    """Every answer a row got, in order, and what its deployment kept or asked for."""

    answers: tuple[Answered, ...]
    kept: tuple[object, ...] = ()

    @property
    def statuses(self) -> tuple[int, ...]:
        return tuple(answer.status for answer in self.answers)


def application(dependency: Callable[..., Any], received: list[Exception]) -> FastAPI:
    """One route behind `dependency`. What it raises is kept, then answered as FastAPI would."""
    app = FastAPI()

    @app.get("/me")
    async def me(answer: Any = Depends(dependency)) -> dict[str, str]:
        session: Session[User] = getattr(answer, "session", answer)
        return {"user": session.user.id}

    @app.exception_handler(HTTPException)
    async def refused(request: Request, refusal: HTTPException) -> Response:
        received.append(refusal)
        return JSONResponse(
            {"detail": refusal.detail}, status_code=refusal.status_code, headers=refusal.headers
        )

    @app.exception_handler(Exception)
    async def broke(request: Request, error: Exception) -> Response:
        received.append(error)
        return JSONResponse({"detail": "Internal Server Error"}, status_code=500)

    return app


async def ask(dependency: Callable[..., Any], headers: Headers) -> Answered:
    received: list[Exception] = []
    transport = httpx.ASGITransport(application(dependency, received), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.com") as http:
        answer = await http.get("/me", params={"org": "org-1"}, headers=dict(headers))
    raised = received[-1] if received else None
    return Answered(
        status=answer.status_code,
        body=answer.text,
        headers=tuple(sorted(answer.headers.items())),
        raised=None if raised is None else type(raised).__name__,
        reason=None if raised is None else str(getattr(raised, "reason", raised)),
        linked=() if raised is None else _linked(raised),
    )


def _linked(error: BaseException) -> tuple[str, ...]:
    """The classes of what the exception chains to: a refusal here chains to nothing."""
    return tuple(
        type(link).__name__ for link in (error.__cause__, error.__context__) if link is not None
    )


async def started(starting: Callable[[], Awaitable[None]]) -> str:
    """What a start-up call raised, as text, or that it returned."""
    try:
        await starting()
    except Exception as error:  # noqa: BLE001 - the row compares what it was
        return f"{type(error).__name__}: {error}"
    return "started"


# ---------------------------------------------------------------- the three modes


BEARER: Headers = {"authorization": f"Bearer {SIGNER.sign(claims(lifetime=OUTLASTS_A_RUN))}"}
COOKIE: Headers = {"cookie": f"{cookies.COOKIE}={cookies.sign(TOKEN)}"}
REMOTE: Headers = {"cookie": f"{remote_fixtures.COOKIE_NAME}={remote_fixtures.COOKIE_VALUE}"}


def required(verifier: Any, model: type[User] = User) -> Callable[..., Any]:
    return BetterAuth(verifiers=[verifier]).current_session(user_model=model)


def remote(upstream: Upstream, **options: Any) -> RemoteVerifier:
    return RemoteVerifier(
        base_url=remote_fixtures.ORIGIN,
        transport=upstream,
        csrf=CsrfDisabled(reason="these rows are about what is logged"),
        secure_cookies=False,
        **options,
    )


def wanting() -> type[User]:
    """A user model with a required field no payload here has, new each time: the line about it is
    written once for each model."""
    return create_model("Wanting", __base__=User, plan=(str, ...))


async def skipped_key(*entries: Mapping[str, Any]) -> Outcome:
    """A key set of one entry that is skipped, then the key the token was signed with."""
    transport = ScriptedTransport(json_reply({"keys": [*entries, *KEY_SET["keys"]]}))
    verifier = JwtVerifier(
        base_url=ORIGIN,
        transport=transport,
        algorithms=("EdDSA", "RS256"),
        max_token_lifetime=OUTLASTS_A_RUN,
    )
    current = required(verifier)
    answers = (await ask(current, BEARER), await ask(current, BEARER))
    return Outcome(answers, (transport.calls,))


async def bearer_started(*answers: Reply) -> Outcome:
    """`startup()`, as an application's lifespan runs it, then a token."""
    transport = ScriptedTransport(*answers)
    verifier = JwtVerifier(base_url=ORIGIN, transport=transport, max_token_lifetime=OUTLASTS_A_RUN)
    auth = BetterAuth(verifiers=[verifier])
    start = await started(auth.startup)
    answer = await ask(auth.current_session(), BEARER)
    return Outcome((answer,), (start, transport.calls))


async def remote_twice(upstream: Upstream, **options: Any) -> Outcome:
    current = required(remote(upstream, **options))
    answers = (await ask(current, REMOTE), await ask(current, REMOTE))
    return Outcome(answers, (upstream.probes, upstream.calls))


async def remote_started(upstream: Upstream, **options: Any) -> Outcome:
    """`startup()`, as an application's lifespan runs it, then a request."""
    auth = BetterAuth(verifiers=[remote(upstream, **options)])
    start = await started(auth.startup)
    answer = await ask(auth.current_session(), REMOTE)
    return Outcome((answer,), (start, upstream.probes, upstream.calls))


def bearer_answering(reply: Reply) -> Upstream:
    upstream = Upstream()
    upstream.bearer = reply
    return upstream


PERMISSIVE = Reply(b"null", headers=remote_fixtures.SET_COOKIE_HEADER)
LIMITED = Reply(b"", status=429, headers=(("x-retry-after", "30"),))
UNAVAILABLE = Reply(b"", status=503)


async def redis_answering(values: Mapping[str, str]) -> Outcome:
    client = RecordingRedis(values)
    current = required(cookie_verifier(RedisSessionStore(client=client), lookup_timeout=LONG))
    answers = (await ask(current, COOKIE), await ask(current, COOKIE))
    return Outcome(answers, (len(client.calls),))


async def cookie_wanting() -> Outcome:
    store = cookies.FakeStore(sessions={TOKEN: cookies.stored_session(TOKEN)})
    return Outcome((await ask(required(cookie_verifier(store), wanting()), COOKIE),))


async def another_user(**user_fields: Any) -> Outcome:
    """A store of the application's own that answers a session with somebody else."""
    user = cookies.stored_user(**user_fields)
    store = cookies.FakeStore(sessions={TOKEN: cookies.stored_session(TOKEN, user=user)})
    current = required(cookie_verifier(store))
    answers = (await ask(current, COOKIE), await ask(current, COOKIE))
    return Outcome(answers, (len(store.session_calls),))


async def bearer_wanting() -> Outcome:
    verifier = JwtVerifier(
        base_url=ORIGIN,
        transport=ScriptedTransport(json_reply(KEY_SET)),
        max_token_lifetime=OUTLASTS_A_RUN,
    )
    return Outcome((await ask(required(verifier, wanting()), BEARER),))


async def remote_wanting() -> Outcome:
    return Outcome((await ask(required(remote(Upstream()), wanting()), REMOTE),))


# ---------------------------------------------------------------- the application's own code


PRESENTED: Headers = {"x-session": "good-credential"}


class Escapes(FakeVerifier):
    """A verifier whose `extract` or `verify` lets an error of its own out."""

    def __init__(self, method: str, error: Exception) -> None:
        super().__init__("x-session")
        self._method = method
        self._error = error

    def extract(self, connection: Any) -> str | None:
        if self._method == "extract":
            raise self._error
        return super().extract(connection)

    async def verify(self, credential: str, user_model: Any) -> Session[Any]:
        if self._method == "verify":
            raise self._error
        return await super().verify(credential, user_model)


async def escaping(method: str, error: Exception) -> Outcome:
    return Outcome((await ask(required(Escapes(method, error)), PRESENTED),))


def disobeying() -> AuthorizationRefused:
    """A refusal that no longer keeps its own rules by the time it is raised."""
    refusal = AuthorizationRefused(detail="not in this group")
    refusal.headers = {"WWW-Authenticate": "Bearer"}
    return refusal


async def ruled(error: Exception) -> Outcome:
    def rule(session: Session[User]) -> bool:
        raise error

    gate = BetterAuth(verifiers=[FakeVerifier("x-session")]).require(rule, reason="a rule")
    return Outcome((await ask(gate, PRESENTED),))


async def looked_up(error: Exception) -> Outcome:
    async def member(resource_id: str, session: Session[User]) -> object:
        raise error

    auth = BetterAuth(verifiers=[FakeVerifier("x-session")])
    gate = auth.require_membership("org", member, reason="a member")
    return Outcome((await ask(gate, PRESENTED),))


# ---------------------------------------------------------------- the rows


@dataclass(frozen=True)
class Row:
    """A line, the deployment that writes it, and the statuses it answers whatever the log does."""

    site: LogSite
    run: Callable[[], Awaitable[Outcome]]
    statuses: tuple[int, ...]


SKIPPED = manifest_site("jwks key %s is not usable")
UNFETCHED = manifest_site("jwks fetch failed for %s")
ADVISED = manifest_site("get-session accepted a manufactured bearer token")
LATCHED = manifest_site("get-session is rate-limited upstream")
TRANSIENT = manifest_site("get-session readiness probe answered")
UNUSABLE = manifest_site("stored %s is unusable")
WANTED = manifest_site("%s declares required fields")
ESCAPED = manifest_site("%s.%s raised", level="exception")
STARVED = manifest_site("%s.%s raised", level="error")
RULE_ESCAPED = manifest_site("the %s raised", level="exception")
RULE_STARVED = manifest_site("the %s raised", level="error")
DISOBEYED = manifest_site("the %s refused with")
DRIFTED = manifest_site("table %s is missing")
TWICE = manifest_site("two columns of table %s may hold the same thing")
UNREAD = manifest_site("a stored session has an impersonatedBy")

ROWS: dict[str, Row] = {
    "a key that will not load": Row(
        SKIPPED, lambda: skipped_key({**ed25519_signer("bad").jwk, "x": "!!"}), (200, 200)
    ),
    "a key for another use": Row(
        SKIPPED, lambda: skipped_key({**ed25519_signer("bad").jwk, "use": "enc"}), (200, 200)
    ),
    "a key that is too small": Row(SKIPPED, lambda: skipped_key(weak_rsa_signer().jwk), (200, 200)),
    "a key that will not load, at start-up": Row(
        SKIPPED,
        lambda: bearer_started(
            json_reply({"keys": [{**ed25519_signer("bad").jwk, "x": "!!"}, *KEY_SET["keys"]]})
        ),
        (200,),
    ),
    "a key set that cannot be fetched now, at start-up": Row(
        UNFETCHED, lambda: bearer_started(UNAVAILABLE), (401,)
    ),
    "a key set that is not there, at start-up": Row(
        UNFETCHED, lambda: bearer_started(Reply(b"", status=404)), (401,)
    ),
    "a key set of no keys, at start-up": Row(
        UNFETCHED, lambda: bearer_started(json_reply({"keys": []})), (401,)
    ),
    "the unsigned-bearer advice, at the first request": Row(
        ADVISED, lambda: remote_twice(bearer_answering(PERMISSIVE)), (200, 200)
    ),
    "the unsigned-bearer advice, at start-up": Row(
        ADVISED, lambda: remote_started(bearer_answering(PERMISSIVE)), (200,)
    ),
    "a 429": Row(LATCHED, lambda: remote_twice(probed(LIMITED)), (401, 401)),
    "a 503 to the probe, at the first request": Row(
        TRANSIENT, lambda: remote_twice(Upstream(probe=UNAVAILABLE)), (401, 401)
    ),
    "a 503 to the probe, at start-up": Row(
        TRANSIENT, lambda: remote_started(Upstream(probe=UNAVAILABLE)), (401,)
    ),
    "a 503 to the bearer rung": Row(
        TRANSIENT,
        lambda: remote_twice(
            bearer_answering(UNAVAILABLE),
            refuse_unsigned_bearer=True,
            secret=remote_fixtures.SECRET,
        ),
        (401, 401),
    ),
    "a session get-session answers that cannot be read": Row(
        UNUSABLE,
        lambda: remote_twice(probed(json_reply(remote_fixtures.document(expires="soon")))),
        (401, 401),
    ),
    "a user get-session answers that cannot be read": Row(
        UNUSABLE,
        lambda: remote_twice(probed(json_reply(remote_fixtures.document(banned="yes")))),
        (401, 401),
    ),
    "a Redis value that is not JSON": Row(
        UNUSABLE, lambda: redis_answering({TOKEN: "not json"}), (401, 401)
    ),
    "a Redis session naming another token": Row(
        UNUSABLE,
        lambda: redis_answering({TOKEN: stored(session=wire_session(token="another-token"))}),
        (401, 401),
    ),
    "a Redis user that cannot be read": Row(
        UNUSABLE, lambda: redis_answering({TOKEN: stored(user=wire_user(banned="yes"))}), (401, 401)
    ),
    "a Redis session's impersonatedBy that cannot be read": Row(
        UNREAD,
        lambda: redis_answering({TOKEN: stored(session=wire_session(impersonatedBy=[7]))}),
        (200, 200),
    ),
    "a revocation watermark that cannot be read": Row(
        UNUSABLE,
        lambda: redis_answering(
            {TOKEN: stored(), f"revoked-sessions-before-{USER_ROW['id']}": json.dumps("soon")}
        ),
        (401, 401),
    ),
    "a user that is not the session's, from a store of the application's": Row(
        UNUSABLE, lambda: another_user(id="another-user"), (401, 401)
    ),
    "a payload that is not the session's user's, from a store of the application's": Row(
        UNUSABLE, lambda: another_user(payload={"id": "another-user"}), (401, 401)
    ),
    "a model wanting a field, from a cookie": Row(WANTED, cookie_wanting, (401,)),
    "a model wanting a field, from a bearer token": Row(WANTED, bearer_wanting, (401,)),
    "a model wanting a field, from get-session": Row(WANTED, remote_wanting, (401,)),
    "an error out of extract": Row(
        ESCAPED, lambda: escaping("extract", RuntimeError("a parser broke")), (401,)
    ),
    "an error out of verify": Row(
        ESCAPED, lambda: escaping("verify", RuntimeError("a client broke")), (401,)
    ),
    "a memory failure out of extract": Row(
        STARVED, lambda: escaping("extract", MemoryError()), (401,)
    ),
    "a memory failure out of verify": Row(
        STARVED, lambda: escaping("verify", MemoryError()), (401,)
    ),
    "an error out of a rule": Row(
        RULE_ESCAPED, lambda: ruled(RuntimeError("a policy broke")), (403,)
    ),
    "an error out of a membership lookup": Row(
        RULE_ESCAPED, lambda: looked_up(RuntimeError("a table broke")), (403,)
    ),
    "a memory failure out of a rule": Row(RULE_STARVED, lambda: ruled(MemoryError()), (403,)),
    "a memory failure out of a membership lookup": Row(
        RULE_STARVED, lambda: looked_up(MemoryError()), (403,)
    ),
    "a rule's refusal that broke its rules": Row(DISOBEYED, lambda: ruled(disobeying()), (403,)),
    "a lookup's refusal that broke its rules": Row(
        DISOBEYED, lambda: looked_up(disobeying()), (403,)
    ),
}
"""Every line a verifier or the application's own code can lead to. A SQL store's are `SQL_ROWS`."""


def probed(answer: Reply) -> Upstream:
    """An auth server that passes the readiness probe and answers the call with `answer`."""
    return Upstream(answer, probe=NULL)


# ---------------------------------------------------------------- the SQL stores


@dataclass(frozen=True)
class SqlRow:
    """The same for a SQL store, over a schema and rows of its own; `connect()` or `startup()` first,
    or neither."""

    site: LogSite
    statuses: tuple[int, ...]
    schema: Mapping[str, Any] = field(default_factory=dict[str, Any])
    connecting: bool = False
    starting: bool = False

    async def run(self, build: StoreFixture) -> Outcome:
        store, statements = build(**self.schema)
        auth = BetterAuth(verifiers=[cookie_verifier(store, lookup_timeout=LONG)])
        start = await started(store.connect) if self.connecting else "not started"
        start = await started(auth.startup) if self.starting else start
        current = auth.current_session()
        answers = (await ask(current, COOKIE), await ask(current, COOKIE))
        return Outcome(answers, (start, *statements.statements))


def _seeded(
    sessions: Sequence[Mapping[str, Any]] = (SESSION_ROW,), **schema: Any
) -> Mapping[str, Any]:
    return {"sessions": sessions, **schema}


SQL_ROWS: dict[str, SqlRow] = {
    "a column that is missing, at the first request": SqlRow(
        DRIFTED, (200, 200), _seeded(drop_user_columns=("image",))
    ),
    "a column that is missing, at connect()": SqlRow(
        DRIFTED, (200, 200), _seeded(drop_user_columns=("image",)), connecting=True
    ),
    "a column that is missing, at start-up": SqlRow(
        DRIFTED, (200, 200), _seeded(drop_user_columns=("image",)), starting=True
    ),
    "two columns that may be one field, at the first request": SqlRow(
        TWICE, (200, 200), _seeded(extra_session_columns=(("impersonated_by", "TEXT"),))
    ),
    "two columns that may be one field, at connect()": SqlRow(
        TWICE,
        (200, 200),
        _seeded(extra_user_columns=(("email_verified", "BOOLEAN"),)),
        connecting=True,
    ),
    "two rows for one token": SqlRow(
        UNUSABLE,
        (401, 401),
        _seeded((SESSION_ROW, {**SESSION_ROW, "id": "second-row"}), unique_token=False),
    ),
    "a session that cannot be read": SqlRow(
        UNUSABLE,
        (401, 401),
        _seeded(({**SESSION_ROW, "expiresAt": None},), relax_session_columns=("expiresAt",)),
    ),
    "an impersonatedBy that cannot be read": SqlRow(
        UNREAD, (200, 200), _seeded(({**SESSION_ROW, "impersonatedBy": b"admin"},))
    ),
    "a user that cannot be read": SqlRow(
        UNUSABLE, (401, 401), _seeded(users=({**USER_ROW, "banned": 7},))
    ),
}
