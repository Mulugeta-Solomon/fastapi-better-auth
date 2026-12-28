# Session stores

After reading this page you can point Mode A at the sessions your Better Auth server already
writes, grant the store's database role only what it needs, and write a store of your own.

A store answers two questions for `CookieVerifier`: which session has this raw token, and which
user has this id. It is used by [Mode A](mode-a-cookie.md) only.

## The `SessionStore` protocol

Any object with these two async methods is a `SessionStore`. The shipped stores get no privilege
yours does not.

| Method | Returns |
|---|---|
| `async fetch_session_by_token(token: str)` | A `StoredSession`, or `None` when no session has that token. |
| `async fetch_user_by_id(user_id: str)` | A `StoredUser`, or `None` when no user has that id. |

`StoredSession` takes `token`, `user_id`, `expires_at` (an aware `datetime`: its time zone must
answer a UTC offset) and `payload` (the session as Better Auth stores it), and optionally `user`,
`impersonated_by` and `id`. `StoredUser` takes `id` and `payload`, and optionally `banned` and
`ban_expires`, aware in the same way. When `StoredSession.user` is set, `fetch_user_by_id` is not
called. [Mode A](mode-a-cookie.md#quickstart) has a complete in-memory store.

**Answer a session with that session's user.** `CookieVerifier` compares `StoredSession.user_id` with
`StoredUser.id` and with the `id` in its `payload`, when there is one. If either differs, the request
is refused as signed out and a `WARNING` is logged. Give all of them as the text Better Auth writes.
Bytes are compared as the text they hold, and a number or a `uuid.UUID` as the text that `str()`
makes of it, so `7` and `"7"` are one id, and a `uuid.UUID` and its upper-case text are two.

Either record raises `ValueError` for a moment that is not aware, and any constructor can fail
when memory runs out. That error's traceback holds the constructor's frames, which hold every
value you passed it, the token included; an error linked to it as its `__cause__` or
`__context__` has a traceback of its own that can lead to the same frames. The shipped stores
clear the traceback and cut both links before the error leaves. In a store of your own, catch the
error and, outside the `except`, make these four calls, then raise it again:

```text
BaseException.with_traceback(error, None)
BaseException.__dict__["__cause__"].__set__(error, None)
BaseException.__dict__["__context__"].__set__(error, None)
BaseException.__dict__["__suppress_context__"].__set__(error, False)
```

An assignment to any of these goes through the error's own class, which can refuse or ignore it;
these calls do not. The fourth sets back a flag that cutting the cause sets, so that an error your
caller was handling still shows as the context. `SECURITY.md` lists this beside the other frames
that are yours to scrub.

## The shipped stores

**In production, point the store at the rows Better Auth already writes.** That needs an extra —
`fastapi-better-auth-bridge[sqlalchemy]` or `[redis]` — and a live backend, so it is shown here
rather than executed on this page:

```text
import contextlib
import os
from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Depends, FastAPI
from sqlalchemy.ext.asyncio import create_async_engine

from fastapi_better_auth import (
    BetterAuth, CookieVerifier, OriginCheck, Session, SharedSecret, SqlAlchemySessionStore, User,
)

# The database Better Auth writes sessions to. The URL names an async driver, which you install:
#   postgresql+asyncpg://user:password@host/dbname      pip install asyncpg
#   sqlite+aiosqlite:////absolute/path/to/database.db   pip install aiosqlite
#   (on Windows: sqlite+aiosqlite:///C:/path/to/database.db)
engine = create_async_engine(os.environ["DATABASE_URL"])
store = SqlAlchemySessionStore(engine=engine)

# Where other services also own the `user` table, name the extra columns that may travel:
#   store = SqlAlchemySessionStore(engine=engine, user_columns=["tenantId"])

# On Postgres, let the server end any statement of the store that runs past 3 seconds:
#   store = SqlAlchemySessionStore(engine=engine, statement_timeout=3)

# Redis secondary-storage instead of SQL. Leave out the engine, and in the lifespan call
# `await store.aclose()` after the yield, in place of dispose():
#   from fastapi_better_auth import RedisSessionStore
#   store = RedisSessionStore(url=os.environ["REDIS_URL"])   # a miss is a 401, never a DB fall-back

auth = BetterAuth(
    verifiers=[
        CookieVerifier(
            secret=SharedSecret(os.environ["BETTER_AUTH_SECRET"]),
            store=store,
            csrf=OriginCheck(allowed_origins=["https://app.example.com"]),
            # For local development over http:// only: secure_cookies=False. Never in production.
        )
    ]
)
CurrentSession = Annotated[Session[User], Depends(auth.current_session())]


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    try:
        await auth.startup()  # a store that cannot answer stops the start-up
        yield
    finally:
        await engine.dispose()


app = FastAPI(lifespan=lifespan)


@app.get("/me")
async def me(session: CurrentSession) -> dict[str, str]:
    return {"id": session.user.id}
```

`SqlAlchemySessionStore` reads the `session` and `user` tables directly; `RedisSessionStore` reads
the raw-token key Better Auth's `secondaryStorage` writes. **A store reads; it never writes** — no
`touch`, no `EXPIRE`-on-read — because a write here would extend or resurrect a session this side was
only asked to verify.

**Do not use a SQL store while Better Auth's `preserveSessionInDatabase` is on.** Together with
`secondaryStorage` and `storeSessionInDatabase`, that option keeps the database row of a session that
was signed out or revoked. The rows are then a record, not a list of live sessions. Before Better Auth
1.7.0 such a row is left as it was, so a SQL store accepts its cookie until `expiresAt`. From 1.7.0
its `expiresAt` is set to the moment the session ended, but Better Auth itself still decides from the
secondary storage. Use `RedisSessionStore` if that storage is Redis, or turn the option off. Rows that
were already kept stay in the table, so after turning it off, revoke every user's sessions once.
`RemoteVerifier` needs Better Auth 1.5.6 or newer here: older versions accept such a session
themselves.

With `secondaryStorage` and `storeSessionInDatabase` both on, run Better Auth 1.7.16 or newer. Use
`RedisSessionStore` if that storage is Redis, and `RemoteVerifier` if it is not. A sign-in at the
same moment as "revoke all sessions" can leave its row in the database, and a SQL store accepts that
row.

Switching Better Auth's `secondaryStorage` on or off changes where it keeps sessions. It does not
copy the ones it has. Change the store here at the same time, delete the sessions in both places, and
let everybody sign in again. A session left in the old place may no longer be removed at sign-out, so
a store that still reads that place accepts it until it expires.

**On Postgres, the SQL store's role needs `SELECT` on `session` and `user` and nothing else**
(`GRANT SELECT ON "session", "user" TO <role>`): the admin plugin's columns and your
`additionalFields` are columns of `user`, not separate grants, and the `USAGE` it needs on their
schema is one `PUBLIC` holds on `public` by default — only a non-default `schema=` needs that
granted. Granting no more is what turns the read-only property into a database guarantee: Postgres
itself refuses every `INSERT`, `UPDATE` and `DELETE` the role attempts. Grant less — `SELECT` on
`session` alone — and `auth.lifespan` stops the application with a `ConfigurationError` that names
the driver error and its SQLSTATE (`42501`, insufficient privilege). `connect()` alone still
succeeds, because discovery reads the system catalog, which needs no grant. An application that
starts without the lifespan refuses every lookup as `AuthServiceUnavailable` (the uniform `401`, or
the `503` under [the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down)), and the
store logs one `WARNING` naming the same error and SQLSTATE — once per kind of failure until a lookup
completes again, never the token. `tests/e2e/test_store_grants_live.py` proves the grant, the
refused writes and that answer against a live Postgres, and `tests/e2e/test_startup_live.py` the
stopped start.

**Every column of both tables is read by default**, which is what makes your own `additionalFields`
reach `session.user` — so do not put a secret on either table. Where the `user` table is shared with
services that add internal columns to it, `user_columns=` (and `session_columns=` for the other
table) names the extra columns that may be selected, and nothing else is. Both are opt-in and change
no default, and neither narrows Better Auth's own set: the required columns are how a session is
found at all, and `banned` / `banExpires` / `impersonatedBy` stay selected whatever the list says,
because a ban is this library's business to enforce. A name the live table does not have is a
`ConfigurationError` at `connect()`, beside the missing-column one. `RedisSessionStore` has no
equivalent — it reads one stored JSON document, and a document has no SELECT to narrow.

**`emailVerified` and `banned` are booleans when the column holds one:** `true` or `false`, or `0`
or `1`. A `banned` that holds anything else is a miss (a `401`) with a `WARNING`: with a MySQL
`BIT(1)`, that is every user who has a value there. An `emailVerified` may also be a single byte 0
or 1, and one that holds anything else reaches your user model as it is stored. The library's
`User` reads the words and numbers that pydantic takes for a boolean, such as `'false'`, and
refuses the rest, such as a date: the request is then a `401`.

**The session's `userId` and the user's `id` must be the same.** The database finds the user, and its
collation can match another spelling, such as `Ann` for `ann`. The store compares the two after the
read. If they differ, the lookup is a miss and a `WARNING` is logged. Give both columns the same type:
an upper-case uuid kept as text, beside a real uuid column, is refused.

### Which schemas the SQL stores read

Both SQL stores read the tables these make, and need no setting to tell them apart:

| Made by | A column's name | Dates on SQLite |
|---|---|---|
| Better Auth's own migration | `expiresAt` | text |
| Better Auth's `generate` for Drizzle | `expires_at`, or `expiresAt` with `camelCase: true` | whole milliseconds since 1970 |
| Better Auth's `generate` for Prisma | `expiresAt` | whole milliseconds or text, or both in one column |

With `usePlural`, pass `session_table="sessions"` and `user_table="users"`.

**One table has one way of naming.** Most of Better Auth's columns are named in one of two ways, and
the store decides once for each table:

- **Better Auth's own names**, when the `session` table has one of `expiresAt`, `userId`,
  `createdAt`, `updatedAt`, `ipAddress` and `userAgent` without its snake-case form beside it, or has
  none of the six in snake case. For the `user` table the three `emailVerified`, `createdAt` and
  `updatedAt` decide in the same way. A snake-case column in such a table is yours: it keeps its name
  and its value, and the store gives it no meaning, also when it is called `ban_expires`. There is one
  exception, a table without `banned`: see below.
- **Snake-case names**, otherwise.

`session.raw` and your user model get Better Auth's own names either way, such as `expiresAt`. That
holds for its core fields and the admin plugin's. Your own columns, and those of another plugin, keep
the name they have in the table: Drizzle's `two_factor_enabled` arrives as `two_factor_enabled`.
`session_columns=` and `user_columns=` take the names in the table, or Better Auth's own name for a
column that the store reads in snake case.

**A table with two columns for `expiresAt`, `userId` or `banExpires` stops the store**, for example
one with both `banExpires` and `ban_expires`. The second may be left over, a copy, or your own, and
the store cannot tell which one Better Auth writes: read from the wrong one, a running ban could look
like one that is over. `connect()` raises a `ConfigurationError` that names both. Remove the one that
Better Auth does not write, or give it another name. A generated `"expiresAt"` column that only
copies `expires_at` for this library is not needed: remove it.

Two columns for `impersonatedBy` or `emailVerified` are one `WARNING`, and the one with Better Auth's
own name is read. Beside any other Better Auth column, the snake-case one is taken for your own and
passed on.

**A `user` table with `banExpires` or `banReason` and no `banned` stops the store**, and so does one
with `ban_expires` or `ban_reason` and no `banned`, unless `emailVerified`, `createdAt` or `updatedAt`
shows that the table has Better Auth's own names: there the snake-case column is yours. A table or a
view with none of the three shows nothing, so it is stopped too. Better Auth's admin plugin declares
these columns together with `banned`, so `banned` may have another name there, and the store would not
see a ban. Give the store a view that names it `banned`, as below. If Better Auth does not use the
admin plugin, remove the column, or give the store a view without it.

**The SQL stores do not read these two:**

- **A column renamed with Better Auth's `fields` option.** The store looks for no other names than
  those above, and in a table with Better Auth's own names a snake-case one is such another name. A
  renamed `expiresAt` or `userId` stops the store, unless the table has a column of your own under
  one of the two names: the store then reads yours. A renamed `banned` beside `banExpires` or
  `banReason` stops it as well. **If `banned`, `banExpires` and `banReason` are all renamed, the store
  takes the table for one without the admin plugin: it sees no ban, refuses nobody for one, and logs
  nothing.** If only `banExpires` is renamed, a ban that has ended is still refused.
- **SQLite dates in seconds.** Better Auth's Drizzle generator declared dates
  `{ mode: "timestamp" }`, which is seconds, before 1.3.24. Such a session is a miss (a `401`), and
  a `WARNING` on every lookup names the column and says that it "is a number, but not whole
  milliseconds since 1970". The store never guesses the unit: where the schema now says
  milliseconds, Better Auth reads an old row as January 1970, so its session has expired.

For both, give the store a SQL view that has the names and the dates it expects, and leave the
tables as they are. The one below is for SQLite dates in seconds. Use it only while Better Auth's own
schema says seconds: where that already says milliseconds, the view would bring back old sessions
that Better Auth takes for expired.

```text
CREATE VIEW auth_session AS
SELECT id, token, user_id, ip_address, user_agent, impersonated_by,
       expires_at * 1000 AS expires_at,
       created_at * 1000 AS created_at,
       updated_at * 1000 AS updated_at
FROM session;

CREATE VIEW auth_user AS
SELECT id, name, email, email_verified, image, role, banned, ban_reason,
       ban_expires * 1000 AS ban_expires,
       created_at * 1000 AS created_at,
       updated_at * 1000 AS updated_at
FROM "user";
```

Pass `session_table="auth_session"` and `user_table="auth_user"`. For a renamed column, write
`is_banned AS banned` in the same place. Without the admin plugin, leave its columns out:
`impersonated_by`, `role`, `banned`, `ban_reason` and `ban_expires`. A view has one way of naming
too, so name all of its columns the same way, and leave out no other column above: they tell the
store which way it is.

**Add your own columns to the view,** and those of other plugins. A column the view leaves out does
not reach `session.raw` or your user model.

### Stored times

A value with no time zone is read as UTC. That is right for SQLite. PostgreSQL's `timestamptz`,
which Better Auth creates since 1.3.11, carries its zone and is always right.

**On MySQL, and in a PostgreSQL `timestamp` column (a database first migrated by an older Better
Auth), run Better Auth with `TZ=UTC`.** Its built-in SQL adapter, with the `pg` and `mysql2`
drivers, writes the local time of the server it runs on. So does a Drizzle date column declared with
`mode: "string"`, before Better Auth 1.7.8. Leave `mysql2`'s `timezone` option unset or `Z`, and
give this application's MySQL connection the same `time_zone` as Better Auth's. Otherwise every time
is wrong by the difference:

- ahead of UTC, an expired session is still accepted for that many hours, and a ban lasts that much
  longer;
- behind UTC, sessions and bans end that much early, and a ban shorter than the difference never
  applies.

The store logs one `WARNING` when it reads a session that seems to have been created in the future.
It can only notice a server ahead of UTC, and only soon after a sign-in, so its silence proves
nothing. Changing the server's zone does not correct what is already stored: end the existing
sessions and set any running ban again.

**A stored `expiresAt` or `banExpires` must name an instant.** A value whose time zone gives no UTC
offset is not read as UTC: it is unreadable, the lookup is a miss (a `401`), and a `WARNING` comes on
every lookup. The store warns about the first field it could not read and stops, so the line names
that field: when `banned` is unreadable too, it names `banned`. An unreadable `banExpires` refuses
the user whatever `banned` says: a user row the store cannot read whole is a miss.

## SQL store parameters

`SqlAlchemySessionStore` takes an async engine. `SyncStoreAdapter` takes a synchronous SQLAlchemy
`Engine`, for an application that has no async driver, and the same table and column parameters.
Both need the `[sqlalchemy]` extra and a database driver of your choice. Every parameter is
keyword-only.

| Name | Default | Meaning |
|---|---|---|
| `engine` | required | The engine for the database Better Auth writes sessions to. The store never builds one. |
| `session_table` | `"session"` | The session table's name. |
| `user_table` | `"user"` | The user table's name. |
| `schema` | `None` | The schema both tables are in. `None` is the connection's default schema. |
| `session_columns` | `None` | Extra `session` columns that may be selected. `None` selects every column. |
| `user_columns` | `None` | Extra `user` columns that may be selected. `None` selects every column. |
| `max_concurrency` | `None` | `SyncStoreAdapter` only. The most lookups that may run on worker threads at once. `None` uses the engine pool's size plus overflow, or 8 where the pool states no size. |
| `statement_timeout` | `None` | Both stores, on PostgreSQL only. Seconds after which the server ends any statement of the store. Keep it below `lookup_timeout`. `None` sends nothing of the kind. See [When the database does not answer](#when-the-database-does-not-answer). |

**Call `await auth.startup()` in your lifespan, or pass `lifespan=auth.lifespan`.** It reads the live
schema once and makes one lookup with a made-up token, so a missing table or column, or a missing
grant, stops the application at startup instead of failing the first request. Without it, the first
lookup reads the schema, inside its request's `lookup_timeout`. `await store.connect()` reads the
schema and makes no lookup: it is for a store you use without a `BetterAuth`.

## The Redis store

`RedisSessionStore` is for a Better Auth server that runs with `secondaryStorage`. It needs the
`[redis]` extra, or a client of your own. Every parameter is keyword-only, and exactly one of `url`
and `client` is given.

| Name | Default | Meaning |
|---|---|---|
| `url` | `None` | A Redis URL. The store builds a client from it and closes that client in `aclose()`. |
| `client` | `None` | Your own `redis.asyncio.Redis`. The store never changes it and never closes it. |
| `key_prefix` | `""` | Put in front of every key the store reads. It must be the prefix Better Auth's `secondaryStorage` writes with: the official `@better-auth/redis-storage` uses `better-auth:` unless its `keyPrefix` says otherwise, and a storage you wrote yourself has the one you gave it. A prefix that UTF-8 cannot write is a `ConfigurationError`. |
| `max_bytes` | `65536` | The largest stored value the store parses. A larger one is a miss, with a `WARNING`. |
| `socket_timeout` | `2.0` | Seconds a client built from `url` waits on one socket operation. |
| `socket_connect_timeout` | `3.0` | Seconds a client built from `url` waits to connect. |

**A lookup is up to two `GET`s.** The first reads the session stored under the token. The second
reads `revoked-sessions-before-<userId>`. Better Auth 1.7.16 and later writes that key when all of
a user's sessions are revoked, or when the user is banned through the admin plugin. A session
created before the time it holds is a miss, as it is for Better Auth itself, even when the
session's own key is still in Redis. An earlier Better Auth does not write the key, and nothing
changes there. Revoking one session, or every session but the current one, writes no such time:
Better Auth deletes only those sessions' keys, and the user's other sessions stay valid, for
Better Auth and for this store alike.

**A Redis ACL must let the store read that key too.** Its full name is
`<key_prefix>revoked-sessions-before-<userId>`, so an ACL that allows `GET` on the whole prefix
already covers it. The second `GET` is sent only when the first found a session the store could
read; a miss stops before it. If the Redis user may not read the key, the store raises redis-py's
error for that lookup. `CookieVerifier` then refuses the request as `AuthServiceUnavailable`, the
uniform `401`, or the `503` under
[the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down). It logs one
`WARNING`, and no more until a lookup completes.

**A revocation the store cannot read is still a revocation.** If the key holds anything but a
whole number of milliseconds, or the session has no readable `createdAt` while the key exists,
the lookup is a miss and a `WARNING` is logged. Better Auth's own comparison lets such a session
through. This store does not, so a wrong value in that key refuses every session of that user
until the key is corrected or expires.

**The stored session and the user beside it must be the same person.** If `session.userId` and
`user.id` differ, the lookup is a miss and a `WARNING` is logged, because the first names the
revocation time and the second is who the request would be. Better Auth writes one id into both.
Code of your own can make them differ: a hook that gives a session another `userId`, or an id handed
to Better Auth in a spelling that only your database takes for the same one, such as an upper-case
uuid from the passkey plugin's `resolveUser`.

**The two deadlines apply to a client built from `url`.** An option of the same name in the URL's
query string, such as `?socket_timeout=5`, wins over the argument. Either way the value must be a
positive, finite number of seconds, or the store raises `ConfigurationError` when it is built.
With `client=`, set the deadlines on your own client: either argument with a value other than its
default raises `ConfigurationError`. A deadline covers one socket operation, so a Redis that has
stopped answering can cost one lookup a few multiples of it. `lookup_timeout` bounds the request
as a whole.

## When the database does not answer

`CookieVerifier` gives one request's store lookups `lookup_timeout` seconds together, 5 by default.
A request that runs out is refused as `AuthServiceUnavailable`, the uniform `401`, or the `503`
under [the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down). Route code that
calls the store itself gets the exception as the store raised it, whatever the setting. One
`WARNING` of the kind `LookupDeadlineExceeded` is logged, and not again until a lookup completes.
A lookup is also cancelled when its request is cancelled, as a server may do when the client has
gone.

What happens to the call that was running depends on the store:

- **`SqlAlchemySessionStore`** cancels its database call once and returns to the request at once.
  SQLAlchemy and the driver then cancel the statement on the server and close that connection, and
  a later lookup opens a new one. The connection counts against the engine's pool until that has
  ended, so a database that still answers never has more connections from the store than the pool
  allows. While the pool is full, further lookups wait for a connection and are refused at their
  own deadline. If the server has stopped answering altogether, the store stops waiting for it
  after 5 seconds and frees the connection's place in the pool. When the server answers again, it
  holds no connection of the store beyond the pool's.

  On MySQL, the async drivers `asyncmy` and `aiomysql` only close the connection. The server may run
  the statement on, so more statements can wait there than the pool has connections. Set MySQL's
  `max_execution_time` for this application's connections.
- **`SyncStoreAdapter`** cannot interrupt a worker thread. The statement runs on, and its thread and
  its connection stay taken until the database answers, the driver gives up, or the server ends
  the statement. The adapter never runs more threads than `max_concurrency`. Further lookups wait
  without starting a thread, and are refused at their own deadline. With `statement_timeout=` set,
  the server ends the statement at the bound, and the thread's slot and its connection come back
  then, even while the database is still blocked. The adapter logs that end as well: after the
  `WARNING` for the deadline comes a second one naming SQLSTATE `57014`.
- **`RedisSessionStore`** cancels the `GET` it was waiting for. A reply that arrives afterwards is
  never read by a later lookup, because redis-py closes the connection of a cancelled command.
  `tests/e2e/test_redis_cut_reply_live.py` proves that against a live Redis.

Set these for either store:

- **A statement timeout on the server that is shorter than `lookup_timeout`**, so a statement nobody
  waits for ends by itself. There are two ways to set it, described in
  [A statement timeout](#a-statement-timeout).
- **A connect timeout in the driver.** A lookup that finds no idle connection opens one inside its
  own deadline, so keep `lookup_timeout` well above the time a new connection takes.
- **For `SyncStoreAdapter`, the driver's own timeouts**, so a thread waiting on a server that never
  answers is given back. A statement timeout cannot do this: the server never hears of a call
  stuck opening a connection, or of one on a network path that has gone dead. psycopg and
  psycopg2 both take libpq's connection settings for it: `connect_timeout`, the TCP keepalive
  settings and `tcp_user_timeout`.

The `[sqlalchemy]` extra needs SQLAlchemy 2.0.38 or newer. Before 2.0.24, a cancelled connection
is dropped without cancelling its statement on the server. Before 2.0.38, a server that stops
answering and then answers again can keep a connection the store has given up.

`tests/e2e/test_store_cancellation_live.py` proves the async store's part against a live Postgres
on `asyncpg`. With the `session` table locked, no statement of a refused lookup is left on the
server. Against a server that stops answering, during a statement or while a connection is being
returned to the pool, the abandoned calls end and their places in the pool come back, by the
store's own 5-second limit where the driver would wait for good. Once the server answers again,
it is asked directly, and it holds only the pool's connections. Each case runs with and without
`statement_timeout=`, and one more case stops the server at the statement that sets the timeout.
The cases without it were also measured by hand on `psycopg`. Other drivers are not measured; a
statement timeout covers them.

### A statement timeout

**On Postgres, pass `statement_timeout=` to either SQL store.** It bounds only the store's own
statements, so it works on an engine the store shares with the rest of the application.
`SyncStoreAdapter` takes it with the same meaning, sends the same statements and refuses the same
engines as `SqlAlchemySessionStore`:

- Every transaction the store opens sets
  `SELECT set_config('statement_timeout', <ms>, true)` before it reads anything. That covers each
  lookup, and the schema read that `connect()` and the first lookup run. The schema read sets a
  probe just before it (see below).
- The setting lasts until the end of that transaction, and the store always ends it with a
  `ROLLBACK`. Other statements on the same pool keep their own timeout.
- For the store's transactions, the store's value replaces a timeout set on the role or the
  database, even a shorter one.
- The value is in seconds and is rounded up to whole milliseconds. Below one millisecond it is
  one, never zero, because Postgres reads zero as no timeout. It must be positive and finite, and
  at most 2147483.647 seconds. Otherwise the store raises `ConfigurationError` when it is built.
- Keep it below `lookup_timeout`, so the server ends a slow statement before the request gives up
  on it.
- On any other database the option raises `ConfigurationError` when the store is built.
- It bounds the statements that follow it in a transaction. It does not bound itself, the
  schema read's probe before it, the `ROLLBACK`, or the statements SQLAlchemy sends when it opens
  a connection.
- With the option set, a lookup sends two statements instead of one: the setting, then the lookup.
  The schema read sends three more: a probe, the setting, and a read of both that checks the
  setting held (see below).
- The role needs no grant for it beyond `SELECT` on the two tables.

**Both values can be read, so a test can hold the pair.** `store.statement_timeout` is the value
applied, in seconds, or `None`, and `store.engine` is the engine you passed. Assigning to either
name changes what it answers and nothing in the store. `verifier.lookup_timeout` is the other
side:

```text
assert store.statement_timeout is not None and verifier.lookup_timeout is not None
assert store.statement_timeout < verifier.lookup_timeout
```

A `CookieVerifier` built with a `SqlAlchemySessionStore` or a `SyncStoreAdapter` whose
`statement_timeout` is not below its `lookup_timeout` logs one `WARNING` with both numbers, and
starts as before.

When the server ends a lookup, the store raises `AuthServiceUnavailable`, whatever the setting,
and route code that calls the store gets it as raised. The bridge answers it with the uniform
`401`, or the `503` under
[the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down). The store logs one
`WARNING` naming SQLSTATE `57014`, and no more until a lookup completes. When the server ends the
schema read in `connect()`, `connect()` raises SQLAlchemy's `DBAPIError`, as it does for any
database error. Nothing is kept, so the next `connect()` or lookup reads the schema again.

**An engine in `AUTOCOMMIT` is refused.** There each statement is a transaction of its own, so the
setting would end before the lookup runs. With `statement_timeout=` set, `connect()` and every
lookup raise `ConfigurationError` on such an engine, and no lookup reaches the database. That holds
for an engine built with `isolation_level="AUTOCOMMIT"`, for a copy made with
`engine.execution_options(isolation_level="AUTOCOMMIT")`, and for an engine switched that way after
`connect()`. One case is not seen: code of your own that puts single pooled connections into
autocommit after the schema was read, in a pool event listener for example.

**The check reads back a value only its own transaction can hold.** Your application may give its
connections a `statement_timeout` of its own, for example with `SET` in a `connect` listener. If
that value equals the store's, the setting alone cannot tell the store's value from yours. So the
schema read first sets a random probe in a setting of the library's own,
`fastapi_better_auth.discovery_probe`, for that transaction alone. It then sets the timeout, and
reads both back. The check passes only when the probe is the one it just set and the timeout is
the store's. On an engine in `AUTOCOMMIT` the probe is gone by then, so the store refuses it even
when your value is equal. On an engine that keeps a transaction, an equal value of yours is fine,
and the store's own setting still bounds its statements if you change yours later. After the
schema read, that setting reads as an empty string on the connection, not as unset. It needs no
grant.

**With `SyncStoreAdapter`, it is also what gives a worker thread back.** A lookup abandoned at
its deadline keeps its thread, its slot and its pooled connection until the database call
returns, because a thread cannot be interrupted. The server ends that call at the bound. So the
slot and the connection come back at the bound, even while the lock or the load that held the
statement is still there. Without the option they stay taken until the database answers.

**What it does not do.** It ends a statement that a reachable server is running. It does not end
a call stuck opening a connection, or one waiting on a network path that has gone dead, because
the server never hears of those. On a worker thread that is the case that hurts most. It belongs
to the driver's own settings: see the driver timeouts in
[When the database does not answer](#when-the-database-does-not-answer).

`tests/e2e/test_store_statement_timeout_live.py` and
`tests/e2e/test_store_statement_timeout_discovery_live.py` prove all of this against a live
Postgres on `asyncpg`, the first for a role holding only `SELECT` on the two tables.
`tests/e2e/test_sync_store_statement_timeout_live.py` and
`tests/e2e/test_sync_store_statement_timeout_discovery_live.py` prove the same for
`SyncStoreAdapter` on `psycopg` (3) and `psycopg2`, on asyncio and trio, and that the slot and
the connection come back. Other drivers are not tested.

**Where the session token shows on the server.** The token is the lookup's key, so every lookup
sends it to Postgres. What the server shows of it depends on the driver:

- asyncpg and psycopg (3) send values apart from the statement's text. `pg_stat_activity` and the
  log line of a failed statement show `$1` in the token's place. A failed statement's log entry
  adds the values only where `log_parameter_max_length_on_error` is not `0`, its default.
- psycopg2 writes each value into the text before it sends it. `pg_stat_activity` shows the token
  of a running lookup, and the server's log shows it for every lookup that fails, since Postgres
  logs a failed statement's text by default (`log_min_error_statement`). A lookup the bound ends
  is a failed statement, so with `statement_timeout=` set such lines become routine during a
  stall.

So prefer psycopg (3) to psycopg2 with `SyncStoreAdapter`. On any driver, a server set to log
statements (`log_statement`, `log_min_duration_statement`) logs the token with them. For asyncpg
and psycopg, two settings keep values out, one for each kind of line:
`log_parameter_max_length = 0` for a logged statement, and
`log_parameter_max_length_on_error = 0` (the default) for a failed one. For psycopg2 neither
does. Keep that view and those logs to people you would trust with the `session` table. A raw
session token can be a credential on its own: see
[SECURITY.md](../SECURITY.md).

**Everywhere else, set the timeout in the database.** On Postgres, set it on the role:
`ALTER ROLE <role> SET statement_timeout = '3s'`. It applies to connections opened after it, so
restart the application or recycle its pool. It bounds every statement the role runs, so give the
store a role of its own if the application must run longer statements. On MySQL, set
`max_execution_time`, in milliseconds, on every connection of the store's engine:
`connect_args={"init_command": "set session max_execution_time = 3000"}`. It ends a lookup that
waits, but not the store's read of the schema at startup.

### Reading the schema at startup

A SQL store that did not read the schema at startup reads it inside a request, under that request's
`lookup_timeout`. A read that takes longer than that never finishes inside a request. Pass
`lifespan=auth.lifespan`, or call `await auth.startup()` in your lifespan, where no request's
`lookup_timeout` applies. With `statement_timeout=` set, each statement of that read is still bounded
by it.

**What bounds the start.** `auth.startup()` gives a store 30 seconds for everything: the connection,
the schema read and the lookup. Where `lookup_timeout` is longer, it gives that. Then it raises
`ConfigurationError`, and the call it was waiting for ends as an abandoned lookup does; see
[When the database does not answer](#when-the-database-does-not-answer). With `SyncStoreAdapter` the
worker thread stays in the driver, and on asyncio a Python process does not exit before its thread
ends. So the start fails, and the process can hang after it for as long as the driver waits: set the
driver's own `connect_timeout`. `connect()` has no limit of its own.

**Start up on the event loop that serves the requests,** as a lifespan does. The connections an
asynchronous driver and redis-py keep in their pool belong to the loop that opened them. After
`asyncio.run(auth.startup())` in a script that then runs the server, an application with
`auth.lifespan` can fail to start, and without it the first request can be refused.

**With several workers, one that cannot start can make the server stop the others too,** as uvicorn
does since 0.50.0; before, it started a new worker again and again. So a worker that is replaced
while the database is away can take healthy ones with it. That holds for
`auth.startup()` in every mode, and for `connect()` in a lifespan.

## Integer and uuid ids

Better Auth can let the database generate ids (`advanced.database.generateId: "serial"` or
`"uuid"`). The SQL stores read the type of the id columns (`session.id`, `session.userId`,
`session.impersonatedBy` and `user.id`) when they read the schema:

- An integer id is handed on as decimal digits, and a uuid as lowercase hyphenated text: the text
  Better Auth itself writes. `Session.id`, `User.id` and `Session.raw` always carry string ids.
- An id is accepted only as the type its column promises. Any other value reads as missing.
- `fetch_user_by_id` binds the id as the column's own type, and only from that canonical text.
  `"07"`, `" 7"` or upper-case hex is a miss, and no query runs.

Text ids, Better Auth's default, are read exactly as before. Integer ids and uuids stored as text
are tested on SQLite. Native Postgres ids are tested against live Better Auth servers that run
`generateId: "serial"` and `"uuid"`, each on a database of its own. Under `"serial"` the id columns
are `integer`, and under `"uuid"` Postgres's `uuid`. Under both, `session.impersonatedBy` stays
`text`, so one session row holds two kinds of id. The live tests cover:

- the column types, and that the store reads each id column as the type the database reports;
- `SqlAlchemySessionStore` on `asyncpg`, behind a FastAPI route, until sign-out;
- `fetch_user_by_id` on the canonical id, which is found, and on other spellings and out-of-range
  integers, which are misses for which no statement is sent;
- the same reads through `SyncStoreAdapter` on `psycopg` and on `psycopg2`;
- Mode C, whose ids are strings equal to Mode A's;
- an impersonated session, in Mode A and Mode C;
- a ban through the admin plugin's route, read by the user's id, and a ban written to the user's
  row, which Mode A refuses while the user's session still exists.

Not tested live: `secondaryStorage` with serial or uuid ids, and any database but Postgres.
