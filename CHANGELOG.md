# Changelog

After reading this page you know what changed in each release of `fastapi-better-auth-bridge`,
and what you have to change when you upgrade.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project is
pre-1.0, so any release may change behaviour, a patch release too. From 0.9.2 on, what you may
have to do about a change stands under that release's "Upgrade notes". The full release notes for
each version are on the
[GitHub releases page](https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases).

## [Unreleased]

### Upgrade notes

- **A session store of your own has to answer a session with that session's user.** `CookieVerifier`
  now compares `StoredSession.user_id` with `StoredUser.id` and with the `id` in its `payload`, as
  text, and refuses the request as signed out, with a `WARNING`, when either differs. Check what your
  store puts there: one user's id in two of your tables, or one uuid in two spellings, was accepted
  and is refused now. A number and its digits are the same id, and so are bytes and the text they
  hold, and a `uuid.UUID` and its lower-case text with hyphens. `None` is nobody's id.
  `SqlAlchemySessionStore`, `SyncStoreAdapter` and `RedisSessionStore` always answer one id.
- **`auth.lifespan` and `auth.startup()` now ask the session store and the key set, and stop the
  application if one of them cannot be used.** They did nothing in Mode A and Mode B. One verifier's
  fault stops the whole application, also while another verifier could serve. If you use one of the two
  there, an application that starts today does not start any more when:
  - the session store cannot be reached, refuses the login, or does not answer within 30 seconds, or
    within a longer `lookup_timeout`;
  - a SQL store cannot read its tables: a table or a required column is missing, the role lacks
    `SELECT` on one of the two, or the database cannot join them;
  - a SQL store has `statement_timeout=` on an engine in `AUTOCOMMIT`. Until now every lookup failed
    there, and the application started;
  - the Redis user may not read a session's key or `revoked-sessions-before-<userId>`;
  - a store of your own raises for a token it does not know. `None` and a `SessionError` are answers,
    but not an `AuthServiceUnavailable`;
  - a store of your own needs something that only a request has, such as a database session that your
    middleware opens;
  - your lifespan opens a store's connection pool after `auth.startup()`: open it before;
  - the key-set address answers with anything but a key set, such as a `404` or a redirect, or with
    keys and none for `algorithms=`. A server that was switched to another algorithm can go on
    answering the old key alone until it signs its next token.

  Mode B still starts when the auth server gives no answer, or a `408`, `425`, `429` or `5xx`. It does
  not when a proxy answers a `404` or a page of its own in the server's place. Mode C is as before. To
  leave a fault to the first request, as it was, do not pass `auth.lifespan` and do not call
  `auth.startup()`.
- **With several workers, one that cannot start can make the server stop the others too,** as uvicorn
  does since 0.50.0; before, it started a new worker again and again. So a worker that is
  replaced while the database is away can take healthy ones with it. That is already so with
  `await store.connect()` in a lifespan, and in Mode C.
- **A test that runs `auth.lifespan` now reaches the store and the key set.** A stub store gets one
  `fetch_session_by_token()` with a token it was never given, and a stub `Transport` gets one `get()`
  that a test may not have counted. A stub store that raises there stops the application. So does a
  stub `Transport` that answers something that is no key set, such as `{}` or a mock's own status;
  one that raises is a `WARNING`, and the application starts, except for a `ConfigurationError` or an
  `InvalidCredential` of this library, which stops it. `app.dependency_overrides` does not change
  that: it replaces what a route asks, not what the lifespan runs. Without a stub, the test asks your
  real database and auth server. A suite that starts one application more than once can fail at the
  second start; [Testing](docs/testing.md#when-the-application-has-a-lifespan) says what helps.
- **`CookieVerifier` and `JwtVerifier` have a `prepare()`,** so `isinstance(verifier,
  PreparedVerifier)` is true for them, and for a subclass of yours, which then takes part in the
  start.
- **The checks of a SQL store's schema now come with `auth.lifespan` too,** those that 0.11.0 brought
  included. Until now they came only at `await store.connect()`, or with the first request that needed
  the store.

### Security

- **`CookieVerifier` did not check that the user it got from a store is the session's.** With a session
  store of your own that answers a session with another user, the request was signed in as that user.
  You are affected only with a store of your own that can do that. The verifier now compares the ids
  for every store; see the upgrade note above.

### Added

- **A store logs a `WARNING` for an `impersonatedBy` that it cannot read,** such as bytes, a fraction or
  a list. `Session.impersonated_by` is `None` then, which also means that nobody is impersonating.
  The session is not refused for it, as before. The line comes once per store object and names the
  type of the value, not the value. `RemoteVerifier` writes no such line.
- **`auth.lifespan` finds a session store that cannot answer, and an address without a key set, before
  the first user does.** `CookieVerifier.prepare()` looks a made-up session up in its store, and
  `JwtVerifier.prepare()` fetches the key set, which the first token then finds. The error names the
  store's class with the driver's error class and SQLSTATE, or the key set's address and what was
  wrong there. See [Mode A](docs/mode-a-cookie.md#start-up) and [Mode B](docs/mode-b-jwt.md#start-up).

### Fixed

- **A token or a user id with a NUL character is a miss on PostgreSQL,** and nothing is sent.
  PostgreSQL's text cannot hold one, so its driver or the server raised an error, and the request was
  refused as `AuthServiceUnavailable`, with the `WARNING` of an outage. A database whose text can hold
  one, such as SQLite or MySQL, is asked as before.
- **`RedisSessionStore(key_prefix=...)` accepted a prefix that UTF-8 cannot write.** With redis-py's
  defaults, no session could be found then. It is now a `ConfigurationError` when the store is built.
- **A session store of your own may leave the user out and give `StoredSession.user_id` as a number or
  a `uuid.UUID`.** Every such request was a `401`, with the error logged at `ERROR`.

## [0.11.0] - 2026-12-28

### Upgrade notes

- **Do not use a SQL store while Better Auth's `preserveSessionInDatabase` is on.** Together with
  `secondaryStorage` and `storeSessionInDatabase`, that option keeps the database row of a session
  that was signed out or revoked. Before Better Auth 1.7.0, `SqlAlchemySessionStore` and
  `SyncStoreAdapter` accept such a session's cookie until its `expiresAt`.
  [Stores](docs/stores.md) says what to use instead, and what to do about rows that were already kept.
- **`RedisSessionStore` refuses a stored session whose `session.userId` and `user.id` differ.** Better
  Auth writes one id into both. Code of your own can make them differ: a hook that gives a session
  another `userId`, or an id handed to Better Auth in a spelling that only your database takes for
  the same one, such as an upper-case uuid from the passkey plugin's `resolveUser`. Such a session is
  now answered as signed out, with a `WARNING`. `SqlAlchemySessionStore` and `SyncStoreAdapter` answer
  it the same way when your database takes the two ids for one.
- **A `Transport` of your own has to give `status_code` as an `int`.** An answer whose status is
  anything else, such as `200.0` or a number type of another library, is now refused in every mode;
  a value that merely equalled 200 was taken for a 200. The `reason` says `<redacted>` where the
  number would stand. From `RemoteVerifier`'s startup probe it is a `ConfigurationError`, which is
  remembered until the application restarts. `HttpxTransport` and `Httpx2Transport` always give an
  `int`.
- **A SQL store does not start on a table with two columns for `expiresAt`, `userId` or
  `banExpires`,** such as `expiresAt` beside `expires_at`: it cannot tell which one Better Auth
  writes. Remove the one that Better Auth does not write, or give it another name. That includes a
  generated `"expiresAt"` column that only copies `expires_at` for this library: the store reads
  `expires_at` itself. This refusal, and the one in the next note, comes at `await store.connect()`.
  Without that call the application starts, and every request that needs the store is a `500`.
- **A SQL store does not start on a `user` table with `banExpires` or `banReason` and no `banned`,** nor
  on one with `ban_expires` or `ban_reason` and no `banned`, unless `emailVerified`, `createdAt` or
  `updatedAt` shows that the table has Better Auth's own names: a snake-case column is yours there.
  Better Auth's admin plugin declares them together with `banned`, so `banned` may have another name
  there, and the store would not see a ban. Give the store a view that names it `banned`; see
  [Which schemas the SQL stores read](docs/stores.md#which-schemas-the-sql-stores-read).
- **A `user` table with snake-case names, beside a `session` table with Better Auth's own, is read as
  Better Auth's.** Your user model gets `emailVerified`, `createdAt` and `updatedAt` where it got
  `email_verified`, `created_at` and `updated_at`, so a field with
  `validation_alias="email_verified"` falls back to its default: change the alias. **`user_columns=`
  no longer keeps these out, nor `ban_reason`:** Better Auth's own columns are selected whatever the
  list says, and they are now known as its own. Dates arrive as `datetime`, and a ban ends at its
  `ban_expires`. If `ban_expires` or `ban_reason` there is a column of your own, give the store a view
  without it. On SQLite a date that cannot be read, such as one in seconds, is a `401`. In a table with
  Better Auth's own names, a snake-case column is still yours.
- **From a SQL store, an `emailVerified` that is no boolean reaches your user model as it is
  stored,** on every database. A boolean is `true` or `false`, `0` or `1`, or a single byte 0 or 1.
  On PostgreSQL two of these were a `401` and are accepted now: a `bytea` of one such byte, and a
  number 0 or 1 where your user model takes only a real boolean. The library's `User` still reads a
  word or a number that pydantic takes for a boolean, such as `'false'`, and it refuses anything
  else, such as the time of the verification: that request is a `401`. This refusal writes no line
  in the log: only its `reason` names the field. If your column holds such a value, declare
  `email_verified` in your user model as what it is, or give the store a view that has a boolean
  there.
- **The `reason` of a failed fetch names the HTTP client's own error,** such as `[ConnectError]`,
  where it said `[TransportFailure]` for every one of them. This is the `reason` of an
  `AuthServiceUnavailable` from `RemoteVerifier` or `JwtVerifier` with `HttpxTransport` or
  `Httpx2Transport`, and the same words in the `ConfigurationError` that `RemoteVerifier.prepare()`
  raises at startup. If you search your logs for `[TransportFailure]`, search for the class names
  instead. A timeout reads as before, and so does an error from a `Transport` of your own, unless its
  class name is no plain label (ASCII letters, digits and `_`, at most 64): it reads `[<redacted>]`.
- **`RemoteVerifier(refuse_unsigned_bearer=True)` needs `secret=` or `secrets=`,** and refuses more
  servers. Without a secret its constructor raises a `ConfigurationError`: pass the secret your
  Better Auth server signs with, or leave the flag off. The secret also turns on the local check of
  each cookie's signature, so a wrong one signs nobody in. Without the flag, a server that accepts
  an unsigned bearer token gets a `WARNING` and is not refused. The probe now sends a cookie signed
  with the secret, and your server has to set that cookie again in its answer. An application that
  started before stops with a `ConfigurationError` if the secret is not the server's, if
  `cookie_name`, `secure_prefix` or `secure_cookies` do not spell the server's cookie, if the server
  runs the `customSession` plugin on Better Auth before 1.7.8, if a proxy removes `set-cookie` or
  sets that cookie on every answer, or if a `Transport` of your own hands over only one of several
  `Set-Cookie` lines. One that runs neither `auth.startup()` nor `auth.lifespan` starts. With a
  wrong secret or cookie name, nobody is signed in there, as before; in the other cases, each
  request with a correctly signed session cookie is a `500`. Startup now also needs the auth
  server's database: that cookie is the first request that reads it. An answer to the made-up bearer
  token that is not `200` with `null`, and no temporary status, is refused as well: a `401` or a
  login page from a proxy, for example.
  [`requireSignature`](docs/better-auth-server.md#requiresignature-a-raw-session-token-is-a-bearer-credential)
  says what to check. Without the flag nothing new is refused.

### Security

- **`SqlAlchemySessionStore` and `SyncStoreAdapter` could hand on `emailVerified` as true when the
  database says false.** Where the database has no boolean type of its own, such as SQLite and
  MySQL, they read every value that is neither empty nor the number 0 as `True`, also a MySQL
  `BIT(1)` that holds 0, or the text `'false'` on SQLite. You are affected if your `emailVerified`
  column holds such values and your application decides something on `session.user.email_verified`.
  Better Auth's own migration makes neither column. The stores now read a `BIT(1)` as the boolean
  it is and hand on any other value as it is stored; see the upgrade note above. Upgrade, and look
  again at what was allowed to users whose column does not say true.
- **`SqlAlchemySessionStore` and `SyncStoreAdapter` could answer a session with another user.** They
  left it to the database to find the user of a session. Where its collation ignores case or accents,
  as MySQL's default does, or spaces at the end, a session whose own user no longer exists could be
  answered with a user whose `id` differs only in that, such as `ann` for `Ann`. You are affected on
  such a database if sessions can outlive their user and two of your ids can differ only in that. The
  stores now compare the session's `userId` with the `id` of the user they read, both as text, and
  answer a miss with a `WARNING` when the two differ. Upgrade, and delete the sessions whose user is
  gone.
- **`RemoteVerifier(refuse_unsigned_bearer=True)` could pass a server that accepts an unsigned
  bearer token.** The probe knows such a server by a cookie in its answer. Where that cookie does
  not arrive, behind a proxy that removes `set-cookie` or with the `customSession` plugin of Better
  Auth before 1.7.8, the server passed. So it did if something in front of Better Auth answered the
  probe instead, with a `401` or a login page. You are affected if you rely on the flag in such a
  deployment. The probe now sends a third request, with a cookie signed with your server's secret,
  and refuses a server that does not set that cookie again. Upgrade, and pass `secret=`, which the
  flag now needs. The limit: anything on the way that treats a request with `Authorization`
  differently from one with a cookie hides the posture.

### Added

- **The SQL stores read the tables that Better Auth generates for Drizzle and Prisma,** without a
  setting: snake-case column names, and on SQLite dates in whole milliseconds. Two columns for
  `impersonatedBy` or `emailVerified` in one table are a `WARNING`. See
  [Which schemas the SQL stores read](docs/stores.md#which-schemas-the-sql-stores-read).
- **`BetterAuth.outages()` tells your application when a verifier keeps refusing because a service it
  needs cannot answer.** It lists each verifier that has refused with `AuthServiceUnavailable` at
  least three times one after another, over at least 30 seconds, until it verifies a session. Each
  entry is an `Outage` with `credential_source`, `since`, `last` and `refusals`.
  [Outages](docs/outages.md) has a recipe for one alert and one all-clear, and says what is not seen.
- **`RemoteVerifier` logs a `WARNING` when it cannot use the auth server.** An auth server that
  could not be reached, timed out, or answered an error or something that is no session refused every
  request and left nothing in the log. So did a full outbound queue. The line names the address and
  the cause, once per cause: it comes again only after a call has completed, and no more than once in
  60 seconds. See
  [When the auth server cannot be used](docs/mode-c-remote.md#when-the-auth-server-cannot-be-used).
- **`JwtVerifier` logs a `WARNING` when the key set cannot be fetched, also when no usable key set is
  left.** Before, a first fetch that failed was silent, and in a long outage the line stopped once
  the set on hand was older than `max_stale`, just when every token began to be refused. The line for
  a set that is still served now ends with the cause, and a log filter or handler of yours that
  raises on it no longer changes the answer. See
  [Logging](docs/logging.md#what-is-logged).

### Changed

- **One stored session is one user.** `RedisSessionStore` read the revocation time by
  `session.userId` and handed on the user in the same document, without comparing the two. It now
  compares them and answers a miss when they differ. `RemoteVerifier` does not compare them.
- **A stored SQLite date that cannot be read is a miss,** with a `WARNING` that names the column. The
  request is a `401`, also with `unavailable_status=503`: the database did answer.
- **Text that names no instant is no date,** in every store and in remote mode: a day with a `Z` and no
  time, such as `2099-01-01Z`; a character before the `Z` that is no digit; or a number written as
  text. Better Auth writes none of these.

### Fixed

- **On Python 3.10, `SqlAlchemySessionStore` and `SyncStoreAdapter` could not read the dates Better
  Auth writes into SQLite.** Every session there was a `401`, with a `WARNING` that the lookup could
  not complete. Python 3.11 and later, and other databases, were not affected.
- **The warning about Better Auth's `session_data` cookie did not know that cookie in numbered
  parts,** which is how Better Auth writes it when the value is long. It now knows both forms. The
  cookie was never read, in either form.
- **A log filter or handler of yours that raises no longer changes an answer.** `logging` lets such
  an error out of the library's log call, so a request with a valid session could be refused or
  answered with a `500`, and `connect()` or `startup()` could fail. An ordinary error from your
  logging is now dropped wherever a request or a start-up writes a line. A `KeyboardInterrupt` or a
  cancellation still leaves.
- **`Session.impersonated_by` was `None` when the stored `impersonatedBy` was a number.**
  `RedisSessionStore` and `RemoteVerifier` now read an integer as its decimal text, as the SQL
  stores do for an integer column. `Session.raw` still holds the number.
- **A token or a user id that UTF-8 cannot write is a miss in every store,** and nothing is sent to the
  database or to Redis. `fetch_session_by_token()` and `fetch_user_by_id()` raised a
  `UnicodeEncodeError` for a `str` with an unpaired surrogate. No cookie can carry one; an id that
  your own route hands to the store can.
- **The `WARNING` that names Better Auth's columns a table does not have comes once per store object,**
  also while the store refuses the other table with a `ConfigurationError` and reads the schema again
  on every lookup. It comes again only when other columns are missing.
- **A line about a session store is written after its error has been handled,** so a log handler of
  yours that reads `sys.exc_info()` by itself finds no error there. What the lines say, and how often
  they come, has not changed.
- **An error of your own keeps its cause when a log handler raises it again.** An exception that
  escapes your verifier, rule or membership lookup is logged at `ERROR`, and what a handler raises
  there is dropped. If that is the same exception, it now keeps its traceback and its cause for
  another handler that writes its records later.
- **A cookie that a proxy sets on every answer is no longer taken for an accepted bearer token.**
  Behind such a proxy, `RemoteVerifier` logged the `requireSignature` warning about a server that had
  it set, and `refuse_unsigned_bearer=True` refused that server. The probe now compares the names of
  the cookies with those of its bare request.
- **The ten seconds between two readiness probes count from the end of a failed one.** With
  a slow auth server, the requests that waited for a `RemoteVerifier`'s probe are refused together
  with the one that sent it, and none of them sends another. So a server that does not answer is asked
  again later than before, with `refuse_unsigned_bearer=True` or without it.

### Documentation

- [Shared secret](docs/shared-secret.md) now says when the old secret has to leave `secrets=[...]` in a
  rotation, and what a rotation does in Mode C and to CSRF tokens. [Mode B](docs/mode-b-jwt.md) now says
  that other tokens signed with the same keys need another `aud`.
- [Stores](docs/stores.md) said that Better Auth puts no prefix in front of its Redis keys. Its own
  package, `@better-auth/redis-storage`, uses `better-auth:` unless told otherwise, and
  `RedisSessionStore(key_prefix="better-auth:")` reads those keys.
- [Mode B](docs/mode-b-jwt.md) now says how much longer a JWT can outlive its session when Better
  Auth's `cookieCache` is on, which Better Auth version to run, and what a cancelled request does to
  the wait between two fetches of the key set.
- [Stores](docs/stores.md) now says what a switch of `secondaryStorage` needs, which store to use with
  `storeSessionInDatabase`, and that Better Auth before 1.7.8 stores a Drizzle `mode: "string"` date
  in local time.
- [Choosing a mode](docs/choosing-a-mode.md) now says which modes see a refusal of your own inside
  Better Auth, and the [security policy](SECURITY.md) what the HTTP and Redis clients can still hold
  after a cancelled request.
- [Logging](docs/logging.md), [Troubleshooting](docs/troubleshooting.md) and
  [Mode C](docs/mode-c-remote.md) now say exactly when the library tries again after a failed attempt.

## [0.10.0] - 2026-12-24

### Upgrade notes

- **The session cookie is read under its one name.** `CookieVerifier` and `RemoteVerifier` also
  accepted it in numbered parts, `<name>.0`, `<name>.1` and so on, and joined them. Better Auth
  splits its `session_data` and `account_data` cookies that way, but never the session cookie, so
  every session cookie it sets is read as before. If something of your own splits the session
  cookie, such as a proxy, send it whole: a numbered name is now another cookie's, and it is
  ignored. Beside the session cookie it no longer makes the request a `401`, and beside another
  credential, such as a bearer token, no longer a `400`. On its own it is a request without a
  session cookie: `401` where a session is required, anonymous where it is optional, and
  `RemoteVerifier` sends nothing to the auth server.
- On MySQL, or with a PostgreSQL `timestamp` column, run Better Auth with `TZ=UTC`. If it ran in
  another zone, also end the existing sessions and set any running ban again: what is already stored
  stays wrong. See [Stored times](docs/stores.md#stored-times).

### Added

- **`SqlAlchemySessionStore` and `SyncStoreAdapter` log one `WARNING` when a session seems to have
  been created in the future.** The session's `createdAt` then has no time zone and is probably the
  auth server's local time, so expiry and bans are wrong by the same amount. Once per store object,
  and a warning only: nobody is refused for it. See
  [Stored times](docs/stores.md#stored-times).

### Changed

- `VERIFIED_BETTER_AUTH` now ends with 1.7.32. The canary tests it as a pinned version.

### Fixed

- **The documentation said that Better Auth writes UTC into SQLite and MySQL columns, which carry no
  time zone.** That is right for SQLite only. On MySQL, and in a PostgreSQL `timestamp` column, its
  built-in SQL adapter, with the `pg` and `mysql2` drivers, writes the local time of the server it
  runs on: run Better Auth with `TZ=UTC`. PostgreSQL's `timestamptz` is not affected.
  [Stored times](docs/stores.md#stored-times) says what goes wrong otherwise, and what to do about
  the times already stored.
- **The ids of a session could stay on the traceback of a refusal.** When a user record did not fit
  your user model, the refusal from `CookieVerifier` or `RemoteVerifier` still held the session's
  id and, for an impersonated session, the administrator's, in the frame locals that an error
  reporter reads. So could the user's or the session's id when a deployment's log filter raised on
  a `stored ... is unusable` warning, on the error that left a SQL store, `RedisSessionStore` or
  `RemoteVerifier.verify`. Neither happens now.

## [0.9.5] - 2026-12-24

### Upgrade notes

- `anyio` 4.15 or later is required. See Changed, below.
- With `unavailable_status=503`, change a search or an alert for `AuthServiceUnavailable503`: drop
  the `503`. See Changed.
- If your application makes its own session tokens, percent-encode the whole cookie value. See
  Fixed.

### Security

- **After a short rush of requests, `SyncStoreAdapter` and `RemoteVerifier` could refuse every
  request while no slot was in use.** This happened on asyncio with `anyio` 4.9 or older, which this
  library accepted. A request waiting for a slot could reach its deadline just as a slot came back,
  and the next in line was then never told that it was free. Every later request queued behind the
  others and was refused at its own deadline, as if the store or the auth server were down. It
  lasted as long as requests kept coming. In `RemoteVerifier` the deadline is `queue_timeout`, so it
  could happen since 0.3.0. In `CookieVerifier` with `SyncStoreAdapter` it is `lookup_timeout`,
  since 0.7.0; before that, only if your application cancelled requests itself. With `anyio` 4.14.1
  or older, also since 0.3.0, more calls than `max_concurrency` or `concurrency` allows could run at
  a time, up to twice as many when every slot came back at once. `anyio` 4.15 has neither fault, and
  this library now requires it. If you cannot upgrade this library yet, install `anyio` 4.15 or later
  beside the version you have.
- **A record of one request could still lead to the session token or the user id of another, for a
  moment, when a database driver raised the same exception object for both.** `SyncStoreAdapter`'s
  worker thread and the caller waiting for it each kept a name for the lookup, parameters included,
  while its error passed. An error reporter that reads the frame locals of a logged traceback could
  find them there. Neither frame names the lookup any more. The answers and the refusals are
  unchanged.
- **`RemoteVerifier` could ask the auth server many times about one dead cookie.** It remembers for
  30 seconds that a cookie names no session, so that repeating the cookie does not cost a
  `get-session` call per request. In every version since 0.3.0 two things got past that. The answer
  was kept for the cookie's bytes as they arrived, while the auth server reads the decoded value, so
  each new percent-encoding of one cookie was one more call. And it was looked up only before a
  request waited for a free slot, so requests that arrived together each made their call. Both
  happened with `secret=` configured or without it. Those calls count against the rate limit that
  all your users share, and once it is reached, signed-in users are refused until it clears. It gave
  nobody a session. The answer is now kept for the decoded value, and looked up again once a request
  has its slot.

### Added

- **`SqlAlchemySessionStore` and `SyncStoreAdapter` publish `engine` and `statement_timeout`.**
  `statement_timeout` is the value applied, in seconds, or `None`. Assigning to either name
  changes nothing in the store. A subclass that assigns one, or defines it as a property or a
  class attribute, keeps its own value.
- **A `WARNING` when a `CookieVerifier` is built with one of these stores whose
  `statement_timeout` is not below its `lookup_timeout`.** There the request deadline can refuse
  a slow lookup before the server ends its statement. It is a warning only: the application starts
  as before.

### Changed

- `anyio` 4.15 is now the oldest supported version. It was 4.5.
- **With `unavailable_status=503`, the exception is now named `AuthServiceUnavailable`.** Its class
  was named `AuthServiceUnavailable503` from 0.8.0, the first version with the option, so
  `type(exc).__name__`, a traceback and `repr` read differently once the option was on. A search or
  an alert written for `AuthServiceUnavailable503` must drop the `503`. `exc.response_status` tells
  the two apart. The class itself can no longer be pickled by name; an instance pickles and copies
  as before.

### Fixed

- **`SyncStoreAdapter` could lose one of its lookup slots for good when a request was cancelled.**
  It could happen since 0.7.0, on asyncio with `anyio` older than 4.16, when `asyncio.timeout`,
  `asyncio.wait_for` or an `asyncio.TaskGroup` cancelled a request just after its lookup had taken a
  free slot. Through `CookieVerifier` the request was then refused as if the store had failed
  (`AuthServiceUnavailable`, "session store lookup could not complete"). A direct call of the store
  got a `RuntimeError` in place of its cancellation. The adapter ran one lookup fewer at a time
  until it was built again. With every slot lost, each lookup waited until something cancelled it.
  `CookieVerifier`'s own `lookup_timeout` did not cause it. The slot is now given back, and the
  request gets its cancellation. More rarely, an error as a request took the answer of its finished
  lookup, such as running out of memory, lost a slot too. That slot is now given back as well.
- **A cookie value with a badly formed percent-escape, such as `%z`, is now read as it arrived.**
  Better Auth decodes a value whole or not at all, while `CookieVerifier` and `RemoteVerifier`
  decoded its good escapes and left the bad one. `CookieVerifier` accepted some signed cookies that
  mix a bare `%` with escaped characters. It now refuses them, as Better Auth does: percent-encode
  the whole value. The tokens Better Auth makes hold only letters and digits, so this concerns only
  an application that makes its own.

## [0.9.4] - 2026-12-23

### Security

- **A cookie whose name only resembles the session cookie's is no longer read as it.** Every version
  since 0.2.0 trimmed a cookie's name of every character Python counts as whitespace, such as a
  non-breaking space, in `CookieVerifier` and in `RemoteVerifier`. A browser trims only spaces and
  tabs, so it stores a cookie with such a character in front of `__Host-` or `__Secure-` without
  applying that prefix's rules. Under `secure_prefix="__Host-"`, a sibling subdomain could set such a
  cookie and have it read as the protected one. Under the default `__Secure-`, so could anyone able to
  answer a plain-http request for the domain. That could sign a signed-out visitor in to the
  attacker's own session, or have a signed-in user's requests refused for carrying the cookie twice.
  It gave nobody the user's session. A name is now trimmed of spaces and tabs only. Any other
  character makes it another cookie's name: that cookie is not read, and does not affect the real one
  beside it.

### Changed

- `VERIFIED_BETTER_AUTH` now ends with 1.7.31. The canary tests it as a pinned version.

### Fixed

- **`JwtVerifier` and `RemoteVerifier` could go on failing after the auth server answered again, if
  your application cancels requests after a fixed time.** It could happen while `JwtVerifier` had no
  key set it could use (none yet, or one past `max_stale`) or was fetching one for a rotated key id,
  and while `RemoteVerifier` had not passed its readiness probe. At those times one request goes to
  the auth server and the others wait for it. When the auth server hung and that request was
  cancelled, the next one was sent for the request that had waited longest and had the least time
  left. While requests arrived faster than the auth server answered, each was cancelled in turn and
  none was answered. Now the turn goes to the newest waiting request and to the oldest alternately.
  The newest usually has the most time left, and one that nothing cancels still gets its turn,
  however many arrive after it. What is refused, and how often the auth server is asked after a
  failure, are unchanged.

### Project

- The conformance lane that gates every pull request now runs against Better Auth 1.7.31. It ran
  against 1.7.29 before. 1.7.29 stays in the canary as a pinned version.

## [0.9.3] - 2026-12-22

### Upgrade notes

- `[httpx2]` requires `httpx2` 2.3.0 or later and `truststore` 0.10.5 or later. See Security, below.
- `anyio` 4.5 or later is required. See Fixed.

### Security

- **A `MemoryError` that reached the dispatcher or an authorization gate as the only error in an
  exception group was logged with its stack.** Since 0.9.1 a contained `MemoryError` is logged
  without a stack and without a linked error. An `anyio` task group delivers an error inside an
  exception group, and there the record was the group's, with its frames and those of the error in
  it. It is now logged as one raised alone is. The refusal, its `reason`, the message and the level
  are unchanged.
- **An unexpected error raised by some lines of this library was logged with a credential, a stored
  row or the user still in the locals of the library's own frames.** An error reporter or a log
  handler that reads the frame locals of a logged traceback could find them there. Just before the
  library logs an error that escaped a verifier, a rule or a membership lookup, it now empties its
  own finished frames on the traceback, on the errors linked to it and on the members of an
  exception group. On Python 3.10 to 3.12 it leaves the frames of its coroutines and generators
  alone, because clearing one that is only suspended closes it. The lines that needed it there now
  drop what they were handed themselves, and credential values are no longer walked in a generator
  expression. Your application's frames and those of other libraries keep their locals. The
  refusal, its `reason`, the message, the level and the entries of the traceback are unchanged.
- **A record of one request could lead to the session token, the user id or the session cookie of
  another that had not finished, when a database driver or an HTTP client raised the same exception
  object for both.** Raised twice, one object carries the frames of both on its traceback. If the
  other request was still closing its connection (`SqlAlchemySessionStore`, `SyncStoreAdapter`) or
  its response (`HttpxTransport`, and `Httpx2Transport` with an `httpx2` older than 2.12), or was
  still writing its outage warning (`SyncStoreAdapter`), the library's frame there still held what
  it had been handed, and an error reporter or a log handler that reads the frame locals of a logged
  traceback could find it. When a lookup fails, the two stores now drop its parameters before they
  close its connection, and `SyncStoreAdapter` drops them before it writes the warning too. When
  reading a response fails, the adapters drop the headers, the body they sent and the response
  before they close it. The answers, the refusals, the `reason` with the same fingerprint and the
  warning are unchanged.
- **The `[httpx2]` extra now requires `truststore` 0.10.5 or later, and `httpx2` 2.3.0 or later.**
  `httpx2` checks certificates through `truststore`, and itself asks only for 0.10 or later. Below
  0.10.5, `truststore` can leave certificate verification switched off when several connections
  open at once, on Windows and macOS (GHSA-pmqj-r2x2-vx88). If you cannot upgrade this library
  yet, you can upgrade `truststore` alone. `httpx2` 2.3.0 is the first version that checks
  certificates against the operating system's store, as `SECURITY.md` describes.

### Changed

- **An adapter that builds its own clients starts faster.** `HttpxTransport()` and
  `Httpx2Transport()` now make one TLS context and share it between the two clients they build.
  Before, every connection pool made its own, including one for each proxy. With `httpx`, and with
  recent `httpx2` on Linux, each of them loaded the trusted certificates again. As a rough size,
  on a busy Windows development machine with `httpx` 0.29.0 and Python 3.13, building an adapter
  went from about 0.39 s to 0.20 s with no proxy, and from about 1.5 s to 0.21 s with three proxy
  variables set. Which certificates are trusted, `SSL_CERT_FILE`, `SSL_CERT_DIR` and proxy routing
  are unchanged by this, and a client you pass in is not affected.

### Fixed

- **`Httpx2Transport` failed every request on asyncio when `httpx2` 2.3.0 to 2.6.0 was installed
  with an `anyio` older than 4.5.** Those `httpx2` versions need `anyio` 4.5 but do not say so on a
  plain install, and this library accepted 4.1 or later. It now requires `anyio` 4.5 or later.
- **An ordinary error whose `__class__` answers a refusal's class could be taken for that refusal.**
  An error class of your own, or one from another library, can answer any class there. Raised by a
  custom verifier, an authorization rule or a membership lookup, such an error left the
  dispatcher or the gate as itself, or as an `AttributeError`, and was not logged. With
  `unavailable_status=503`, one that answered `AuthServiceUnavailable` was sent as the 503. One
  that answered an exception group's class, with a refusal in its `exceptions`, was answered as
  that refusal. The library now asks an error's type, as an `except` clause does: such an error is
  logged with its stack and answered with the uniform refusal, like any other unexpected one.
  Nothing changes for an error whose `__class__` answers its own type.

## [0.9.2] - 2026-12-21

### Upgrade notes

- Change code or tests that expect values in `repr()` of a record's `payload` or of `Session.raw`,
  or `input_value` in the `ValidationError` of a `Session` you build, or a
  `types.MappingProxyType` or `dict` views from `payload`. See Security, below.
- In a store or a `Transport` of your own, clear a constructor's error with the calls that
  [Stores](docs/stores.md#the-sessionstore-protocol) and [SECURITY.md](SECURITY.md) give. See
  Security.

### Security

- **A `MemoryError` whose own class took over the writing of `__cause__`, `__context__` or
  `__suppress_context__` could leave an entry point still linked to an error from beneath it.**
  0.9.1 clears those three by assigning them, and an assignment goes through the error's class.
  A subclass of `MemoryError` that takes the assignment without making it kept its links, and
  with them the linked error, its text and its frames. The library now assigns them directly only
  to an instance of `MemoryError` itself. For an instance of any subclass the three are written
  through `BaseException` itself, which runs no code of the subclass; a link is assigned, as 0.9.1
  assigned it, only if the call that writes it through `BaseException` cannot be made. No class
  that does this is known. A `MemoryError` itself is handled exactly as in 0.9.1.
- **An error raised inside the constructor of an object built from a credential could keep the
  constructor's frames, if its own class took over the writing of `__traceback__`.** 0.9.1 drops
  those frames by assigning `__traceback__`, and an assignment goes through the error's class. A
  class that takes the assignment without making it left with the constructor's frames and what
  they had been handed; a class that refuses it left as its refusal instead, with the original
  error and those frames held by the refusal's own frame. Each of these places now clears the
  traceback through `BaseException` itself, which a class can neither refuse nor ignore: the
  constructor's own error leaves, and its own traceback no longer holds the constructor's frames.
  `docs/stores.md` and `SECURITY.md` now give the same call to the author of a store or transport.
  No class that does this is known.
- **An error that left the constructor of an object built from a credential could still lead to
  the constructor's frames through an error linked to it.** Each of these places cleared the
  traceback of the error that left and kept its `__cause__` and `__context__`. An error that was
  raised beneath the constructor and linked to the one that left has a traceback of its own, and
  the frames on it lead back to the constructor's frame and what it had been handed. It takes
  code the library does not own beneath the constructor, a time zone object for one, raising an
  error that the constructor lets through, `from` another or while handling another. No such
  object is known. Each of these places now also sets the error's `__cause__` and `__context__` to
  `None` and its `__suppress_context__` to false, through `BaseException` itself: the same object
  leaves, its class and message unchanged, with a traceback that starts again at the place that
  raises it. If the caller of the library is itself handling an error, Python links that error as
  the `__context__` when the error is raised, as it did before, and the library does not touch it.
  **What changes for you:** an error from these places no longer carries an earlier error raised
  beneath the constructor, so a log or a reporter no longer shows that earlier error.
  `docs/stores.md` and `SECURITY.md` give the matching calls to the author of a store or
  transport.
- **A stored session or user row could be written to standard error, its token or the user's
  email included, if an error was raised inside an instance check while pydantic read it.** The
  library handed pydantic the user row and the session row for `Session.raw` as this library's
  own read-only mappings, which are not a `dict`, and pydantic's core checked each with
  `isinstance(value, collections.abc.Mapping)`. An error raised inside that check, running out of
  memory there for one, was passed to `sys.unraisablehook`, whose default prints the object, and
  the request was refused. For the session row, the validation error that followed, which the
  library logged with its own error record, could show the start and the end of the row's text: most
  of the session token when the token is the row's last key. The library's own calls now hand
  pydantic an exact `dict` of each row, since `parse_user` and `Session(raw=...)` turn this
  library's own read-only mappings into one before pydantic reads them, so pydantic makes that check
  on no row the library hands it and that error is not raised for one. A `ValidationError` raised by
  building a `Session` directly no longer shows its input in its message, and a record's `payload`
  and `Session.raw` now print their keys and no value. **What changes for you:** `repr()` and
  `str()` of `StoredSession.payload`, `StoredUser.payload` and `Session.raw`, and of their `keys()`,
  `values()` and `items()`, show each key with `<redacted>` in place of its value; they showed the
  values (`Session.raw` masked `token` alone). A `ValidationError` raised by building a `Session`
  directly (`Session(...)`, `Session.model_validate(...)`) no longer shows `input_value` and
  `input_type` in its message. A user model's validators receive an exact `dict` of the stored row
  where they received a read-only mapping, so a `strict=True` user model, which refused every stored
  row, now parses it. A record's `payload` is a private read-only mapping rather than a
  `types.MappingProxyType`, and its views are no longer `dict` views, so a check for either type no
  longer matches. It reads, compares, answers `.copy()`, `|` and `reversed()`, and refuses `pickle`,
  `copy.copy` and `copy.deepcopy`, as before. `Session.raw` pickles at protocols 2 and up and
  refuses 0 and 1, as before, gains `.copy()`, `|` with a `dict` and `reversed()`, and its `keys()`,
  `values()` and `items()` gain `reversed()` and `.mapping`; a `Session` pickled by 0.9.1 still
  loads.

### Project

- A dispatched canary run now waits for the package index. A published-wheel leg given
  `wheel-version` installs the wheel, reads the version it got and, while that is not the version
  asked for, tries again every 30 seconds for up to ten minutes. The index served the previous
  wheel for minutes after 0.8.0 and again after 0.9.1, and a leg that got it failed before its
  tests. If the index still serves another version after the wait, nothing else changes: the leg
  fails before its tests, one error names both versions and no issue is filed. A scheduled run
  installs once and does not wait. The job's timeout rose from 25 to 40 minutes, so a full wait
  takes no time from the rest of the leg. `CONTRIBUTING.md` says what to do after a release.

## [0.9.1] - 2026-12-17

### Security

- **A failure inside the constructor of an object built from a credential left the constructor's
  frames, and what they held, on the error.** In 0.9.0 and earlier (bearer mode from 0.1.0, cookie
  mode from 0.2.0, remote mode from 0.3.0), the objects the library builds from a credential have
  constructors whose frames cannot drop what they were handed: a stored session or user record,
  the parsed cookie, the matched cookie pairs, the verified `Session`. When something failed
  inside one of those constructors, which takes the process running out of memory at that moment,
  or a stored moment as the next entry describes, the constructor's frames rode on the error with
  what they had been handed: the session token, the cookie's signature, the stored row and the
  user. The dispatcher logs such an error with its traceback, and a direct call to a shipped
  store, `RemoteVerifier.prepare()`, `probe()` or `BetterAuth.startup()` raises it to your code,
  so a log handler or an error reporter that reads the frame locals of that traceback could read
  them there. Each place that builds one now raises the constructor's own error from its own
  frame: the same object, so its class and message are unchanged, with the constructor's frames
  gone. A traceback from these places no longer shows the lines inside the constructor. A user
  model's own validator still fails as before, its frames included.
- **A stored moment whose time zone gives no UTC offset is unreadable, and refused.** From 0.2.0
  to 0.9.0 the shipped stores accepted a stored `expiresAt` or `banExpires` with any time zone
  attached, while the session and user records refuse one whose time zone gives no offset. A
  database driver that handed back such a value made the record's constructor raise inside the
  lookup, with the stored row, token included, in its frames. No driver is known to return one.
  The stores and the records now ask one question, and a value whose time zone answers no offset,
  raises an error when asked, or answers something that is no offset is unreadable: never read as
  UTC, as a value with no time zone is. A time zone that runs out of memory when asked is not one
  of these: the `MemoryError` propagates as the fault it is. On the SQL stores a `banExpires` that
  is present and cannot be read as a moment, one of that kind or any other, refuses the user
  whatever `banned` says, as the Redis store and remote mode already did. On the SQL stores a
  `createdAt` or `updatedAt` with such a time zone is now `None` in the payload your user model and
  `Session.raw` see, with no warning; a user model that requires the field fails validation.
  A `StoredSession` or `StoredUser` your own store builds raises its `ValueError` for a time zone
  that answers no offset, raises an error when asked, or answers something that is no offset,
  where it did before only for one that answers no offset; a `MemoryError` from the time zone
  propagates.
  What changes for an operator: on the SQL stores a row whose time zone gave no offset was an
  `AuthServiceUnavailable` (the `503` under the `503` opt-in) with one `WARNING` until a lookup
  completed; it is now a miss, the `401` a missing session gets, with a `WARNING` naming the field
  on every request (for a `banExpires` on a session lookup, two lines: the user's, then the
  session's own). On the SQL stores a `banExpires` of any other kind that is no moment was read
  before as no expiry, and a user who was not banned was let through; it is now refused, with the
  same `401` and `WARNING`. In Redis and remote mode an `expiresAt` that is present but not a date
  now says so in its `WARNING` ("its expiresAt is not a date") when the user half of the document
  was readable; otherwise the older line, "a value it must carry is missing or unreadable",
  stays.
- **A `MemoryError` that left one of the library's entry points carried the frames between that
  entry point and the place it was raised, and stayed linked to any error being handled there.**
  In 0.9.0 and earlier, it left with every frame beneath the library function your code or the
  framework called, and what those frames held: the session token, the cookie, a stored row and
  the user. It now leaves that function with nothing beneath it on its traceback and with no
  error from beneath it linked to it (`__cause__` and `__context__` are cleared before it is
  raised again), and that function's frame holds no credential, row or user apart from the
  request. The entry points are the dispatcher behind `current_session`, `optional_session` and
  the authorization gates, the gates themselves, `startup()`, the built-in verifiers' `extract`
  and `verify`, `RemoteVerifier.prepare()` and `probe()`, the shipped CSRF policies' `check` and
  `token_for`, `CsrfFacts.from_connection`, the shipped stores' lookups and `connect()`, the
  shipped HTTP adapters' `get` and `post`, and `parse_user`. Where the library contains one, in a
  verifier, a rule or a membership lookup, it is logged at `ERROR` with the same message as
  before, no stack and no linked error, and the request is answered as before; where it already
  answered a memory failure with a refusal (a failed store lookup or upstream exchange, for
  example), it still does. A traceback of such an error no longer shows the lines beneath the
  function called, nor what was being handled there when memory ran out.

## [0.9.0] - 2026-12-09

### Upgrade notes

- **The default HTTP client no longer uses a proxy for a loopback auth server.** If your
  `base_url` is on `localhost`, `127.0.0.0/8` or `[::1]` and you relied on a proxy in front of it,
  pass your own client: `HttpxTransport(client=httpx.AsyncClient())` keeps the environment's
  routing. A `NO_PROXY` entry for that host is no longer needed with the default client.
- **An adapter that builds its own `httpx` client takes about twice as long to build.** It now
  builds a second client beside the first, for loopback hosts. The cost is paid once per adapter,
  at start-up. As a rough size: on a busy Windows development machine the extra time was about
  0.3 s with no proxy in effect and about 1.2 s with three proxy variables set. `Httpx2Transport`
  builds in a few milliseconds either way, and a client you pass in is not affected.

### Security

- **A lookup on a synchronous engine, cancelled as its database call finished, left the rows it
  had read reachable from the cancellation.** From 0.3.0 to 0.8.1, the worker thread that runs
  `SyncStoreAdapter`'s database call returned the rows through the thread runner. When the
  request was cancelled in the moment the call completed, the cancellation's traceback kept a
  frame of the runner that still held the finished result: the stored session, token included,
  and the user. On asyncio this took a cancellation of the task itself (`task.cancel()`,
  `asyncio.timeout`, `asyncio.wait_for`), not a cancel scope's; on trio the result was reachable
  only by code that walks objects from those frames at that moment. An error handler or reporter
  that reads the frame locals of a cancellation could read them there. The worker now hands its
  answer to the waiting caller directly and gives the runner nothing, and nothing is kept for a
  caller that has left.
- **A lookup cancelled as its database call finished left the rows it had read in a store
  frame.** From 0.7.0 to 0.8.1, when a request was cancelled in the moment
  `SqlAlchemySessionStore`'s database call completed, or the call completed after its caller had
  left, the cancellation's traceback kept a frame that still held the finished call, and through
  it the rows read: the stored session, token included, and the user. An error handler or
  reporter that reads the frame locals of a cancellation could read them there. 0.8.1's note
  that no frame of the stores holds the token when a lookup is cancelled missed this case. The
  frame keeps neither the call nor its result now. A call still winding down after its caller
  left is kept by the store until it ends, as before.
- **A database error in `SqlAlchemySessionStore` reaches its caller with nothing built around
  it.** From 0.7.0 to 0.8.1, the task that runs the store's database call wrapped the call's
  error in a small object before handing it to the caller. When that object could not be built,
  which takes the process running out of memory at that moment, the waiting caller received
  that failure in place of its own error, and for a caller that had already left, asyncio
  reported the task's exception as never retrieved, with the driver's error as its context. A
  driver error's text can hold the bound parameters, the session token among them. The caller
  now receives its own error with nothing built on the way, and the error of a call whose
  caller has left is dropped unreported.
- **The task that runs `SqlAlchemySessionStore`'s database call ends with nothing.** From 0.7.0
  to 0.8.1 the task ended with the call's outcome as its result: the rows read, or the database
  error. asyncio shows a finished task's result, cut to its first and last few characters, in
  the task's `repr`, and with asyncio's debug mode on it logs that `repr` when the task's last
  step is slow. So the tail of the rows, or of a driver error's text, could reach the `asyncio`
  log: about ten characters, which can be part of a session token or of a user's column. The
  task's result is now `None`. The outcome waits in a holder that only the waiting caller
  reads, and nothing is kept for a caller that has left.
- **The user an answer describes stayed in library frames when the answer was refused.** An
  email and a name are personal data, not a credential, and `SECURITY.md` listed them as not
  scrubbed: on a refusal's traceback (a banned user's, a user model that rejects the payload, a
  stored record that cannot be read) the frames of the built-in verifiers and the shipped
  session stores still held the user record, its payload, or a bearer token's decoded claims,
  where an error reporter that captures frame locals could read them. Those frames drop them now
  as they drop a credential. The user's id and the user's ban stay, the stored `banned` and
  `banExpires` values included when an unexpected error leaves a store's parser, and when your
  own user model's validator raises, the validation library's frames hold the payload it was
  validating.
- **The default HTTP client sent a loopback auth server's traffic to a proxy.** Up to 0.8.1, when
  a proxy variable or, on Windows and macOS, the system's proxy setting named a proxy, the client
  the library builds used it for a loopback `base_url` too unless `NO_PROXY` named that host. On
  an `http` origin, the only kind `http` is accepted for, the key-set fetch and Mode C's
  `get-session` call, session credential included, reached the proxy in clear text, and the proxy
  could answer in the auth server's place. The default client now reaches `localhost`,
  `127.0.0.0/8` and `[::1]` directly and takes no proxy for them. A client you pass in keeps
  its own routing.

### Documentation

- `SECURITY.md` and [HTTP clients](docs/http-clients.md#proxies-and-the-environment) now say
  exactly what the default HTTP client takes from its surroundings. It reads `ALL_PROXY` beside the
  proxy variables already listed. On Windows and macOS, when no proxy variable is set, it uses the
  system's proxy setting. `~/.netrc` is off the list: no supported `httpx` or `httpx2` version
  reads it for the default client. Two things `trust_env=False` does not cover are named:
  `SSLKEYLOGFILE` on `httpx` 0.28 and 0.29, and which certificates each client checks against.

## [0.8.1] - 2026-12-04

### Changed

- `VERIFIED_BETTER_AUTH` now ends with 1.7.29, the newest Better Auth release. The canary tests it
  as a pinned version.

### Security

- **A log handler could read the credential while a verifier's error was being logged.** Every
  release from 0.1.0 to 0.8.0 logs an exception that escaped a verifier while the dispatcher's
  frame still holds the credential, where a log handler or error reporter that reads the frame
  locals of the logged traceback as the record is written can read it. In bearer mode, and with a
  custom verifier that passes a plain string, that frame showed the credential as text. In cookie
  and remote modes it held an object whose `repr` is redacted when `verify` raised, and when
  `extract` raised because the operator's own CSRF policy failed, the `extract` frames showed the
  raw cookie. The frames of the dispatcher and the built-in verifiers on that traceback now drop
  the credential before the record is written; the request they were handed still carries it. The
  frames that logged an accident, the ones that run an authorization rule or a membership lookup
  included, also kept the refusal they raised, and with it, on Starlette before 1.10, every frame
  it passed through, for as long as the log record lived; they no longer keep it. A custom
  verifier's own frames are still yours to scrub, and the frames that run your rule or lookup
  still hold the session they hand to it.
- **During a database outage, the refusal carried the raw session token in the SQL stores'
  frames.** When a lookup through `SqlAlchemySessionStore` or `SyncStoreAdapter` failed at the
  database, the `AuthServiceUnavailable` it raised still held the token in the store's frames,
  and on `SyncStoreAdapter` in the thread runner's frames too, where an error reporter that
  captures the frame locals of that exception could read it. With the default answer that refusal
  is the one the application receives; under `BetterAuth(unavailable_status=503)` the application
  receives a new refusal, which does not carry those frames. No frame of the stores holds the
  token now when a lookup fails at the database, is cancelled, or raises a `ConfigurationError`,
  and the thread runner is no longer handed it. For code that calls a store directly, the same
  holds for an unexpected error from the driver, and for a warning about an unusable stored
  record that a deployment's log filter turns into an exception, in `RedisSessionStore` too; the
  database library's and the Redis client's own frames still hold what they were given. A lookup
  that was cancelled and is still finishing in the background keeps its parameters until it ends.
- **`RemoteVerifier` kept upstream's answer, which names the session, in its frames when it
  refused that answer.** When upstream answered a get-session request with something the
  verifier refuses after reading it (a session document it cannot read, or a document under the
  wrong content type, cut short, inside an array, or beside a status other than 200), the
  `AuthServiceUnavailable` it raised still held that answer, which names the session token, in
  the verifier's frames, where an error reporter that captures the frame locals of that exception
  could read it. With the default answer that refusal is the one the application receives; under
  `BetterAuth(unavailable_status=503)` the application receives a new refusal, which does not
  carry those frames. The readiness probe kept the answer to its own request the same way; that
  answer names a session only when a transport replays a cookie it kept or upstream answers an
  anonymous request with one, and the probe's `ConfigurationError` reaches the application
  whatever `unavailable_status` is. And the 429 back-off kept the answer, a `set-cookie` header
  included, while it read its clock and logged its warning, so when a clock passed as
  `RemoteVerifier(clock=...)` or a deployment's log filter raised there, the exception carried
  that frame. No frame of the remote verifier or its probe holds the session cookie, the session
  token, or a body or a `set-cookie` header of upstream's that names them, on any of these exits
  now. The user an answer describes is not a credential and is not covered, and neither are the
  content type and the content encoding upstream sends, which a refusal may report: see
  `SECURITY.md`.
- **`RemoteVerifier` left the session cookie in a frame when a fetch was cancelled or an injected
  clock raised.** When a request was cancelled while `HttpxTransport` or `Httpx2Transport` was
  reading upstream's answer, the cancellation left through the adapter's frames, which still held
  the client's response, and with it the request and its forwarded `cookie` header, and the part
  of the answer already read, which names the session token; an error reporter that captures the
  frame locals of a cancellation could read both. Code that calls either adapter directly
  received a refused content encoding with the client's response still in the adapter's frames,
  and a `max_bytes` below one with the headers and the body it had passed. And when a clock
  passed as `RemoteVerifier(clock=...)` raised while the verifier's negative cache read it, the
  exception was logged with the cache's frame still holding the whole cookie value; the default
  clock does not raise, so a deployment that passes no `clock` was not affected by this one.
  These frames now drop what they held before any exit. The HTTP client's own frames still hold
  what they were given.

### Project

- The canary now also reports when Better Auth changes one of its built files this library's
  behaviour was read from, which the live tests miss when the change is one they do not cover. It
  hashes those files at each tag it sweeps and compares them with a recorded baseline: a change is
  in the run's summary with its diff, and on a released line files one issue that is never
  commented on. A change never turns the run red. `CONTRIBUTING.md` says what to do about one.
- The live tests now also run against two Better Auth servers whose database generates the ids,
  `generateId: "serial"` and `"uuid"`, so native Postgres `integer` and `uuid` id columns are
  tested: the SQL stores on `asyncpg`, `psycopg` and `psycopg2`, Mode C, impersonation, and bans: a
  ban is read by the user's id after the admin plugin's route, and Mode A refuses a banned user
  whose session still exists. Secondary storage with those ids is not covered.
- A failing live test now prints no argument values and no locals under `CI`, and its assertion
  messages carry a response's status and upstream's error code, never its body. Operand lines,
  exception text and captured logs are not covered; `CONTRIBUTING.md` says how to write a live test
  around that.
- The live tests now cover Mode A on `secondaryStorage` when a session ends early: an admin ban,
  a session key that outlived the ban, revoking one session or every other session, a ban written
  straight to the database, and a stored session whose user is banned. Each case compares Mode A's
  answer through `RedisSessionStore` with Better Auth's own `get-session`, except the last, which
  Better Auth does not check.
- The live tests now also run against a fifth Better Auth server with production cookie settings:
  `useSecureCookies`, a custom `cookiePrefix` and `crossSubDomainCookies`, so its session cookie
  is `__Secure-harness.session_token` with `Domain=harness.test`. Both cookie modes read it with
  `secure_cookies` at its default, and refuse the same value under three other names. Every live
  server before ran upstream's default cookie settings over http. Start the harness with
  `--profile postures` as well.
- The required uv range now starts at 0.13.7, the uv Dependabot ships. It started at 0.13.8, so
  uv refused to run in Dependabot's updater and its Python update failed. A test holds the
  version Dependabot ships and fails if the floor rises past it.
- The live tests now run on three backend lines on every pull request: Postgres 18 with Redis
  8.10 (the default, in `harness/docker-compose.yml`), Postgres 17 with Redis 7.4, and the newest
  Postgres and Redis Dependabot brings (Postgres 19 with Redis 8.12 when this was written). They
  ran on Postgres 17.5 with Redis 7.4 only before. Each leg checks the running servers' versions before any
  test. The required check `e2e conformance + combined coverage` now passes only when every leg
  passed. The canary runs on the default line.
- The conformance lane that gates every pull request now runs against Better Auth 1.7.29. It ran
  against 1.7.1 before. 1.7.1 stays in the canary as the oldest 1.7 release tested.
- The canary now also follows the maintained 1.6 line (the npm tag `release-1.6`) and Better
  Auth's pre-releases (the tag `beta`), beside `latest`. A failure on `beta` files an issue that
  says it is a pre-release. It says nothing about the released versions and does not turn the
  canary run red, so a green run means every released-version leg passed. The canary does not
  gate pull requests.
- The daily canary check now looks at all three tags. It also no longer misses a release when
  GitHub starts the scheduled run late, as long as the run starts within a day of its scheduled
  time. Beyond that, the weekly sweep is the backstop.
- The canary's report fails when the published-wheel legs of one run installed different wheel
  versions. A run started by hand can name the wheel version its legs must install; a leg that
  installed another one fails before its tests run and files no issue, and the report fails with
  one error naming them all.

## [0.8.0] - 2026-11-27

### Added

- **`BetterAuth(unavailable_status=503, unavailable_retry_after=...)`** (#122). Opt-in. By default
  an auth dependency that cannot answer is the uniform `401`, and a browser reads that as "the
  session ended", so during an outage every signed-in user is shown a false sign-in prompt. With
  `unavailable_status=503`, `AuthServiceUnavailable` answers `503`, the body
  `{"detail": "Service unavailable"}`, `Retry-After` (whole seconds, 1 to 300, default 10) and no
  `WWW-Authenticate` challenge. It covers every dependency `BetterAuth` builds, `require` and
  `require_membership` rules included, and a WebSocket handshake's denial. It does not cover route
  code that calls a store or a verifier itself. Every other refusal is unchanged, and with the
  default nothing changes. The cost: any caller learns that the auth dependency is failing and
  that its credential passed the checks made before it was asked, and `5xx` rates rise during an
  outage. `from_env()` reads no new variable. See
  [Answering 503 while the auth service is down](docs/errors.md#answering-503-while-the-auth-service-is-down).

- **`SqlAlchemySessionStore(statement_timeout=...)`** (#121). Seconds, `None` by default, and
  PostgreSQL only. When set, every transaction the store opens sets a transaction-local
  `statement_timeout` before it reads anything, so the server ends any statement of the store
  that runs past it. That covers each lookup and the schema read in `connect()`. The setting ends
  with the store's own transaction, so other statements on the same engine keep their own
  timeout. For the store's transactions it replaces a role-level or database-level value, even a
  shorter one. Keep it below `lookup_timeout`. A lookup the server ends is refused as
  `AuthServiceUnavailable`. An engine in `AUTOCOMMIT` is refused with `ConfigurationError`,
  because there the setting would end before the lookup runs, even where the application gives
  its connections an equal timeout of its own. Tested on `asyncpg`. See
  [A statement timeout](docs/stores.md#a-statement-timeout).

- **`SyncStoreAdapter(statement_timeout=...)`**. The same option, with the same meaning, the same
  statements and the same refusals. Unset, the adapter sends exactly what it sent before. On the
  adapter it also gives a worker thread back. A lookup abandoned at its deadline keeps its thread,
  its slot and its pooled connection until the database call returns. With the option set, the
  server ends that call at the bound, so the slot and the connection come back then, even while
  the database is still blocked. It does not end a call that never reaches the server, such as
  one stuck opening a connection or one on a dead network path: set the driver's own timeouts
  for that. Tested on `psycopg` (3) and `psycopg2`, on asyncio and trio. See
  [A statement timeout](docs/stores.md#a-statement-timeout).

### Fixed

- **`RedisSessionStore` refuses a deadline too large for a float as `ConfigurationError`.** An int
  such as `10**400` for `socket_timeout` or `socket_connect_timeout` raised `OverflowError` from
  the constructor before.

### Documentation

- The 0.7.0 upgrade notes and [The Redis store](docs/stores.md#the-redis-store) now say what a
  Redis ACL must allow for the store's revocation read. Nothing in the library changed.
- The README's install section says that `fastapi-betterauth` on PyPI is a different library by
  another author.
- `SECURITY.md` and [Stores](docs/stores.md#a-statement-timeout) now say where a session token
  shows on a Postgres server. With `psycopg2` it is in `pg_stat_activity` and in the log line of
  every lookup that fails; with `asyncpg` and `psycopg` (3) those show `$1` in its place on a
  server with default logging. Two server settings add it on any driver: statement logging,
  unless `log_parameter_max_length` is `0`, and `log_parameter_max_length_on_error` when it is
  not `0`. Prefer `psycopg` (3) with `SyncStoreAdapter`. Nothing in the library changed.

## [0.7.0] - 2026-11-26

### Upgrade notes

- **PyJWT 2.15.0 or newer is required** (was 2.12.0). A project that pins an older PyJWT no longer
  resolves.
- **Mode B no longer uses a stale key set forever.** When refreshing the key set fails,
  `JwtVerifier` keeps using the set it has for at most `max_stale` seconds after its last
  successful fetch (default 86400, one day). After that, every token is refused as
  `AuthServiceUnavailable` until a refresh succeeds.
- **Mode B: `cache_ttl` above 86400 now needs an explicit `max_stale`** at least as large.
  Without it, `JwtVerifier(...)` raises `ConfigurationError`.
- **Mode C treats a `408`, `425`, `429` or `5xx` answer to its readiness probe as temporary.**
  Before, any non-`200` answer was remembered as a permanent configuration failure, so a probe that
  hit a restarting auth server failed every request until the process restarted. Now the request
  is refused as `AuthServiceUnavailable`, one `WARNING` is logged, and the probe is retried on its
  ten-second window. At startup, `prepare()` still raises, but nothing is remembered.
- **Mode C refuses a cookie whose value is not all RFC 6265 cookie-octets** (for example CR, LF, a
  space, a comma, a quote, a backslash, a control byte or a non-ASCII byte). It is answered with the
  same `401` as a malformed cookie, and nothing is sent upstream. Better Auth's own cookies always
  pass.
- **The SQL stores read integer and uuid id columns.** With
  `advanced.database.generateId: "serial"` or `"uuid"`, every session used to read as unusable, so
  every request was a `401`. Ids are now handed on as text: decimal digits, or lowercase
  hyphenated uuids.
- **Mode A refuses a request whose store lookups take longer than 5 seconds together.** Before, a
  request waited for as long as the store did. Pass `CookieVerifier(lookup_timeout=...)` to change
  the limit, or `None` for no limit. Keep it well above the time a new database connection takes,
  and set a statement timeout on the server that is shorter than it. A SQL store reads the schema
  inside a request, under the same limit, unless `await store.connect()` ran at startup. See
  [When the database does not answer](docs/stores.md#when-the-database-does-not-answer).
- **The `[sqlalchemy]` extra needs SQLAlchemy 2.0.38 or newer** (was 2.0). Older releases cannot
  cancel a statement on the server when its lookup is cancelled, or can leave its connection open
  on a server that stopped answering. A project that pins an older SQLAlchemy no longer resolves.
- **`RedisSessionStore` reads Better Auth's revocation key.** After the session, it reads
  `revoked-sessions-before-<userId>` and refuses a session created before the time it holds. An
  accepted session now costs two `GET`s, not one. If that key holds anything but a whole number
  of milliseconds, every session of that user is refused until the key is corrected or expires.
  The key is read under the same `key_prefix`, so a Redis ACL that allows `GET` on the whole
  prefix already covers it. The second `GET` is sent only when the first found a session the
  store could read; a miss stops before it. If the Redis user may not read the key, such a
  request is refused as `AuthServiceUnavailable` and a `WARNING` is logged.
  See [The Redis store](docs/stores.md#the-redis-store).
- **A `RedisSessionStore` built from `url=` has socket deadlines:** 3 seconds to connect and 2
  seconds for each socket operation. Before, it waited for as long as Redis did. Change them
  with `socket_timeout=` and `socket_connect_timeout=`, or in the URL's query string. A deadline
  that is not a positive, finite number of seconds is a `ConfigurationError`, in the URL too.

### Added

- `Session.id`: the session's own id. Set from the stored session in Mode A and from the
  `get-session` answer in Mode C; always `None` in Mode B. (#84, PR #90)
- `Session.cookie`: the `(name, value)` pair the verifier accepted, in Modes A and C. The value is a
  `SecretStr`. (#83, PR #90)
- `Session.origin`: the `allowed_origins` entry the CSRF check matched, on unsafe methods and
  WebSocket handshakes under `OriginCheck` or `SignedDoubleSubmit`. (#85, PR #90)
- `StoredSession.id`: a new optional field for stores, default `None`. (PR #90)
- `RemoteVerifier.secure_prefix`: a public property, as `CookieVerifier` already had. (PR #90)
- `now=` on `CookieVerifier` and `RemoteVerifier`: the clock the expiry and ban checks read, for
  tests. It can only make a verifier stricter. (#82, PR #89)
- `max_stale=` on `JwtVerifier`, default 86400 seconds. (PR #110)
- `lookup_timeout=` on `CookieVerifier`, default 5.0 seconds, and the `lookup_timeout` property.
  (PR #112)
- `socket_timeout=` and `socket_connect_timeout=` on `RedisSessionStore`, for a client built from
  `url=`.

### Changed

- Mode B: when the cached key set is past `cache_ttl` but still within `max_stale`, and holds the
  token's key, one request refreshes it and the others are answered from the cached set at once
  instead of waiting. (PR #110)
- Mode B: one key in the key set that will not load is skipped with a `WARNING` naming its `kid`,
  instead of refusing the whole set. A set in which no key loads is still refused. (PR #110)
- `uv.lock` updated to current releases; the build backend `uv_build` and the required uv version
  are pinned to the 0.13 line. (PR #107)
- `VERIFIED_BETTER_AUTH` now ends with 1.7.28, the newest Better Auth this release was tested
  against. The weekly canary tests it as a pinned version.

### Fixed

- Mode B: an `exp`, `iat` or `nbf` that is a bool, a string, `Infinity`, `NaN` or an integer too
  large for a float is refused with the uniform `401`. Before, some of these raised
  `OverflowError` out of the verifier. (PR #110)
- Mode C: a transient probe status is no longer remembered as a configuration failure; see Upgrade
  notes. (PR #109)
- SQL stores: integer and uuid ids; see Upgrade notes. (PR #111)
- `SqlAlchemySessionStore`: a lookup that was cancelled, with its request or by the new limit,
  left its statement running on the server and cut its connection. While the database
  hung, each such lookup added one more connection on the server, past the pool's size. The
  statement is now cancelled on the server and the store stays within the engine's pool. (PR #112)
- `SyncStoreAdapter`: a cancelled lookup no longer gives back its place in `max_concurrency` while
  its thread is still running, so the adapter cannot run more threads than its limit. (PR #112)

### Security

- **`RedisSessionStore` accepted a session that Better Auth had revoked.** On Better Auth 1.7.16
  or later with `secondaryStorage`, "revoke all sessions" and an admin ban refuse every session
  created before them, even one whose key is still in Redis. The store read only the session's
  own key, so it still accepted such a session. It now reads the revocation key as well.
  Releases 0.2.0 to 0.6.0 are affected. Upgrade if you use `RedisSessionStore`. Advisory:
  [GHSA-j42v-2755-f6vc](https://github.com/Mulugeta-Solomon/fastapi-better-auth/security/advisories/GHSA-j42v-2755-f6vc).
- `RedisSessionStore`: when a Redis read fails, the store's own stack frames no longer hold the
  token, the key or the stored session.
- PyJWT floor raised to 2.15.0, so no release before PyJWT's 2.14.0 security release can be
  installed. (#92, PR #107)
- Mode C: a client can no longer put bytes outside the cookie-octets into the outbound `cookie`
  header. (PR #109)
- Mode B: a key the auth server withdrew stops verifying within `max_stale`, even while the key set
  cannot be fetched. (PR #110)

### Project

- A release reaches PyPI only from a tag whose commit is on `main`, and only after the whole test
  workflow, the live conformance lane included, has passed for that commit. (PR #108)
- The conformance harness publishes its ports on `127.0.0.1` only, and each port can be moved with
  a `HARNESS_*_PORT` variable. (PR #108)
- Every CI job has a time limit, and a test that runs for three minutes prints where it is.
  (PR #112)

### Documentation

- The README is now a short front page. Everything else moved to `docs/`, one page per subject, and
  every Python example there is run by the test suite.
- New: this changelog, `CONTRIBUTING.md`, a configuration table on each mode page, and a
  troubleshooting page.

## [0.6.0] - 2026-09-25

### Security

- SECURITY.md corrected: a same-name cookie planted by a sibling subdomain can sign a signed-out
  victim in as the attacker (login CSRF). Neither `OriginCheck`, `SignedDoubleSubmit` nor the
  signature stops it; a `__Host-` session cookie does. SECURITY.md now also states exactly which
  requests CSRF covers. (#72, PR #79)
- No refusal carries the exception it replaced on `__context__`. (PR #81)

### Added

- `AuthorizationRefused`: a `403` or `404` that an authorization rule raises to explain itself.
  (#71, PR #76)
- `SqlAlchemySessionStore` and `SyncStoreAdapter` log one `WARNING` per kind of lookup failure,
  naming the driver error class and SQLSTATE. `CookieVerifier` reports failures of any store the
  same way. (#68, PR #77)

### Changed

- An application's only cookie scheme is published under the OpenAPI key `BetterAuthCookie`. A
  committed OpenAPI snapshot regenerates once. (#70, PR #75)
- Under `secure_cookies=True`, the published cookie scheme names the `__Secure-` cookie the
  verifier reads. Two verifiers that accept the same cookie through different settings are now
  refused at construction. (PR #80)
- `VERIFIED_BETTER_AUTH` is `("1.6.30", "1.7.1", "1.7.5", "1.7.6")`. (#66, PR #78)
- A missing HTTP client is a clearer `ConfigurationError`. (#65, PR #77)

## [0.5.0] - 2026-09-16

### Added

- `VERIFIED_BETTER_AUTH`: the Better Auth versions the release is tested against, readable at
  runtime. (#53, PR #61)
- `user_columns=` and `session_columns=` on `SqlAlchemySessionStore` and `SyncStoreAdapter`: name
  the extra columns a shared table may hand a verified session. (#49, PR #60)

### Documentation

- Your own error envelope, the testing override, deploying across two origins, and the two-sided
  secret fingerprint. (PR #59, PR #61)

## [0.4.0] - 2026-09-09

### Added

- `AdminUser`, for the columns the admin plugin adds. (#42, PR #56)
- `Session.impersonated_by`. (#42, PR #56)
- `BetterAuth.require` and `BetterAuth.require_membership`, with `Membership` and `NotAuthorized`.
  (#47, PR #55)
- `RemoteVerifier(refuse_unsigned_bearer=True)`. (#46, PR #54)
- A `WARNING` once per model when a user model declares a required field the payload does not
  carry. (#43, PR #56)

## [0.3.0] - 2026-09-07

The first release after the 2026-09-05 security audit. 0.2.0 is the pre-audit build; upgrade from
it.

### Added

- Mode C: `RemoteVerifier`, which forwards the session cookie to Better Auth's `get-session`
  route.
- `BetterAuth.startup()`, `BetterAuth.lifespan` and the `PreparedVerifier` protocol.
- Mode C's readiness probe and the advisory `requireSignature` check.

### Security

- Refusals no longer leave the presented credential in traceback frame locals.
- `CookieVerifier` reads exactly one cookie name, chosen with `secure_cookies=`.
- Tokens that declare a `crit` header are refused. PyJWT floor raised to 2.12.0
  (CVE-2026-32597).
- A `banned` value that is not `true`, `false` or absent is a refusal.
- Two `Origin` or two `Authorization` headers on one request are refused.
- JWKS keys with `use` other than `sig`, a `key_ops` without `verify`, or RSA under 2048 bits are
  skipped.
- Both HTTP transports install a dead cookie jar.

## [0.2.0] - 2026-08-29

### Added

- Mode A: `CookieVerifier`, with the `SessionStore` protocol, `SqlAlchemySessionStore`,
  `SyncStoreAdapter` and `RedisSessionStore`.
- Required CSRF policies: `OriginCheck`, `SignedDoubleSubmit` and `CsrfDisabled`.
- Secret rotation with `secrets=[...]`.

## [0.1.0] - 2026-08-29

### Added

- Mode B: `JwtVerifier`, verifying Better Auth JWT-plugin tokens against `/api/auth/jwks`.
- `BetterAuth` with `current_session()` and `optional_session()`, `BetterAuth.from_env()`, and
  `SharedSecret`.

## [0.0.1] - 2026-08-20

Name reservation on PyPI. Not usable.

[Unreleased]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/compare/v0.11.0...main
[0.11.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.11.0
[0.10.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.10.0
[0.9.5]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.9.5
[0.9.4]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.9.4
[0.9.3]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.9.3
[0.9.2]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.9.2
[0.9.1]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.9.1
[0.9.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.9.0
[0.8.1]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.8.1
[0.8.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.8.0
[0.7.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.7.0
[0.6.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.6.0
[0.5.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.5.0
[0.4.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.4.0
[0.3.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.3.0
[0.2.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.2.0
[0.1.0]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.1.0
[0.0.1]: https://github.com/Mulugeta-Solomon/fastapi-better-auth/releases/tag/v0.0.1
