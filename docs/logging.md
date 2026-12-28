# Logging

After reading this page you know what this library writes to its logger, at which level, and how
often, so you can alert on it.

Everything is logged on one logger, `fastapi_better_auth`. No line carries a raw token, a cookie
value or a signature.

A line says what went wrong. Most lines are not repeated while it lasts, and none says that an outage
is over. To be told when one lasts and when it is over, ask `auth.outages()` at intervals; see
[Outages](outages.md).

## What is not logged

Ordinary refusals are not logged: a forged, expired or malformed token, an unknown key id, a
missing or ambiguous credential. What to record about a failed authentication is your decision.
To log them, register an exception handler for `SessionError` and log `exc.reason`; see
[Errors](errors.md#why-the-401s-are-identical).

## What is logged

What it *does* log, all on the `fastapi_better_auth` logger, is the deployment telling on itself.
At `WARNING`: a session-cache cookie it was not asked to read, a JWKS key it will not verify with or
a key set it could not fetch, an auth server whose `get-session` it cannot use, a stored record or a
database table it cannot use, a user model that declares a required field the upstream payload does not carry
(once per process per model, naming the model and the missing wire keys), a `429` backoff latch
opening (once per latch, never once per refused request), and the advisory `requireSignature`
warning (once per process). Also at `WARNING`: a session-store lookup that could not complete — a
statement the database refused, a database or Redis server that could not be reached (a first
lookup that has to read the schema included), or a store of your own raising — once per kind of
failure (the cookie verifier counts its session and user lookups apart), where the kind is the driver
error's class and its SQLSTATE when it carries a well-formed one, beside a fingerprint of what was
looked up and none of the error's text. It is said again only after a lookup completes, and past
eight distinct kinds one constant notice says further kinds are held back until then. The request
is answered the uniform `401` either way, like any other dependency that could not be reached, or
the `503` under [the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down).
At `ERROR`, with the traceback: an
exception that escaped a verifier, and one that escaped an authorization predicate or a membership
lookup — each answered as the uniform refusal rather than a `500`, so the log is the only place the
real exception exists. The `reason` those build names the exception's *type* and not its message.
A `MemoryError` there is logged at `ERROR` with the same message, no stack and no linked error.
An `AuthorizationRefused` is an answer rather than an escape, and logs nothing — unless it was
edited after it was built into something it could not have been built as (a `401`, a challenge
header, headers that are not text): that one is logged at `ERROR` with its class and the rule it
broke, never its headers or its `detail`, and answered as the uniform `403`.
None of these lines carries a raw token, a cookie value or a signature.

More lines at `WARNING`, and how often some of the lines named above are logged:

- **Mode C readiness probe answered a temporary status** (`408`, `425`, `429` or any `5xx`). Once
  per `RemoteVerifier`, naming the status and its class and never the body. Every request is
  refused as `AuthServiceUnavailable` until a probe passes.
- **Mode C `get-session` could not be used:** it could not be reached, timed out, answered a status
  other than `200` and `429`, answered something that is no session, or no outbound slot came free
  within `queue_timeout`. A readiness probe that runs with a request and gets no answer is logged
  the same way. The line names the address and the cause, which is a phrase of this library's with
  at most a status number or an error's class name in it. It comes once per cause for each
  `RemoteVerifier`. The same cause is logged again only after a call has completed, and no more than
  once in 60 seconds. A call completes when the auth server answers with a session, or with the
  `null` that says there is none. Past eight distinct causes, one line says that further causes are
  held back. A cancelled request logs nothing. `prepare()` and `probe()` raise these failures and do
  not log them.
- **Mode B key that will not load.** One line per skipped key each time the key set is fetched,
  naming its `kid`. The rest of the key set is still used. See [Mode B](mode-b-jwt.md#when-the-key-set-cannot-be-fetched).
- **Mode B key-set fetch failed.** One line per failed fetch, naming the address and the cause. The
  next fetch starts no sooner than 10 seconds after the start of the one that failed. While the set
  on hand is within `max_stale`, the line says that it is still served. When there is no usable set,
  because the first fetch failed or the set is older than `max_stale`, the line says that every
  token is refused until a fetch succeeds. A cancelled fetch logs nothing. The fetch at start-up is
  logged the same way, also when its answer stops the application. A key set with no keys in it gets
  the line there too. One that holds keys, and none this verifier can use, does not: it stops the
  start, and the error alone says so. In Mode B and in Mode C, one of this library's other errors
  raised by a `Transport` of your own, such as `ConfigurationError`, leaves as it is and gets no such
  line.
- **Mode A store lookups that passed `lookup_timeout`.** The kind is `LookupDeadlineExceeded`, with
  no SQLSTATE. It follows the once-per-kind rule above: one line, then nothing until a lookup
  completes. A lookup cancelled with its request logs nothing.
- **A Mode A store that cannot answer at start-up** gets no line: `auth.startup()` raises a
  `ConfigurationError` that names the same driver error and SQLSTATE. If the application serves
  anyway, the first request that fails writes the line as ever.
- **A SQL store's `statement_timeout` that is not below `lookup_timeout`.** One line for each
  `CookieVerifier` built that way, as it is built, with both numbers in seconds. See
  [A statement timeout](stores.md#a-statement-timeout).
- **A SQL store that reads a session created in the future.** One line per store object, when a
  session's `createdAt` has no time zone and, read as UTC, lies more than 30 minutes in the future.
  It names no session and no time, and the lookup is answered as before. See
  [Stored times](stores.md#stored-times).
- **A SQL store with two columns that may be the same field:** `impersonatedBy` and
  `impersonated_by`, or `emailVerified` and `email_verified`. One line per store object for each such
  pair, when it reads the schema, with the names of the table and the two columns. The store reads
  the one with Better Auth's own name. See
  [Which schemas the SQL stores read](stores.md#which-schemas-the-sql-stores-read).
- **A store that cannot read a session's `impersonatedBy`.** One line per store object, with the type
  of the value and not the value. No session is refused for it, and `Session.impersonated_by` is
  `None`. Blank text is no such value.
- **Redis store: a revocation key it cannot read.** One line for each lookup it refuses for that
  reason, with a fingerprint of the session's key. A session that was revoked logs nothing. See
  [The Redis store](stores.md#the-redis-store).

A `now=` clock that raises, or returns anything but an aware `datetime`, is an exception that
escaped a verifier: the request is the uniform `401`, and the exception is logged at `ERROR` with
its traceback.
