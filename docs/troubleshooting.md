# Troubleshooting

After reading this page you can find the usual cause of a symptom and the page that fixes it.

A refused credential is not logged by default, and every `401` looks the same on the wire. An auth
server, a key set or a session store that cannot be used is logged; see [Logging](logging.md). If clients see a
sign-in prompt while the auth service is down, see
[the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down). To be told when an
outage begins and when it is over, see [Outages](outages.md). To see why a request was refused, log
`exc.reason` from an exception handler; see [Errors](errors.md#why-the-401s-are-identical).

## Every cookie request is `401`

**The two servers use different secrets.** A secret with the right shape and the wrong value is
accepted at startup, then fails every request as a signature mismatch. Log
`SharedSecret.fingerprint` on both sides and compare; see [Shared secret](shared-secret.md).

**`secure_cookies` does not match the cookie Better Auth sets.** A verifier reads exactly one name:
`__Secure-better-auth.session_token` under the default `secure_cookies=True`, or
`better-auth.session_token` under `False`. A request carrying only the other name is anonymous.
Better Auth sets the `__Secure-` name in production and over HTTPS; a local server over plain HTTP
usually sets the plain name.

**The cookie never reaches the API.** A cookie Better Auth sets on another host does not travel to
this one unless its scope allows it, and two hosts under a platform domain such as
`up.railway.app` or `vercel.app` cannot share a cookie at all. See
[Deploying across two origins](cross-origin.md).

## A request with a cookie is `403`

The CSRF policy refused it. Its `Origin` is not in `allowed_origins`, or the browser marked it
`Sec-Fetch-Site: cross-site`. Add every front end's origin, and this API's own origin if its pages
post back to it. A request with no `Origin` is refused too, unless it is a plain `GET`, `HEAD` or
`OPTIONS` (a WebSocket handshake is checked too): with `curl`, send one of your allowed origins,
as in `-H 'Origin: https://app.example.com'`. See [CSRF](csrf.md). A front end on another site
cannot write through a cookie mode at all, whatever is in `allowed_origins`; see
[Deploying across two origins](cross-origin.md).

## A request is `400` with `{"detail": "Ambiguous request"}`

It carried two credentials, for example the session cookie and an `Authorization: Bearer` header,
and two configured verifiers each found theirs. Send one credential per request.

## Mode A: the application does not start

`auth.lifespan`, or `auth.startup()`, made one lookup with a made-up token, and the store could not
answer it. The `ConfigurationError` names the store's class and the driver's error:

- `SQLSTATE 42501`: the PostgreSQL role lacks `SELECT` on `session` or `user`. See
  [Session stores](stores.md#the-shipped-stores).
- `SQLSTATE HY000` on MySQL: the statement itself was refused. Two tables whose id columns have
  different collations are one cause; run a lookup's join by hand to see the server's own text.
- `NoPermissionError`: the Redis user may not read the key the message speaks of, a session's or
  `revoked-sessions-before-<userId>`.
- `LookupDeadlineExceeded`: the store did not answer within 30 seconds, or within a longer
  `lookup_timeout`. If the process then does not exit, a synchronous driver is still
  waiting: set its `connect_timeout`.
- Another class, such as `ConnectionRefusedError` or `OperationalError`: the store could not be
  reached, or refused the login.
- A class of your own: a store you wrote raised it. For a token it does not know, a store answers
  `None`; it is asked for one here, also in a test that runs the lifespan.
- `RuntimeError`, `AttributeError` or `InterfaceError`: the store's connections belong to another
  event loop. A test suite started the application a second time, see
  [Testing](testing.md#when-the-application-has-a-lifespan); or a script ran
  `asyncio.run(auth.startup())` before the server, see
  [Session stores](stores.md#reading-the-schema-at-startup). Or the pool is not open yet: your
  lifespan opens it after `auth.startup()`.

A message about a missing table or column comes from the store itself. See
[Mode A](mode-a-cookie.md#start-up).

## Mode B: the application does not start

`auth.lifespan`, or `auth.startup()`, fetched the key set, and the answer was none this service can
use. The `ConfigurationError` names the address. "answered 404": the
[JWT plugin](mode-b-jwt.md#quickstart) is not mounted there, or `base_url` names another server. A
redirect or a page that is not JSON: something else answers at that address. "holds no key this
verifier can use": the server signs with another algorithm than `algorithms=` accepts. Name the
server's in `algorithms=`, or change the server's `jwks.keyPairConfig`. A server that has just been
switched may publish the new key only with the next token it signs. An auth server that gives no
answer, or a `5xx`, does not stop the start; a proxy that answers a `404` or a page of its own in its
place does. See [Mode B](mode-b-jwt.md#start-up).

## Mode C: the application does not start

`prepare()` raised `ConfigurationError`, which names the URL it tried. A `404` or `405` usually
means `base_path` is wrong. A body that is not JSON `null` usually means something else answered
instead of Better Auth: a proxy, or another server on that address. The default client reaches a
loopback `base_url` directly, so there a proxy can answer only through a client you passed in: see
[Proxies and the environment](http-clients.md#proxies-and-the-environment). Under
`refuse_unsigned_bearer=True`, the server's `bearer` plugin is at `requireSignature: false`, or the
probe could not see what it is set to:
[`requireSignature`](better-auth-server.md#requiresignature-a-raw-session-token-is-a-bearer-credential)
lists what to check. An unreachable server, or a `408`, `425`, `429` or `5xx` answer, also stops
startup but is not remembered: start again once the server answers. See
[Mode C](mode-c-remote.md#startup-probe).

## Mode C: every request is `401` for a while

- A `WARNING` that the readiness probe "answered 503 (server error)", or another temporary status:
  the auth server could not answer, for example while it restarted. The probe is retried every ten
  seconds and the service recovers on its own.
- A `WARNING` that `get-session` "is rate-limited upstream (429)": the auth server's shared
  rate-limit bucket is full, and every request is refused until the latch clears. Raise or exempt
  the limit, and configure `secret=` so forged cookies are not forwarded. See
  [The shared rate-limit bucket](mode-c-remote.md#the-shared-rate-limit-bucket).

## Mode C: a `WARNING` that `get-session` "could not be used"

The auth server could not answer, or answered something that is no session, and the requests that
met this were refused. The line names the cause:

- "the fetch failed", or "the readiness probe could not reach it", with the class of the error.
  `ConnectError`: no connection was made. Check that the auth server is running, `base_url`, DNS, the
  firewall between the two and the server's TLS certificate. `ReadError` or `RemoteProtocolError`:
  the connection broke before a whole answer arrived. Look at the auth server and at any proxy in
  front of it. With a `Transport` of your own, it is the class of the error your transport raised, or
  `<redacted>` for a class name that is no plain label.
- "it timed out", or "the readiness probe timed out": the auth server is too slow or not reachable.
  See the client's `timeout` in [HTTP clients](http-clients.md).
- "it answered", with a status. This comes only after the readiness probe has passed at the same
  address, so `base_url` and `base_path` worked before, and the auth server or a proxy in front of it
  has changed since. "404" or "405": the route is gone, for example after a new deployment under
  another path. "302" or another redirect: the address now redirects, and redirects are never
  followed. "401" or "403": something in front of Better Auth now asks for a sign-in of its own. "500"
  and above: the auth server failed, so look at its own log. An address that answers a `404` or a
  redirect from the start raises `ConfigurationError` instead; see
  [The application does not start](#mode-c-the-application-does-not-start).
- "its answer is not served as JSON", "is not JSON", "is not a JSON object" or "is not a session this
  library can read": the probe passed here too, so something other than Better Auth answers now, or
  the answer for a signed-in user has another shape than the one this library reads. For the last
  one, a second `WARNING` ("stored session is unusable" or "stored user is unusable") says what
  could not be read.
- "its answer is over the byte cap": the session is larger than `max_bytes`.
- "its answer has a content encoding": a proxy compresses the answer although the request asked for
  none. Switch compression off for this route.
- "no outbound slot came free within queue_timeout": more requests wait for the auth server than
  `concurrency` lets through. The auth server is slow, or `concurrency` is too low for your traffic.

The line is not repeated for each request, so do not count lines to measure an outage; ask
`auth.outages()`, see [Outages](outages.md). More on the line itself:
[Mode C](mode-c-remote.md#when-the-auth-server-cannot-be-used).

## Mode B: every token is `401` and nothing is logged

A refused token is not logged; [log `exc.reason`](errors.md#why-the-401s-are-identical). Four
causes: `base_url` is not Better Auth's `baseURL` (`localhost` is not `127.0.0.1`); the token lives
longer than [`max_token_lifetime`](mode-b-jwt.md#configuration), 900 seconds by default; the
client sends the session token, not the JWT from `/api/auth/token`; or the server signs with an
algorithm that is not in `algorithms=`, which [the start-up](mode-b-jwt.md#start-up) finds before the
first token.

## Mode B: every token is `401`, with a `WARNING` that no usable key set is on hand

The key set could not be fetched, and there is none to fall back on. The line names the address and
the cause, and comes with each failed fetch. The next one starts no sooner than ten seconds after
the start of that one.
`ConnectError`: check `base_url` and that this service can reach the auth server. "it answered 404": the
[JWT plugin](mode-b-jwt.md#quickstart) is not mounted, or `base_url` names another server. "302" or
another redirect: `base_url` names an address that redirects, and redirects are never followed. "500"
and above: the auth server, or a proxy in front of it, failed, so look at its own log.
`TimeoutError`: the auth server is too slow or not reachable. `ReadError` or `RemoteProtocolError`:
the connection broke before a whole answer arrived. A cause that speaks of the keys, of JSON or of a
list says what is wrong with the key set itself. Tokens verify as soon as one fetch succeeds.

## Mode B: every token is `401` after an auth-server outage

The cached key set is older than `max_stale` (one day by default) and could not be refreshed. The
`WARNING` changes from "serving the key set on hand" to "no usable key set is on hand", and the
reason names `max_stale` or the failed fetch. Under
[the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down) the same tokens get
`503` instead. Tokens verify again as soon as one refresh succeeds. If your outages last longer,
pass a longer `max_stale`. See
[Mode B](mode-b-jwt.md#when-the-key-set-cannot-be-fetched).

## Mode B: `ConfigurationError` about `max_stale` at startup

`cache_ttl` is above 86400 seconds, and `max_stale` must be at least `cache_ttl`. Pass an explicit
`max_stale` at least as large.

## `ConfigurationError`: the HTTP client is not installed

`JwtVerifier` and `RemoteVerifier` build their HTTP client at construction. Install
`fastapi-better-auth-bridge[httpx]`, or install `[httpx2]` and pass
`transport=Httpx2Transport()`. See [HTTP clients](http-clients.md).

## SQL store: every lookup fails with a `WARNING`

The `WARNING` names the driver error class and its SQLSTATE. `42501` means the database role lacks
`SELECT` on `session` or `user`. With `auth.lifespan` such an application does not start. See
[Session stores](stores.md#the-shipped-stores).

## SQL store: a `WARNING` that a stored session or user is unusable, naming `expiresAt` or `banExpires`

The stored `expiresAt` is empty, or the database driver handed back a time whose time zone gives
no UTC offset, so the store cannot tell when the session expires or the ban lifts. That lookup is a
miss, a `401`, and the `WARNING` comes again on every request for that session. The store warns
about the first field it could not read and stops, so the line names that field: when `banned` is
unreadable too, it names `banned`. A time with no time zone at all is read as UTC and is not the
cause. Check the row, the column's type and the driver's time-zone settings. See
[Stored times](stores.md#stored-times).

On SQLite the same line also names `createdAt` or `updatedAt`, and says what the column holds: a
value that "is not a date", or one that "is a number, but not whole milliseconds since 1970". Dates
in seconds are the usual cause of the second. See
[Which schemas the SQL stores read](stores.md#which-schemas-the-sql-stores-read).

## Mode A: requests are `401` while the store is slow

One `WARNING` says the session store lookup could not complete and names
`LookupDeadlineExceeded`. A request's store lookups took longer than `lookup_timeout`, 5 seconds by
default. Requests are answered again as soon as the store answers in time. If opening a new
database connection alone takes longer than `lookup_timeout`, no lookup can complete: raise
`lookup_timeout` or shorten the connection time. In an application that starts without
`auth.lifespan`, a SQL store also reads the schema inside a request, under the same limit: pass
`lifespan=auth.lifespan`, or call `await auth.startup()` in your lifespan. See
[When the database does not answer](stores.md#when-the-database-does-not-answer).

After a server has stopped answering altogether, the database driver may log a line of its own
about the connection that was closed under it. With `asyncpg`, the `asyncio` logger may show
`Future exception was never retrieved` with `ConnectionError('unexpected connection_lost() call')`.
With `psycopg`, its own logger shows one `WARNING`, "query cancellation interrupted". Neither
carries the token.

## SQL store: every request is `401`, and ids are integers or uuids

Releases up to 0.6.0 read only text ids. With `advanced.database.generateId: "serial"` or
`"uuid"`, every valid session read as unusable. Release 0.7.0 reads them: upgrade. Both modes are
tested against a live Postgres, on `asyncpg`, `psycopg` and `psycopg2`; see
[Session stores](stores.md#integer-and-uuid-ids) for what is covered and what is not.

## Redis store: a signed-in user is `401` after "revoke all sessions" or a ban

That is the revocation working. On Better Auth 1.7.16 or later, both write a revocation time for
the user, and every session created before it is refused, by Better Auth and by the store. After
"revoke all sessions" the user signs in again and gets a new session. See
[The Redis store](stores.md#the-redis-store).

## Redis store: a `WARNING` that a stored watermark is unusable

The key `revoked-sessions-before-<userId>` holds something other than digits. Better Auth writes
only a whole number of milliseconds there, so something else wrote the key. Every session of that
user is refused until the key is corrected or expires. See
[The Redis store](stores.md#the-redis-store).

## Redis store: `ConfigurationError` about `socket_timeout` or `socket_connect_timeout`

A deadline must be a positive, finite number of seconds, whether it is passed as an argument or
written in the URL's query string. With `client=`, neither argument may be changed: set the
deadlines on your own client.

## A field of my user model is always `None`

The Python field name does not match the wire key of your Better Auth `additionalFields` entry. A
`User` subclass generates a camelCase alias from each field name and ignores keys it does not
declare. Declare the field required to make a mismatch fail loudly. See
[User models](user-models.md#additionalfields-make-sure-they-reach-the-wire).

## A test override does nothing

The key must be the called factory, `auth.current_session()`, and it must come from the same
`BetterAuth` instance the routes use. A route that declares `optional_session` or another
`user_model` needs its own entry. See [Testing](testing.md).

## `KeyError` when a module defines `Session[Member]`

pydantic 2.14 looks a module up in `sys.modules` by its `__name__` when a generic model such as
`Session[Member]` is parametrized at module level. A module that is not in `sys.modules` while its
top level runs fails with `KeyError: '<module name>'`. That happens under
`runpy.run_module(..., alter_sys=False)`, with loaders that `exec` a module's source into a fresh
namespace, and with a bare `exec`. This is pydantic's behaviour, not this library's, and a normal
`import` is not affected. Register the module in `sys.modules` before running it, or parametrize
the model inside a function.
