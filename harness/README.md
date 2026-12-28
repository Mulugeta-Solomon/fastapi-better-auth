# Conformance harness

A real, version-pinned Better Auth server (`better-auth@1.7.32` on Hono/Node) with Postgres and
Redis. The e2e lane runs against it to prove the wire-format invariants this library depends on —
compatibility is tested, never assumed. `auth-server/` is also the reference implementation of the
"tiny Node sidecar" topology described in
[Choosing a mode](../docs/choosing-a-mode.md#do-i-need-to-run-a-node-service).

## Run

```bash
docker compose -f harness/docker-compose.yml --profile redis --profile strict --profile throttled --profile postures up --build -d --wait
uv run pytest -m e2e
```

### Backend lines

`docker-compose.yml` runs the default backend line, Postgres 18 and Redis 8.10. Each other line
is an override in `backends/<line>/docker-compose.yml` that sets only the `postgres` and `redis`
images:

- `backends/postgres-17-redis-7.4/`: the held older line. The directory name is the line.
- `backends/newest/`: the newest Postgres major and Redis minor. Dependabot moves it, so its
  name carries no version.

To start the harness on another line, add its override after the base file:

```bash
docker compose -f harness/docker-compose.yml -f harness/backends/newest/docker-compose.yml --profile redis --profile strict --profile throttled --profile postures up --build -d --wait
```

Paths in the files, such as `build.context: ./auth-server`, resolve against the base file's
directory, and the project name comes from it too, so `exec`, `logs` and `down` with only the
base file reach the same containers. CI hands each leg its files through `COMPOSE_FILE` instead
of `-f`. [COMPATIBILITY.md](../COMPATIBILITY.md#backend-lines) lists the lines and the job that
runs each.

`better-auth` and its CLI `auth` are pinned to one version in `auth-server/package.json`, and that
is the version every pull request's live lane runs. The canary builds the same image with
`BETTER_AUTH_VERSION` set to another version, or to one of the npm dist-tags `latest`,
`release-1.6` or `beta` (the pre-release line). A tag is resolved when the image is built, and the
canary reports the version it resolved to. Neither a tag nor a canary version is ever written to
the lockfile.

The auth container migrates the schema (Better Auth CLI), seeds its users, and serves on
`http://localhost:3100` (`/healthz` for readiness). Every profile is optional: drop one and the
legs that need it skip with a reason naming the profile (in CI they fail instead, because a lane
that silently tested nothing is worse than a red one).

**`auth migrate` on boot is a harness-only pattern.** Nothing else owns this database, so letting
the Better Auth CLI apply DDL at start-up is safe here and keeps the schema matched to the pinned
version. In a real deployment the FastAPI side's migration tool owns every table and `auth migrate`
must never run against that database — see [Who owns the database
schema](../docs/better-auth-server.md#who-owns-the-database-schema) for the rule and the reason.

## Services

| Service | Port | Notes |
|---|---|---|
| `auth` | 3100 | Sessions in Postgres (default topology) |
| `auth-redis` | 3101 | `--profile redis`: sessions in Redis secondary storage — the Postgres session table may stay empty |
| `auth-preserve` | 3107 | `--profile redis`: `auth-redis` with `storeSessionInDatabase` and `preserveSessionInDatabase` on, so the database keeps the row of a session that ended |
| `auth-strict` | 3102 | `--profile strict`: `bearer({ requireSignature: true })` |
| `auth-throttled` | 3103 | `--profile throttled`: a real rate limit on `/get-session` (3 per 10 s) |
| `auth-cookies` | 3104 | `--profile postures`: production cookie settings, so the session cookie is `__Secure-harness.session_token` with `Domain=harness.test` |
| `auth-custom-session` | 3108 | `--profile postures`: `auth` with the `customSession` plugin, so `get-session` answers what the plugin returns |
| `auth-serial` | 3105 | `--profile postures`: `generateId: "serial"`, on the `harness_serial` database, so every id column is an integer |
| `auth-uuid` | 3106 | `--profile postures`: `generateId: "uuid"`, on the `harness_uuid` database, so every id column is Postgres's `uuid` |
| `postgres` | 15432 | Exposed for vector capture and session manipulation in tests; holds the `harness`, `harness_serial` and `harness_uuid` databases |
| `redis` | 16379 | Used only by the `redis` profile |

Every port is published on `127.0.0.1` only: the harness ships a fixed database password and auth
secret, so it must not be reachable from another machine.
Each host port can be moved with `HARNESS_POSTGRES_PORT`, `HARNESS_REDIS_PORT`, `HARNESS_AUTH_PORT`,
`HARNESS_AUTH_REDIS_PORT`, `HARNESS_AUTH_STRICT_PORT`, `HARNESS_AUTH_THROTTLED_PORT`,
`HARNESS_AUTH_COOKIES_PORT`, `HARNESS_AUTH_SERIAL_PORT`, `HARNESS_AUTH_UUID_PORT`,
`HARNESS_AUTH_PRESERVE_PORT` or `HARNESS_AUTH_CUSTOM_SESSION_PORT`; the e2e
fixtures read the same variables. The defaults sit below 32768, outside Linux's ephemeral range and
Windows' Hyper-V-reserved dynamic range, where another process can already hold a port.

Every auth container runs `auth migrate` on start. The seven text-id servers share the `harness`
database, so the six optional ones wait for `auth` to be healthy rather than racing it. The two
id-mode servers each migrate a database of their own, so they wait only for Postgres.

### The three postures

Each is driven by environment variables `src/auth.mjs` reads, and each defaults **off**, so
`auth` and `auth-redis` keep exactly the posture every existing test pins.

- `BEARER_REQUIRE_SIGNATURE=1` → `bearer({ requireSignature: true })`. The default is `false`,
  which means upstream self-signs a *raw session token* presented as `Authorization: Bearer`, so
  a token in a log or a dump is a credential. `:3102` is what turns the one-line fix this library
  advises into a tested fact, in both directions — including the `Set-Cookie` discriminator the
  advisory boot probe reads.
- `RATE_LIMIT_GET_SESSION_MAX=3` → `rateLimit: { enabled: true, customRules: { "/get-session":
  { window: 10, max: 3 } } }`. `enabled` is set **explicitly**: upstream defaults it to
  `NODE_ENV === "production"`, and setting `NODE_ENV` would also flip the session cookie to its
  `__Secure-` name over http, which would make `:3103` a different server rather than the same
  one under a rate limit. Upstream answers a refused request `429` with **`X-Retry-After`** in
  whole seconds — not the standard `Retry-After` — which is exactly what the live 429 leg pins.
- `USE_SECURE_COOKIES=1`, `COOKIE_PREFIX=harness` and `CROSS_SUBDOMAIN_DOMAIN=harness.test` →
  `advanced: { useSecureCookies: true, cookiePrefix: "harness", crossSubDomainCookies:
  { enabled: true, domain: "harness.test" } }`, one upstream option per variable and no
  `advanced` key when none is set. The session cookie on `:3104` is then
  `__Secure-harness.session_token` with `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax` and
  `Domain=harness.test`: the name and scope of a deployment over https with its own prefix and one
  cookie across subdomains. `BETTER_AUTH_URL` stays http, because `useSecureCookies` wins over the
  URL's scheme. An unset or empty variable leaves its option out. One that is only whitespace, or
  a switch that is not `1`, `true`, `yes`, `on`, `0`, `false`, `no` or `off`, stops the server at
  start. A value that parses but is wrong, or one left empty, brings up another cookie, and the
  live test that reads the cookie on sign-in fails naming the cookies it found. A
  `Domain=harness.test` cookie is dropped by an HTTP client's cookie jar on `localhost`, and a
  `Secure` one is never sent back over http, so `tests/e2e/test_cookie_posture_live.py` reads the
  raw `Set-Cookie` header and sends a raw `Cookie` header.

### The id modes

`GENERATE_ID=serial` or `GENERATE_ID=uuid` → `advanced: { database: { generateId } }`, so the
database generates every id and `auth migrate` types the id columns to match: `integer` (an
identity column) under `serial`, and Postgres's `uuid` under `uuid`. Unset or empty leaves the
option out and keeps upstream's random text ids. Any other value stops the server at start, so a
typo cannot bring up a text-id server that the id-mode tests would pass for the wrong reason.

`auth-serial` and `auth-uuid` cannot share the `harness` database, whose id columns are text, so
each migrates one of its own. `postgres/databases.sql` creates `harness_serial` and `harness_uuid`.
The Postgres image runs it from `/docker-entrypoint-initdb.d/` once, on an empty data directory. A
Postgres volume left over from before this file existed has neither database: take the harness
down once with `down -v` (the teardown command in CONTRIBUTING.md, every profile included) before
the next `up`. While the image runs its init files, a temporary server listens on its Unix socket
only, so the Postgres healthcheck asks over TCP (`pg_isready -h 127.0.0.1`): it answers only once
the real server is up, and the init file has run by then. `pg_isready` does not check that a
database exists, so on a left-over volume Postgres still reports healthy, and what fails to start
is `auth-serial` and `auth-uuid`, whose databases are not there.

The e2e fixtures are `serial_harness` and `uuid_harness` (`SERIAL_HARNESS_URL`,
`UUID_HARNESS_URL`), and the stores read `HARNESS_SERIAL_POSTGRES_URL` and
`HARNESS_UUID_POSTGRES_URL`. No server combines an id mode with secondary storage, so that pairing
is not tested.

### Secondary storage

`--profile redis` wires `secondaryStorage` with **all five** methods Better Auth's interface
declares — `get`, `getAndDelete`, `increment(key, ttl)`, `set(key, value, ttl?)`, `delete` — mapped
to `GET`, `GETDEL`, a `MULTI` of `INCR` + `EXPIRE … NX`, `SET [EX]` and `DEL`
(`auth-server/src/auth.mjs`). None of the five is optional in the type
(`@better-auth/core/dist/db/type.d.mts:148-193`), and that file is **byte-identical at 1.7.1 and
1.7.3** — the interface did not grow, this harness was simply missing two of them.

The two that no conformance lane exercises are still worth having, because this directory is also
the template a consumer copies. Upstream calls `getAndDelete` on the secondary-storage-only
verification path, so a single-use value is not read and deleted as two operations
(`better-auth@1.7.1` `dist/db/internal-adapter.mjs:787-808`), and `increment` only under
`rateLimit.storage: "secondary-storage"`, where its absence is a hard `BetterAuthError` naming the
missing method (`dist/api/rate-limiter/index.mjs:198-199`). `EXPIRE … NX` is what makes the
documented semantics exactly true: the TTL is applied when the counter is created and never
extended by a later increment, so the window is fixed from first creation.

### Kept session rows

`auth-preserve` sets `STORE_SESSION_IN_DATABASE=1` and `PRESERVE_SESSION_IN_DATABASE=1` on top of
secondary storage, one upstream `session` option each and no `session` key when neither is set.
`tests/e2e/test_kept_sessions_live.py` holds what
[the stores page](../docs/stores.md) says about such rows to it. What the page says differs by
version, so every auth server answers `GET /version` with the `better-auth` version it imports.

### The custom session

`auth-custom-session` sets `CUSTOM_SESSION=1`, which adds Better Auth's `customSession` plugin after
the others; unset, no such plugin is loaded. It returns `user` and `session` as they are, with
`customised: true` beside them, so a test can see that the plugin wrote the answer.
`tests/e2e/test_unknown_session_live.py` reads what `get-session` answers, there and on the other
servers, to a cookie whose session does not exist.

### MySQL

`mysql/docker-compose.yml` is a harness of its own, with one MySQL server and two Better Auth
servers built from the same `auth-server/`:

```bash
docker compose -f harness/mysql/docker-compose.yml up --build -d --wait
```

| Service | Port | Notes |
|---|---|---|
| `mysql` | 13306 | Two databases, `harness` and `harness_serial` (`mysql/databases.sql`) |
| `auth-mysql` | 3110 | Text ids, `TZ=UTC`, and `mysql2`'s `timezone` left out |
| `auth-mysql-serial` | 3111 | Serial ids, `TZ=Asia/Tokyo`, and `mysql2`'s `timezone` set to `"Z"` |

The scheme of `DATABASE_URL` picks the driver in `auth-server/src/database.mjs`, and
`MYSQL_TIMEZONE` sets that `timezone`. The ports move with `HARNESS_MYSQL_PORT`,
`HARNESS_AUTH_MYSQL_PORT` and `HARNESS_AUTH_MYSQL_SERIAL_PORT`. The e2e fixture is `mysql_server`.
[CONTRIBUTING.md](../CONTRIBUTING.md#the-tests-on-mysql) has the commands that run the tests.

It is a file of its own and not a profile, because every command on the main file starts every
profile that file declares.

## Seeded users

| Email | Password | Role |
|---|---|---|
| `seed@example.com` | `seed-password-123` | (default) |
| `admin@example.com` | `admin-password-123` | `admin` |

The admin role is set with a direct `UPDATE` in the seed, because the admin plugin offers no
endpoint that grants the *first* admin — every one of them is gated on an existing admin.

## Plugins

`jwt()`, `bearer({ requireSignature })` and `admin()`. The last is what creates `banned` / `banReason` /
`banExpires` on `user` and `impersonatedBy` on `session`; without it those columns do not exist,
which is a supported deployment and one the stores are tested against too. Enabling it does not
touch the session cookie's wire format, so the golden vectors in `tests/vectors/` are unaffected.

> **If you copy this server as a template, mount `bearer({ requireSignature: true })`.** Upstream's
> default is `false`, and while it is false a raw session token in a log, a dump or a backup is a
> live `Authorization: Bearer` credential. `:3100` keeps the permissive default on purpose — it is
> the posture the conformance lane has to measure — and `:3102` is the fix, tested in both
> directions. A Mode C consumer can refuse to start against the permissive posture with
> `RemoteVerifier(refuse_unsigned_bearer=True, secret=...)`.

Better Auth refuses a state-changing POST that carries no `Origin` header
(`MISSING_OR_NULL_ORIGIN`), and `sign-out` additionally requires a JSON content type — see the
helpers in `tests/e2e/conftest.py`.

The `BETTER_AUTH_SECRET` here is a fixed, published test value — never reuse it anywhere real.
