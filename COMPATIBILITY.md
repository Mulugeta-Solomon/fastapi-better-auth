# Compatibility

This file records what is **tested against**, not what is supported. Every row below names a lane
that runs in CI; nothing appears here because it is expected to work.

## Better Auth

The server this library bridges to. The conformance suite runs against real Better Auth servers
(Hono/Node, Postgres, Redis) started from `harness/docker-compose.yml` — nine of them, because
several of the behaviours this library documents depend on how the server is configured rather
than on its version, and a posture asserted in only one direction is not asserted at all.

| better-auth | Lane | When | Last green on the published wheel |
|---|---|---|---|
| 1.7.32 | conformance, gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with `secondaryStorage` (Redis) | conformance, gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with `bearer({ requireSignature: true })` | conformance (strict posture), gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with `rateLimit: { enabled: true, customRules: { "/get-session": { window: 10, max: 3 } } }` | conformance (throttled posture), gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with `advanced: { useSecureCookies: true, cookiePrefix: "harness", crossSubDomainCookies: { enabled: true, domain: "harness.test" } }` | conformance (cookie posture), gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with `advanced: { database: { generateId: "serial" } }` | conformance (serial ids), gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with `advanced: { database: { generateId: "uuid" } }` | conformance (uuid ids), gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with `secondaryStorage` (Redis), `storeSessionInDatabase: true` and `preserveSessionInDatabase: true` | conformance (kept session rows), gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.7.32 with the `customSession` plugin | conformance (custom session), gating | every pull request, and every push to `main` | — (HEAD only) |
| 1.6.30 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349) |
| 1.7.1 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349) |
| 1.7.5 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349) |
| 1.7.6 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349) |
| 1.7.28 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349) |
| 1.7.29 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349) |
| 1.7.31 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349) |
| 1.7.32 | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349), as `latest` |
| `latest` | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349), `latest` = 1.7.32 that day |
| `release-1.6` | conformance, canary (HEAD + published wheel) | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349), `release-1.6` = 1.6.35 that day |
| `beta` | conformance, canary (HEAD + published wheel), information only | weekly, and when better-auth publishes | 0.10.0 on 2026-12-24 (run 51557364349), `beta` = 1.8.0-beta.13 that day |

That list is readable from a running application as `fastapi_better_auth.VERIFIED_BETTER_AUTH`. It
is the canary matrix without its three npm dist-tags, `latest`, `release-1.6` and `beta`, which name
whatever npm points them at rather than a version. `tests/test_verified_better_auth.py` fails if
this table, the canary workflow, the harness pin and the constant are ever edited out of sync. Its
newest entry is the version the gating lane runs on every pull request, and is what `latest` named
when the pin was last moved: the canary sweeps it as a pinned entry beside `latest`, so it stays
tested after the tag moves on. A release can be cut after `latest` has moved again: the canary runs
that version too, under the tag, and the `latest` row above records which version the tag named.

The strict posture is what makes "`bearer({ requireSignature: true })` is the fix" a tested claim
rather than a reading of the source: the default-permissive server and the strict one are driven
with the same credentials and asserted to answer differently. The throttled posture is what pins the
one upstream header most likely to drift — a `429` carries `X-Retry-After` and never `Retry-After` —
against a real server rather than a scripted one. The cookie posture sets the session cookie a
deployment over https sets, `__Secure-harness.session_token` with `Domain=harness.test`, so both
cookie modes are run against that name with `secure_cookies` at its default, and the same value
under three other names (the name without `__Secure-`, and Better Auth's default name with and
without it) is refused by the bridge and by the server alike. The two id-mode servers let the
database generate ids, `generateId: "serial"` and `"uuid"`, each on a database of its own, so the
SQL stores (on `asyncpg`, `psycopg` and `psycopg2`) and both cookie modes run against native
Postgres `integer` and `uuid` id columns; secondary storage with those ids is not covered. The
kept-rows server holds what [the stores page](docs/stores.md) says about a session whose database row
outlives it. The custom-session server holds which cookies `get-session` sets when that plugin
answers: a cookie of no session is cleared from Better Auth 1.7.8 on and not before, tested at 1.7.6
and 1.7.28 on either side. Every canary lane runs all nine.

The gating lane pins `better-auth@1.7.32`, so no change lands without passing against it. The canary
runs the same suite twice against the matrix above — once from the repository HEAD, and once against
the wheel currently published on PyPI, with a guard that refuses to run unless the library under
test really is that installed wheel. Three of its entries are npm dist-tags, resolved when a leg's
harness is built: `latest` is the newest release, `release-1.6` the newest release on the maintained
1.6 line, and `beta` the newest pre-release. The canary fires weekly, and again on any day a check
of npm's registry finds that one of those three tags points at a new version. A version is new when
it was published after an hour before the previous day's scheduled time. That holds when GitHub
starts the run within a day of its scheduled time, so a late run still sees a release published just
after the run before it; beyond that, and for a scheduled run GitHub never starts, the weekly sweep
is the backstop. If the check itself cannot be answered, the sweep runs anyway rather than assuming
upstream stood still. The check reads when a version was published, not when a tag moved, so a tag
moved to a version published before that point, with no new publish, is not seen until the weekly
sweep. Before any test runs, every leg reads the better-auth version each of its nine harness
servers actually imports and writes it to the run's summary; a leg named for a concrete version
fails if the servers run anything else, so the leg's name is always what it tested. Each run that
sweeps also compares the Better Auth files this library reads with a recorded baseline
([below](#better-auths-own-files)); a change there is reported and never turns the run red. A
failing version on `main` opens an issue in this repository automatically, named for the artifact that
failed and, for a tag, for the version the tag resolved to. A failure on `beta` is information about
a release to come: its issue says in its title and first line that it is a pre-release of Better
Auth, and it never speaks for a released version. A failing `beta` leg files that issue and does not
turn the run red, so a green run means every released-version leg passed. A run dispatched on any
other branch files nothing; its failures are for whoever dispatched it.

Better Auth publishes no wire-format stability contract. Cookie signing, session-store layout and
the JWT plugin's claims are internal details, and they have moved across minor releases. That is
the whole reason the canary is weekly rather than a promise in this file: a break should reach an
issue here before it reaches your deployment.

The last column is written by hand from the post-release canary, never from a promise: the wheel
installed from PyPI is guard-verified to be the version named, and every posture above runs against
it. After a publish, the canary is dispatched with the new version as its `wheel-version` input, and
a published-wheel leg that installed any other version fails before its tests run. If the index
still serves an older wheel, those legs file no issue and the report fails with one error naming the
required version and the one found. A run whose published-wheel legs installed different versions
fails its report. The 2026-09-07 run was the first in which the Mode C live lane executed on a
published wheel rather than on HEAD.

### Better Auth's own files

The documents here cite the built Better Auth files each behaviour was read from
(`dist/cookies/index.mjs`, `dist/db/internal-adapter.mjs` and others), at the versions they name.
The live tests catch a change that breaks a tested behaviour. A change they do not cover passes
them: at 1.7.16 Better Auth began to write a revocation key this library did not yet read, and
no test caught it. So each canary run that sweeps also hashes those files and compares them with a
recorded baseline.

- **What is watched.** Every built file of `better-auth` and `@better-auth/core` that the
  documents, the code and the tests cite, each listed with the behaviour it carries in
  `.github/scripts/upstream_watch_list.py`. `@better-auth/core` is read at the exact version each
  `better-auth` release declares. The `better-call` version `better-auth` declares is recorded
  too, without its files. The cited files that are not watched are listed there with the reason:
  the bundled entry points of the `auth` CLI and of the Kysely adapter, which change on most
  releases, a Kysely adapter file whose name carries a build hash, and `better-call`'s types. A
  test fails when the documents cite a file the list does not hold.
- **What the baseline is.** `.github/upstream-baseline.json` holds, for each tag the canary sweeps,
  the version the tag pointed at, the `better-call` version that release declares, and each
  watched file's sha256. It means *last seen*, not *last read*: the lines cited in this file and
  in `docs/` were read at the versions they name, and a version in the baseline says nothing about
  anyone having read it. Only `python .github/scripts/upstream_files.py baseline` writes it.
- **Where a change is reported.** In the run's summary, with a diff of each changed file, cut to a
  bounded size with the command that prints all of it. On `main`, a change on a released line
  (`latest` or `release-1.6`) also files one issue for that line. It is never commented on, and
  the first run that finds the line matching the baseline again closes it. A change on `beta` is
  information about a release to come: it is in the summary and files nothing. A change never
  turns the run red. The job fails only when it cannot compare a released line or the baseline
  (the registry cannot be read, an answer is not what it must be, or the baseline does not match
  the watch list), and that files an issue of its own. A job cancelled before it finished, most
  likely by its time limit, files the same issue, so a watch that hangs is not quiet. A `beta`
  that cannot be compared is information like the rest of `beta`: a warning and a line in the
  summary, while the released lines are still compared.
- **What a maintainer does.** Read the diff, write down under a "Between X and Y" heading below
  anything this library depends on that moved, and record the new baseline, in one pull request:
  [CONTRIBUTING.md](CONTRIBUTING.md#when-better-auth-changes-a-file-this-library-reads) has the
  steps.

### Between 1.7.1 and 1.7.6

The gating lane pinned 1.7.1 when this was written. Across the gap to 1.7.6, three things a
deployment of this library depends on or runs into, each read out of the published packages' `dist/`
at the version cited. A file cited at 1.7.5 with no 1.7.6 line beside it is byte-identical at 1.7.6
(compared by sha256).

- **The wire format did not move.** The session and user field definitions are byte-identical at
  1.7.1, 1.7.5 and 1.7.6 (`@better-auth/core` `dist/db/schema/session.mjs`, `user.mjs`,
  `shared.mjs`), and so are the admin plugin's (`better-auth` `dist/plugins/admin/schema.mjs`). The
  Redis document is still the raw token as key and `JSON.stringify({ session, user })` as value
  (`better-auth@1.7.1` `dist/db/internal-adapter.mjs:303-306`, `better-auth@1.7.5` `:302-305`).
  Cookie signing lives in the peer package `better-call`, which all three versions pin exactly to
  `1.4.0` (`package.json:470` in each), and every cookie-mode leg ran green against 1.7.5 and 1.7.6
  (run 36109363408).
- **Schema validation is on by default from 1.7.3**, in every environment, unless
  `advanced.database.validateSchema` is `false` (`@better-auth/core@1.7.5` and `@1.7.6`
  `dist/db/schema-check.mjs:4-9`; the option at `dist/types/init-options.d.mts:391-400`; neither
  exists at 1.7.1). Drift is not a boot failure: the check at init only logs (`better-auth@1.7.5`
  `dist/auth/base.mjs:15-18`), but every HTTP request awaits it (`dist/api/index.mjs:169-170`), so
  does every `auth.api.*` call (`dist/api/to-auth-endpoints.mjs:41-42`). At 1.7.6 the check those
  three read is the one the adapter registered with runtime validation on (`better-auth@1.7.6`
  `dist/context/create-context.mjs:231`; `@better-auth/core@1.7.6`
  `dist/db/schema-check.mjs:37-40`), and the Kysely adapter turns that on exactly when validation is
  enabled (`@better-auth/kysely-adapter@1.7.6` `dist/index.mjs:714`), so the default behaves as at
  1.7.5. A mismatch is kept and rethrown without asking the database again
  (`@better-auth/core@1.7.5` `dist/db/schema-check.mjs:60-77`, `@1.7.6` `:71-90`) until Better
  Auth's own migrator clears it (`better-auth@1.7.5` `dist/db/get-migration.mjs:668`, the only call
  site in either package). So the server starts, logs one error and fails every auth request, and a
  schema repaired by another tool is not seen until that process restarts. A database migrated
  under 1.7.1 meets this on upgrade: it keeps `account.issuer`, required and uniquely indexed
  (`@better-auth/core@1.7.1` `dist/db/get-tables.mjs:200-209`, created `NOT NULL` by
  `better-auth@1.7.1` `dist/db/get-migration.mjs:607` and `:635`), which 1.7.3, 1.7.5 and 1.7.6 no
  longer define; a required column Better Auth never writes is a finding like a missing one
  (`@better-auth/core@1.7.5` `dist/db/schema-diff.mjs:47-53`), the Kysely adapter's check returns
  every finding on every dialect (`@better-auth/kysely-adapter@1.7.5` `dist/index.mjs:250-261`,
  registered at `:712`; `@1.7.6` `:251-263`, registered at `:714`) and any finding throws
  (`schema-check.mjs:70` at 1.7.5, `:81` at 1.7.6), so every auth request fails until you follow the
  [1.7 upgrade guide](https://www.better-auth.com/docs/guides/1-7-upgrade-guide) — the link the
  error message itself gives for this column, to follow before removing it
  (`dist/db/schema-diff.mjs:81`). At 1.7.6, SQLite is read by its own path, and only the way the
  columns are read changes: the dialect's own introspector reads the tables, or, if that throws,
  `PRAGMA table_info` reads each table Better Auth expects, and the findings are returned unfiltered
  like every other dialect's (`@better-auth/kysely-adapter@1.7.6` `dist/index.mjs:253`,
  `dist/sqlite-introspector-DSCAP82F.mjs:53-60`). A deployment that owns its migrations
  ([Who owns the database schema](docs/better-auth-server.md#who-owns-the-database-schema)) runs its drift check before the deploy, not after it.
  From 1.7.6 upstream ships one: `auth check schema` exits 0 when the schema passes, 1 on a
  mismatch and 2 when it cannot validate (`auth@1.7.6` `dist/index.mjs:1308-1325`; the command at
  `:1331-1332`), and it works with runtime validation off, because the Kysely adapter registers its
  check either way and the CLI reads it separately (`better-auth@1.7.6`
  `dist/context/create-context.mjs:232`; `auth@1.7.6` `dist/index.mjs:1307`).
- **The rate limiter's client identity did not move.** `dist/api/rate-limiter/index.mjs` is
  byte-identical at 1.7.1, 1.7.3, 1.7.5 and 1.7.6. `x-forwarded-for` is still the one header read by
  default (`@better-auth/core@1.7.1` `dist/utils/ip.mjs:194`, `@1.7.5` `:196`); a single-value
  header is trusted with no configuration, and a multi-hop chain needs
  `advanced.ipAddress.trustedProxies` (`@1.7.5` `:180-190`). A request with no usable address still
  keys on the shared `no-trusted-ip` bucket (`rate-limiter/index.mjs:233`, `:245`), and the warning
  about it fires once per process, on the first such request while the limiter is on, never at boot
  (`:241-244`, `:290`).
  [The shared rate-limit bucket](docs/mode-c-remote.md#the-shared-rate-limit-bucket) holds at 1.7.5 and 1.7.6 as written: its `create-context.mjs` lines
  sit where they do at 1.7.5 (`better-auth@1.7.6` `dist/context/create-context.mjs:172-174`).

### Between 1.7.6 and 1.7.28

What moved that this library reads or depends on:

- **Secondary storage gained a revocation key at 1.7.16.** "Revoke all sessions" and an admin ban
  now also write `revoked-sessions-before-<userId>`, a time in milliseconds, and Better Auth
  refuses every session created before it. The key is absent from
  `packages/better-auth/src/db/internal-adapter.ts` at the tag `v1.7.15` and present at `v1.7.16`;
  the maintainers' advisory is GHSA-fvxx-76fc-893x. `RedisSessionStore` reads that key from
  release 0.7.0 of this library, and was run live against 1.7.27 and 1.7.28
  (`tests/e2e/test_redis_watermark_live.py`). For an admin ban,
  `tests/e2e/test_redis_revoke_ban_live.py` puts back a session key the ban deleted and requires
  `RedisSessionStore` and Better Auth's own `get-session` to give the same answer: a refusal
  where the running server wrote the key, an acceptance where it wrote none. Both tests read
  whether the key is there; neither names a version, so a Better Auth that stopped writing the
  key would pass them as an older one does.
- **Cookie signing kept its behaviour.** The peer package `better-call` moved from `1.4.0` to
  `1.4.6`, and every cookie-mode leg ran green against 1.7.28 (run 45535204980).

### Between 1.7.30 and 1.7.31

Two watched files changed, and nothing this library depends on moved. The lines are those of
`better-auth@1.7.31`; `better-call` is still `1.4.6`.

- **`dist/cookies/index.mjs`: the session cookie is built as before.** The block that gives the
  cookie its name, `__Secure-` prefix, `Domain`, `SameSite` and other attributes is unchanged
  (`:24-42`), one line lower than at 1.7.30. Three things were added. `setSessionCookie` (`:182`) and
  `setCookieCache` (`:79`) now return without writing a cookie when the session is marked as built
  without a session-store row, which a plugin does for a session it authenticates on every request;
  nothing in `better-auth` itself marks one, and the harness loads no plugin that does (not read for
  other packages). The compact `session_data` cookie is now checked by `verifyCompactCookieCache`
  (`:130-142`, used at `:173` and `:349`), which also refuses a value whose JSON does not
  re-serialise to the text that was signed. This library never parses that cookie: it only notices
  its name and warns once (`cookie_verifier.py`, `_observe_session_data`). `deleteSessionCookie`
  (`:257`), which clears the cookie of a session that is not found, is unchanged; the boot probe
  reads the name of that cookie in a `set-cookie` and no value (`remote_probe.py`).
- **`dist/db/get-migration.mjs`: only array-typed fields moved.** The migrator's column check for a
  `string[]` or `number[]` field now compares the column's type with the dialect's `json` list
  (`:327`) instead of looking for "json" in its name; the MSSQL list gained `json` (`:89-93`). A
  field whose type is a list of literals now gets the dialect's `string` column type, not `text`
  (`:551`). The harness and the documents define no such field. What the documents cite is
  unchanged: a required field's column is `NOT NULL` (`:618`, `:647`) and a migration that ran clears
  the kept schema mismatch (`:673`), each four lines lower than at 1.7.30.
- **Outside the watched files the `jwt` plugin moved; what this library reads of it did not.** The
  plugin now gives a stored RSA key that carries no algorithm `RS256`, or `PS256` when that is the
  configured one; before, such a key got the configured algorithm whatever it was, `EdDSA` by
  default. A new RSA key pair is now generated with a 3072-bit modulus unless the configuration
  names another. This library takes each key's algorithm from the published key set, uses a key
  only when the verifier's `algorithms` lists that algorithm, and accepts an RSA key of 2048 bits
  or more (`jwks.py`), so a deployment that verified before verifies as before. The live JWT tests
  run against the plugin's default, `EdDSA`.

### Between 1.7.31 and 1.7.32

Three watched files changed. The keys, stored documents and answers this library reads have the form
they had. One thing a user could meet differs: with Redis, a session can be gone up to a second before
it expires, as the second point says. The lines are those of `better-auth@1.7.32`; `better-call` is
still `1.4.6`.

- **`dist/api/rate-limiter/index.mjs`: the warning that no client address was found now comes after
  the custom rules** (`:276-279`, after `:258-275`). A request on a path whose rule is `false` returns
  before it (`:273`) and no longer logs it; the first request with no client address on a path the
  limiter still counts does, once per process. So on a server set up with
  [Fix 1 for the shared bucket](docs/mode-c-remote.md#the-shared-rate-limit-bucket)
  (`"/get-session": false`), the `get-session` calls Mode C makes no longer log it. The key
  (`:244`), the window and the `429` did not change. This library does not read the warning.
- **`dist/db/internal-adapter.mjs`: a cached session whose time is up is deleted, where it was
  written back.** After a user is updated (`:693`, `:706`), Better Auth rewrites that user's cached
  sessions. One with no whole second left (`:15-18`) now has its key deleted (`:74-77`); 1.7.31
  wrote it back with a time to live of 0. `CookieVerifier` over `RedisSessionStore` refuses such a
  session under either: a deleted key is a miss, refused as `SessionRevoked`
  (`cookie_verifier.py`), and a key written back past its `expiresAt` is returned by the store and
  refused on that date as `SessionExpired` (`refusal_clock.py`). A session with less than a second
  left is deleted too, so it can now be refused up to a second before it expires.
- **`dist/api/index.mjs`: what is logged about plugins' endpoints changed, not what is served.** A
  later plugin's endpoint still replaces an earlier one of the same key (`:38-57`, `:116`). There is
  a new warning when the replacement has another method or path (`:43-47`, `:61`), and the
  path-conflict error now looks only at the endpoint served for each key, leaves out server-only ones
  and names only the plugins in conflict (`:58-113`). This library reads neither message. What the
  documents cite this file for, that every HTTP request awaits the schema check, is unchanged
  (`:195-196`).

## Backend lines

The live job runs once per backend line: a Postgres major and a Redis major.minor, because Redis
minors add features. Each leg runs the whole live suite, all nine servers, and the
required check `e2e conformance + combined coverage` passes only when every leg passed.

| Line | Postgres | Redis | Compose files | Job | When |
|---|---|---|---|---|---|
| `postgres-18-redis-8.10` (default) | 18 | 8.10 | `harness/docker-compose.yml` | `e2e (postgres-18-redis-8.10)`, gating | every pull request, and every push to `main` |
| `postgres-17-redis-7.4` | 17 | 7.4 | `harness/docker-compose.yml` + `harness/backends/postgres-17-redis-7.4/docker-compose.yml` | `e2e (postgres-17-redis-7.4)`, gating | every pull request, and every push to `main` |
| `newest` | newest major, no older than 18 | newest minor, no older than 8.10 | `harness/docker-compose.yml` + `harness/backends/newest/docker-compose.yml` | `e2e (newest)`, gating | every pull request, and every push to `main` |

Each file pins its images by tag and digest; the exact versions are in the files. Dependabot
brings patches and new digests to the default and held lines, and never a new Postgres major or
Redis minor. It brings those to `newest`, where the leg must pass before the pull request merges.
Before any test, each leg asks the running Postgres and Redis for their versions and fails unless
they match its compose files and its line. `tests/test_backend_lines.py` fails if a line loses its
file, its leg or its Dependabot block, and this table is held to the files the same way.

The canary runs on the default line, `postgres-18-redis-8.10`. The first canary run on this line
was 46366887889 of 2026-11-30; canary runs before it used Postgres 17.5 and Redis 7.4.

### MySQL

| Server | Drivers | Compose file | Job | When |
|---|---|---|---|---|
| MySQL 8.4 | `asyncmy` for `SqlAlchemySessionStore`, `PyMySQL` for `SyncStoreAdapter` | `harness/mysql/docker-compose.yml` | `e2e (mysql-8.4, advisory)` | every pull request, and every push to `main` |

The job runs the tests marked `mysql`, on the tables Better Auth's own migration makes, with text
ids and with serial ones. It is advisory: a failure there does not block a merge. The exact server
is pinned in the compose file, and the exact drivers in `uv.lock`.

Other MySQL versions, MariaDB and other MySQL drivers are not tested.

## Python

| Python | Lane |
|---|---|
| 3.10 | unit (Linux), and the declared-floors lane below |
| 3.11 | unit (Linux) |
| 3.12 | unit (Linux) |
| 3.13 | unit (Linux, macOS, Windows), and pyright strict |
| 3.14 | unit (Linux) |
| 3.15 pre-release | unit, advisory only — a failure here never blocks a merge |

`requires-python` is `>=3.10`.

## Dependency floors

Declared in `pyproject.toml` and *installed* by two lanes — `unit (declared floors, py3.10)`
and `e2e (declared floors, postgres-18-redis-8.10)` resolve every direct dependency to its
declared minimum, because every other lane installs the lockfile and would never exercise a
floor. The second runs the live tests on the default backend line only; the other two backend
lines run them on the lockfile's versions.

| Requirement | Floor |
|---|---|
| `fastapi` | `>=0.133` |
| `starlette` | `>=1.3.1` |
| `pydantic` | `>=2.7` |
| `pyjwt[crypto]` | `>=2.15.0` (a deeply nested token is a `DecodeError`; see SECURITY.md) |
| `anyio` | `>=4.15` (a free slot goes to the next request in line, and no more calls run at once than the limit) |
| `exceptiongroup` (Python 3.10 only) | `>=1.2` |
| `httpx` (extra `[httpx]`) | `>=0.27` |
| `httpx2` (extra `[httpx2]`) | `>=2.3.0` (checks certificates against the operating system's store; see SECURITY.md) |
| `truststore` (extra `[httpx2]`) | `>=0.10.5` (connections opened at once cannot leave certificate verification off) |
| `sqlalchemy[asyncio]` (extra `[sqlalchemy]`) | `>=2.0.38` (a cancelled lookup leaves neither its statement nor its connection on the server) |
| `redis` (extra `[redis]`) | `>=5.0.1` |

The two store extras are what `SqlAlchemySessionStore` / `SyncStoreAdapter` and
`RedisSessionStore` need; neither is imported unless one of those is constructed, so an install
with neither still imports the package and every published name. `sqlalchemy` needs a driver of
its own — `asyncpg` and `psycopg` are what the conformance lane and the docs use. `redis`'s floor
is `5.0.1` rather than `5.0` because `aclose()` arrived there, and the deprecated `close()` it
replaced emits a warning this project treats as an error.

A database driver is deliberately *not* a floor of ours: which one a deployment uses is its own
decision, and pinning one here would be this library choosing it.

`anyio`'s floor moved from `>=4` to `>=4.1` with the stores. `SyncStoreAdapter` is the first thing
here to call `anyio.to_thread.run_sync`, and anyio 4.0's Trio backend passes a `cancellable=`
argument Trio removed in 0.23 — so on Trio it raises `TypeError` rather than running the query.
The floor-resolution lane is what found it.

It moved from `>=4.1` to `>=4.5` with `httpx2`'s floor. `httpx2` 2.3.0 to 2.6.0 use a lock option that
anyio 4.5.0 added, and do not require that release on a plain install, so with an older anyio every
request on asyncio failed. Measured on `httpx2` 2.3.0, 2.4.0, 2.5.0 and 2.6.0 with anyio 4.4.0, and
on 2.3.0 and 2.6.0 with 4.5.0. From 2.7.0 `httpx2` asks for a later anyio itself.

It moved from `>=4.5` to `>=4.15` for the limiter `SyncStoreAdapter` and `RemoteVerifier` queue on.
On asyncio, two things could go wrong in it:

- In 4.9 and older, a waiting request whose deadline ended just as a slot came back took the wake-up
  with it. The slot was free, nobody was told, and every later request queued behind the others
  until its own deadline.
- In 4.14.1 and older, a request that asked for a slot just as a waiting one was given it got the
  same slot, so more calls than `max_concurrency` or `concurrency` could run: up to twice as many
  when every slot came back in one turn of the event loop.

Measured on 4.5.0, 4.10.0, 4.14.1 and 4.15.0. `tests/test_limiter_queue.py` holds both. The test
group's `trio` floor moved from `>=0.27` to `>=0.32` with it, which anyio 4.15's own `trio` extra
asks for: its pytest plugin fails on 0.27.

`httpx2`'s floor moved from `>=2.0` to `>=2.3.0`, the first release that checks certificates
through `truststore`, against the operating system's store. 2.2.0 uses the `certifi` bundle, and
writes the file `SSLKEYLOGFILE` names even with `trust_env=False`. Measured on 2.2.0 and 2.3.0.

`truststore` is a floor of its own because `httpx2` asks only for `>=0.10`. Before 0.10.5, several
connections opened at once can leave certificate verification switched off, on Windows and macOS
(GHSA-pmqj-r2x2-vx88).

`sqlalchemy`'s floor moved from `>=2.0` to `>=2.0.38` with the lookup limit, for two reasons. Each
was measured against a live Postgres.

- When a lookup is cancelled, 2.0.24 and later close its connection in order, which is when the
  driver asks the server to cancel the statement. Earlier releases cut the socket at once, and
  Postgres keeps running a statement nobody is waiting for. Measured on 2.0.23 and 2.0.24.
- When the server has stopped answering, the store stops waiting for that close after 5 seconds.
  Before 2.0.38 this cut the driver's own close short, and `asyncpg` 0.30.0 and 0.31.0 then left
  the socket open: once the server answered again, it kept one connection of the store until the
  application restarted. 2.0.38 and later let the driver's close finish. Measured on 2.0.37 and
  2.0.38.

`asyncpg` 0.32.0 closes a connection to a silent server by itself after about 2 seconds (measured
with SQLAlchemy 2.0.24 and 2.1.9). See
[When the database does not answer](docs/stores.md#when-the-database-does-not-answer).

## What a release of this library may change

- **Mode B (JWT / JWKS)** — semver-style. Within a major version, configuration that verified a
  token keeps verifying it, and no release narrows what is accepted except to close a security
  hole, which is a patch release with an advisory.
- **Mode A (cookie + shared session store)** reads Better Auth's *internal* formats: the signed
  cookie's HMAC construction and the session store's own layout. It is **tested against
  better-auth 1.7.29**, the version the conformance lane pinned when this was written, which canary
  run 46204074780 ran green on **2026-11-28** as `latest`. An upstream change to either the cookie
  signing or the store layout may force a change here inside a minor release. That coupling is
  stated rather than hidden: Mode C (remote `get-session`) is the path with less of it, because it
  asks the server instead of reading its internals. The stores read
  four internal shapes: the `session` and `user` tables' column names, the secondary-storage key
  (the raw session token, with no namespace), the JSON that key holds (`{session, user}`), and,
  from better-auth 1.7.16, the key `revoked-sessions-before-<userId>` (a time in milliseconds,
  as digits). A server wired through `auth.lifespan` does not start if the store cannot read the
  tables, or either key; whether what it reads there still means the same is not checked at the
  start. The first three are asserted against a running better-auth in the conformance lane, in
  both of its topologies. The fourth is asserted, after "revoke all sessions" and after an admin
  ban, wherever the running server has written it: a session key put back there must be refused
  by Better Auth and by this library alike. Which servers can write it was read from each
  release's built `dist/db/internal-adapter.mjs` on 2026-12-02, not tested: the key's prefix
  `revoked-sessions-before-` is in that file at 1.7.28, 1.7.29 and 1.8.0-beta.12, and not in it at
  1.6.30, 1.6.35, 1.7.1, 1.7.5 and 1.7.6. So of the canary's nine legs on that day, the server
  could write it on 1.7.28, 1.7.29, `latest` (1.7.29) and `beta` (1.8.0-beta.12), as on the gating
  lane's 1.7.29, and could not on 1.6.30, 1.7.1, 1.7.5, 1.7.6 or `release-1.6` (1.6.35), the tags
  as they resolved then.
- **Mode C (remote get-session)** couples to *less*, and the honest word for it is "less", never
  "format-independent". It is **tested against better-auth 1.7.29**, which canary run 46204074780
  ran green on **2026-11-28** as `latest`, across all four harness postures. Its dependencies are
  exactly these four, and each is asserted in the conformance lane:
  1. **The 200-null contract** — `GET /api/auth/get-session` answers `200` with a body of literally
     `null` for a request that carries no valid session, rather than a `401`. The boot probe asserts
     it, and a server wired through `auth.lifespan` does not start if it does not hold.
  2. **The `{session, user}` body shape** of an authenticated answer, and `session.token` within it
     matching the token that was forwarded.
  3. **The `disableCookieCache` and `disableRefresh` query parameters**, which are what make the
     read authoritative and read-only. Both are pinned into the request and neither is configurable.
  4. **Only if you configure a secret**, the signed-cookie envelope — the same coupling Mode A has,
     bought deliberately to refuse forgeries locally. Without a secret Mode C reads no envelope, no
     store, no database and no shared secret at all.

  What it does *not* read: the session store, the store topology, the database schema, or Better
  Auth's ID format (the token's alphabet and length are operator-overridable upstream, so nothing
  here pins them). An upstream change to the cookie HMAC or the store layout does not reach Mode C
  unless you configured a secret; a change to the `get-session` contract does, and that is what the
  weekly canary exists to catch.

Security fixes are released for the latest version only while this project is pre-1.0; see
[SECURITY.md](SECURITY.md).
