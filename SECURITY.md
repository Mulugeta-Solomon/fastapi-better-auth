# Security Policy

## Reporting a vulnerability

Please report vulnerabilities **privately** via GitHub's *Report a vulnerability* button
(Security tab of this repository). Do not open public issues for security problems.

- Acknowledgement target: within 72 hours.
- Coordinated disclosure: we will agree on a timeline with you; default is disclosure after a fix
  is released, or 90 days, whichever comes first.

## Supported versions

Pre-1.0: only the **latest released version** receives fixes.

## Better Auth compatibility floor

This library bridges to a Better Auth (TypeScript) server you operate. Run **Better Auth 1.4.9 or
newer**: earlier versions are affected by CVE-2026-67337 (the Better Auth maintainers' advisory is
GHSA-xg6x-h9c9-2m83), a 2FA bypass via the `session_data` cookie cache. The sources disagree
on the fixed version: the CVE record says versions before 1.4.9 are affected, and the
maintainers' advisory names 1.4.6 as the first fixed version. 1.4.9 is fixed by both accounts.
This library never reads that cookie, and `CookieVerifier` warns once if it sees one, but it cannot
patch the server side — keeping your Better Auth server current is part of your deployment's security
posture. The versions each release is verified against are listed in
[COMPATIBILITY.md](COMPATIBILITY.md).

## Dependency floors

The declared lower bounds are security floors, not merely API floors. In particular `PyJWT` is
required at **2.15.0 or newer**: 2.15.0 reports a token nested too deeply to parse as a
`DecodeError` rather than a raw `RecursionError`, and it includes the 2.14.0 security fixes to
`jwt.decode` and the CVE-2026-32597 fix from 2.12.0 (unknown `crit` header extensions were
accepted). Independently of the installed version, this library refuses any token that declares
a `crit` header at all, because Better Auth never emits one and no extension is supported here.

## What this library trusts, and what it does not

- **Your configuration.** `base_url`, the shared secret, the session store and the CSRF
  allowlist are trusted as given. Nothing is ever read from the incoming request to decide who
  the auth server is (no `Host`, no `X-Forwarded-*`, no `request.url`).
- **The process environment, through the HTTP client it builds.** When you do not inject a
  client, the default `httpx`/`httpx2` client honours the standard environment: the proxy variables
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) and `SSL_CERT_FILE`/`SSL_CERT_DIR`. Whoever
  can set those can route or re-trust the JWKS fetch and Mode C's `get-session` call — the same
  party who can set `BETTER_AUTH_URL`. If your process must not honour them, inject your own client:
  `JwtVerifier(..., transport=HttpxTransport(client=httpx.AsyncClient(trust_env=False)))`, and the
  same for `RemoteVerifier`. An injected client with TLS verification disabled is likewise your
  explicit choice; the library does not inspect it.
- **`SSLKEYLOGFILE`, which `trust_env=False` does not always stop.** The variable makes a TLS
  client write its session keys to the named file; with them, a recording of the connection can be
  read. Which switch stops the client reading it depends on the client: `trust_env=False` does on
  `httpx` 0.27 and on `httpx2`; on `httpx` 0.28 and 0.29, where Python's own `ssl` module reads it,
  only starting Python with `-E` or `-I` does. If the file must never be written, keep the variable
  out of the process's environment.
- **The certificates the client checks against.** `httpx` checks the auth server's certificate
  against the `certifi` bundle installed beside it. `httpx2` checks it against the certificates
  the operating system provides (the system store on Windows and macOS, the system's CA bundle
  elsewhere), so a certificate authority added there is trusted too. `trust_env=False` stops
  `SSL_CERT_FILE` and `SSL_CERT_DIR` replacing that choice and changes nothing else about it: pass
  a client built with your own `verify=` to choose.
- **On Windows and macOS, the system's proxy setting, through the same client.** When no proxy
  variable at all is set (any `*_PROXY`, `NO_PROXY` included), the default client takes its proxy
  from the operating system's own setting. Do not rely on that setting's list of exceptions: on
  Windows it is not applied. On Windows the setting is per user, so any program running as that
  user can change it. On other systems only the variables are read.
- **A loopback auth server is reached directly by the client the library builds; a client you
  inject keeps its own proxy.** `http` is accepted only for a loopback `base_url`, because that
  traffic is expected to stay on the machine. The default client therefore takes no proxy, from
  the variables or from the system's setting, when the host is `localhost`, in `127.0.0.0/8` or
  `::1`. Up to 0.8.1 it did, and on an `http` origin it sent the JWKS fetch and Mode C's
  `get-session` call, which carries the caller's session credential, to the proxy in clear text.
  An injected client keeps its own routing: if it takes a proxy, a loopback origin goes to that
  proxy too. A proxy the client took from the environment is skipped only for a host `NO_PROXY`
  names as the library dials it: your `base_url`'s host without a trailing dot, and `::1` for
  every way of writing the IPv6 loopback address (`localhost` does not cover `127.0.0.1`;
  `httpx` does not match a range such as `127.0.0.0/8`; and `[::1]` in brackets makes `httpx`
  refuse to build its client). A proxy you gave the client yourself (`proxy=`) is used whatever
  `NO_PROXY` says; such a client needs a route of its own for the loopback host, for example
  `mounts={"all://127.0.0.1": None}`. That proxy can read the credential, and it can answer in
  the auth server's place. An `https` origin is tunnelled: the proxy relays the encrypted
  connection, and the client still checks the server's certificate. An injected client built with
  `trust_env=False` takes a proxy from neither the variables nor the system setting.
- **An upstream `Set-Cookie` is never stored or replayed** (the client's cookie jar is disabled on
  construction, for owned and injected clients alike). It matters most in Mode C, whose transport
  talks to a server that sets session cookies: a jar that kept one would replay it on a later
  request and answer a cookie-less one as a logged-in user, so `RemoteVerifier`'s boot probe checks
  for exactly that — a session document coming back from a request that carried no cookie — and
  refuses to start if it finds it.

## Behaviours worth knowing before you deploy

- **Refusals are uniform on the wire.** Every rejected credential answers the same 401 body; the
  reason lives only on the exception's `.reason` and in your logs. An unreachable auth dependency
  is part of that 401 by default. A deployment that opts in to the `503`
  ([Errors](docs/errors.md#answering-503-while-the-auth-service-is-down)) tells any caller that the
  dependency is failing and that its credential passed the checks made before it was asked. Timing
  is not uniform by design: a cookie whose signature does not verify is refused before the session
  store is consulted, so the store is never a lever for unauthenticated traffic.
- **Match `secure_cookies` to what your server actually sets.** `CookieVerifier` reads exactly one
  cookie name: the `__Secure-`-prefixed one when `secure_cookies=True` (the default, and Better
  Auth's own production default), or the plain name when `False` — set `False` for a dev/HTTP
  deployment on the plain name. It never reads both at once: accepting the plain and the prefixed
  name together let a sibling subdomain plant the *other* name and be authenticated as itself, a
  cross-name session fixation. Prefer `secure_prefix="__Host-"` where you can harden Better Auth to
  emit `__Host-` cookies — `__Host-` is the only prefix a sibling subdomain cannot set; `__Secure-`
  does not stop one.
- **A planted same-name cookie can sign a signed-out victim in as the attacker, and CSRF does not
  stop it.** CSRF is required in cookie mode: `OriginCheck` and `SignedDoubleSubmit` check every
  unsafe method and WebSocket handshake on a request that reaches a cookie verifier — a route that
  depends on a session dependency, carrying that verifier's cookie
  ([docs/csrf.md](docs/csrf.md#where-the-csrf-check-runs)). A route that changes state on a `GET`, or one no verifier runs for, is outside that
  check. And the check does not help against this attack. A sibling that plants the attacker's own
  signed session under the name this side reads makes a signed-out victim's browser present it, so
  the victim's writes through your real front end arrive from an allowed `Origin`, verify, and land
  in the attacker's account, where the attacker can read them: login CSRF. The signature is no
  defence, because the cookie is a genuine one replayed (RFC 6265bis §8.6). Nor is
  `SignedDoubleSubmit`: its token is bound to whichever session the request carries
  (`SignedDoubleSubmit.token_for`), so a front end that mints it from a session-gated route mints
  it for the planted session. The same holds for a signed-in victim whose own cookie is
  `Domain`-scoped, as `crossSubDomainCookies` makes it, because a sibling server's `Set-Cookie`
  with the same name, domain, host-only flag and path replaces that cookie outright (RFC 6265bis
  §5.7 step 23); both cookies are `Domain`-scoped, so the flag matches too.
  What bounds it is the cookie's name: a `__Host-` cookie is host-only (RFC 6265bis §4.1.3.2, §5.7
  step 21), so a sibling cannot set one for this API's host. Under `secure_prefix="__Host-"` a
  planted `__Secure-` cookie is not the one read: a signed-out victim's request is anonymous, and a
  signed-in victim's own cookie is the only one that counts.
- **Duplicate session cookies are refused, not resolved.** A planted cookie that arrives *beside*
  the victim's own — a host-only cookie, which a sibling's `Domain`-scoped one cannot replace —
  puts the name on the request twice, and the request is refused. The victim is locked out of this
  API until that cookie is gone: a denial of service rather than a login as someone else. Better
  Auth uses the `__Secure-` prefix, which does not prevent this; only a `__Host-` cookie would, and
  that is an upstream choice.
- **A wrong shared secret that is well *shaped* stays invisible until a request fails.**
  `SharedSecret` refuses what it can see is unusable — empty, whitespace-edged, a known placeholder,
  under 32 characters, a short repetition — but it cannot tell whether a validly shaped value is the
  one your Better Auth server actually signs with. Mode C can at startup, with
  `refuse_unsigned_bearer=True`: see [docs/shared-secret.md](docs/shared-secret.md). Otherwise a
  mismatch is a constant-time comparison miss on every request, answered as the same uniform 401 a
  forgery gets and, by default, not logged at all. Close it at boot: log `secret.fingerprint` from
  your `lifespan`, and print the identical construction from the Node side's own startup —
  `"tok_fp=" + createHash("sha256").update(secret, "utf8").digest("hex").slice(0, 8)`. Two different
  strings in two boot logs is the whole check, and the fingerprint — eight hex characters of a
  SHA-256 — is the only form of the secret that may be written down anywhere.
  [docs/shared-secret.md](docs/shared-secret.md) carries the two-sided recipe.
- **Bans are enforced locally and fail closed.** A stored `banned` value that is not `true`,
  `false` or absent is treated as banned; a store that hands the verifier a malformed record is a
  refusal, never an exception.
- **Bans take effect immediately in the cookie modes, not in JWT mode.** `CookieVerifier` reads the
  session store on every request and `RemoteVerifier` asks the Better Auth server on every request
  that misses its local pre-filter, so a ban — or a sign-out — is enforced the instant that source
  reflects it. `JwtVerifier` has no store and verifies a bearer token offline against the JWKS, so
  it cannot see a ban (exactly as upstream's own `get-session` cannot): a banned user keeps access
  through a still-valid JWT until it expires. If you compose the two modes, a bearer token is a
  window of continued access after a ban. Keep `max_token_lifetime` — and your upstream token
  lifetime — short, and do not rely on Mode B alone for prompt revocation.
- **On `secondaryStorage`, ban through the admin route, not through the database.** Better Auth's
  `get-session` never reads `banned` at all; every mode here enforces bans from the user record it
  is handed. When Better Auth runs with `secondaryStorage`, that record is the session document
  written to Redis at sign-in, so a ban written straight into the database is invisible to Mode A
  and Mode C alike — the document still says `banned: false` and stays that way until the session
  ends. The admin plugin's own ban route deletes the user's sessions; that is the path to use. A
  session key the delete misses still says `banned: false`. Better Auth 1.7.16 and later also
  write a revocation time on a ban, and refuse a session created before it; `RedisSessionStore`
  reads the same key and refuses it too. On an earlier Better Auth nothing refuses such a session,
  so run 1.7.16 or later with `secondaryStorage` (the Better Auth maintainers' advisory is
  GHSA-fvxx-76fc-893x). On a SQL topology the record is read live and a database-direct ban is
  caught. Verified live against better-auth 1.7.1 in both topologies for Mode C
  (`tests/e2e/test_remote_live.py`). Mode A with `RedisSessionStore` is driven through the same
  database-direct ban in `tests/e2e/test_redis_revoke_ban_live.py`, and that test shows the limit,
  not a protection: the session document in Redis is unchanged and still says the user is not
  banned, so Mode A goes on accepting the session, as Better Auth does. Mode A refuses a document
  whose user does say `banned: true`, and after the admin route's ban both Mode A and Better Auth
  refuse the session.
- **Mode C forwards one cookie and nothing else.** The outbound request is built at construction —
  a fixed URI, and exactly two headers, `cookie` and `accept`. The inbound `Authorization`, `Origin`,
  `Host` and `X-Forwarded-*` headers are never forwarded, and this is not tidiness: the `bearer`
  plugin's hook overwrites the outgoing session cookie with whatever `Authorization` it sees, so a
  bridge that forwarded it would let a client turn any victim's cookie into a `200 null` (a targeted
  denial of service) or authenticate a raw token this side never extracted, never CSRF-checked and
  never pre-filtered. An auth server that cannot be reached is a refusal, never a pass: the uniform
  `401` by default, or a `503` under
  [the `503` opt-in](docs/errors.md#answering-503-while-the-auth-service-is-down). The cookie
  value itself is forwarded only if every byte is an RFC 6265 cookie-octet, so a client cannot put
  CR, LF, a comma or any other byte of its choosing into the outbound header; anything else is
  refused like a malformed cookie, with no upstream call.
- **Mode B stops trusting a key set it cannot refresh.** When refreshing the JWKS fails,
  `JwtVerifier` keeps using the keys it has for at most `max_stale` seconds (one day by default)
  after the last successful fetch, then refuses every token until a refresh succeeds. A key the
  auth server withdrew therefore stops verifying here within that bound. There is no setting that
  removes the bound.
- **A store lookup sends the session token to the database, and the database may write it down.**
  The token is the lookup's key. On Postgres, asyncpg and psycopg (3) send it apart from the
  statement's text, so `pg_stat_activity` and the log line of a failed statement show `$1` in its
  place. psycopg2 writes it into the text: there the token shows in `pg_stat_activity` while a
  lookup runs, and in the server's log for every lookup that fails. On any driver, a server set
  to log statements logs the token with them, unless `log_parameter_max_length` is `0`. A failed
  statement's log entry carries it too where `log_parameter_max_length_on_error` is not `0`, its
  default. With psycopg2 neither setting keeps it out. Prefer psycopg (3) to psycopg2 with
  `SyncStoreAdapter`, and guard those logs
  as you guard the `session` table. Other databases and drivers are not tested. See
  [Stores](docs/stores.md#a-statement-timeout).
- **Traceback hygiene.** Every frame of the dispatcher, the built-in verifiers, the shipped CSRF
  policies, the shipped session stores and the shipped HTTP adapters that holds a raw credential
  drops it before a refusal propagates, whether the request presented the credential or an
  answer from upstream names it, in its body or in a `set-cookie` header; the content type and
  the content encoding upstream sends are labels a refusal may report, not credentials. While an
  exception that escaped a verifier is being logged, the ones on its traceback have dropped it as
  well, the built-in `extract` frames included. So in these frames an error reporter that
  captures the frame locals of a refusal, and a log handler that reads those of the logged
  traceback, find no credential except inside the request. The user a stored or upstream answer
  describes (an email, a name) is personal data rather than a credential, and the built-in
  verifiers and the shipped session stores drop it the same way: the user record, its payload
  and a bearer token's decoded claims are gone from their frames before a refusal or an
  unexpected error leaves them, and from `SqlAlchemySessionStore`'s and `SyncStoreAdapter`'s
  frames when a lookup is cancelled, the moment its database call completes included; the sync
  adapter's worker thread gives its answer to the waiting caller directly, so the thread
  runner's frames on that cancellation hold none of it. What stays is the user's id and
  the ban: whether and until when the user is banned and, when an unexpected error leaves a
  shipped store's parser, the `banned` and `banExpires` values as they were stored, readable or
  not. A `MemoryError` that leaves one of the library's entry points (the dispatcher and the
  authorization gates, `startup()`, the built-in verifiers' `extract` and `verify`,
  `RemoteVerifier.prepare()` and `probe()`, the shipped CSRF policies' `check` and `token_for`,
  `CsrfFacts.from_connection`, the shipped stores' lookups and `connect()`, the shipped HTTP
  adapters' `get` and `post`, and `parse_user`) is raised from that entry point with nothing
  beneath it on its traceback and with no error from beneath it linked to it, and that frame
  holds no credential, row or user apart from the request; where the library logs one instead,
  raised alone or as the only error in an exception group, the record has no stack and no linked
  error. Where the library already answers a memory failure with a refusal (a failed store lookup
  or upstream exchange, for example), it still does. Eight things are outside this. The request
  carries the credential, and every frame that was handed it still holds it, the framework's and
  this library's alike, on a traceback and on the call stack; the library cannot scrub it. While that exception is being logged, a dispatcher frame further up
  the stack still holds the credential, so a handler that walks the live call stack, rather than
  the logged traceback, finds it there. A third-party library that this one hands the credential
  to (the JWT library, the database library, the Redis client, the HTTP client) holds it in its
  own frames while it runs, and so does the validation library with a user's payload when your
  user model's own validator raises. Depending on the library, those frames come with the traceback
  that is logged when it raises
  something this library does not expect, with the cancellation when a request is cancelled
  while it runs, and with its own errors when your code calls a session store directly. The same is
  true of the answer such a library reads back. A request cancelled while the HTTP client waits for
  the end of the auth server's answer, or closes it, leaves that answer, with the user and the
  session in it, in the client's own frames. A reply that the Redis client had received when its
  request was cancelled can stay in that connection's buffer, inside the client, until the
  connection is opened again; it is not given to another lookup. The
  verified session is not scrubbed anywhere: your routes, rules and membership lookups receive
  it, the frames that pass it to them hold it, and in cookie mode its `raw` mapping carries the
  stored row, token included; its `repr` and `str` show the keys and no value, as do a stored
  record's `payload`'s, but every value is readable by key. A database call whose caller was
  cancelled runs on until the driver has wound it down, and until it has ended the store keeps
  it, with its parameters and, at the very end, its result: it is not among the locals of the
  cancelled lookup's frames, but code that walks from those frames into the store object reaches
  it. An exception put into a running thread from outside (by a signal handler that raises, or
  through `PyThreadState_SetAsyncExc`) can interrupt a function before it reaches its own clean-up.
  The frame it interrupted can then still hold what the function was handed, on an error that leaves
  this library and, before Python 3.13, on one that it logs. And if you write
  your own `Verifier`, `SessionStore`, `CsrfPolicy` or `Transport`, the frames you own are yours
  to scrub the same way — the library cannot reach into them; and a `Transport` that answers
  outside its declared types (a list in place of the headers, say) can make the library raise an
  error that itself holds that answer, and the logged record then carries it. Last, a
  `StoredSession`, `StoredUser` or `TransportResponse` that your own store or transport builds
  raises from its constructor when a value is wrong or memory runs out. That error's traceback
  holds the constructor's frames, which hold every value you passed: the token, the row, the user,
  the upstream answer. An error linked to it as its `__cause__` or `__context__` has a traceback of
  its own that can lead to the same frames. Where the library builds a `StoredSession` or a
  `StoredUser` itself, it clears the traceback and cuts both links before the error leaves; where
  you build any of the three, do the same before the error leaves your code or reaches a reporter
  that captures frame locals: catch it and, outside the `except`, call
  `BaseException.with_traceback(error, None)`,
  `BaseException.__dict__["__cause__"].__set__(error, None)`,
  `BaseException.__dict__["__context__"].__set__(error, None)` and
  `BaseException.__dict__["__suppress_context__"].__set__(error, False)` (an assignment to any of
  these goes through the error's own class, which can refuse or ignore it; the last call sets back
  a flag that cutting the cause sets), and raise the same object again.

## Deployment hazards this library cannot fix

Two properties of a Better Auth deployment are decided on the server, and no configuration on this
side changes either of them. They are stated here rather than in a footnote because both are easy to
carry into production without noticing.

- **A raw session token is a bearer credential in the `bearer` plugin's default posture.**
  `requireSignature` defaults to `false`, and while it is false, a raw unsigned session token
  presented as `Authorization: Bearer <token>` is signed by the server with its own secret and
  installed as the session cookie — it authenticates. A session token in a log line, a database
  dump, a backup or an error report is therefore a credential, and every place your system writes
  one down inherits the blast radius of the session it names. **The fix is upstream and is one
  line: `bearer({ requireSignature: true })`.** This library cannot fix it. What it does do is
  notice: alongside its boot probe, `RemoteVerifier` sends one request carrying a manufactured
  random token and reads nothing but the names of the cookies that come back — the permissive
  posture sets one that the bare request did not, the strict posture does not — and logs a single
  warning naming the fix. By default that is all it does: it never refuses, never reads a cookie's
  value, and never replays a real credential; a verifier that refused to start over a server-side
  option *by default* would be this library overruling an operator, and a runtime probe that
  replayed a live token to test the posture would be this library forging a request on a user's
  behalf. A deployment that wants the
  refusal can ask for it: `RemoteVerifier(refuse_unsigned_bearer=True)` turns that same check into a
  rung of the boot probe, so `prepare()` raises `ConfigurationError` naming
  `bearer({ requireSignature: true })` and the application does not start — still reading only the
  cookies' names, never a value, and never replaying a real credential. The flag needs `secret=`
  or `secrets=`: the probe also sends a cookie it signs itself, for a session that does not exist, and
  refuses a server that does not set that cookie again in its answer, because there it could not have
  seen a permissive posture either. The limit: anything on the way that treats a request with
  `Authorization` differently from one with a cookie hides the posture.
  [Configuring the Better Auth server](docs/better-auth-server.md#requiresignature-a-raw-session-token-is-a-bearer-credential)
  says what each refusal means.
- **Mode C's verification traffic shares one upstream rate-limit bucket.** Better Auth keys its
  limiter on `` `${ip}|${path}` ``, reads only `x-forwarded-for` by default, and falls back to the
  shared sentinel `no-trusted-ip` when it can derive no address — which is exactly what a
  server-to-server call produces. So every user of your FastAPI service shares one bucket for
  `/get-session`: about **100 requests per 10 seconds for the whole deployment**, and the limiter is
  on by default precisely where it matters (`rateLimit.enabled` defaults to `NODE_ENV ===
  "production"`). This library's negative cache, optional local pre-filter, concurrency limiter and
  `429` backoff latch all reduce how often the bucket is reached and **none of them raises it**; a
  library that could raise it would be a library that could disable your rate limiting. The fix is
  upstream configuration — exempt or raise the rule for `/get-session` (exempting removes the limit
  for every caller of that route, browsers included, not only this bridge), or run Mode A or Mode B,
  which make no upstream call per request. Configure `RemoteVerifier`'s `secret=` as well: without
  it, every well-formed cookie is forwarded, and a client that sends a new forged value on each
  request spends one call of that shared bucket per request; with it, only correctly signed
  cookies are forwarded. [docs/mode-c-remote.md](docs/mode-c-remote.md#the-shared-rate-limit-bucket)
  carries the exact config and the source citations. Note also that upstream answers a refusal with `X-Retry-After`, not `Retry-After`;
  a monitor watching for the standard header will not see these.

## Maintainer inactivity policy

If the maintainer is unresponsive to a reported vulnerability for 90 days, this project should be
considered unmaintained: a banner will be added to the README (by the maintainer returning, or via
PR by any credible reporter referencing this policy), and users should migrate.
