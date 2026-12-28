# Mode B: JWT verified against the key set

After reading this page you can verify Better Auth JWTs in FastAPI with `JwtVerifier`, configure
its key-set cache, and know what happens when the key set cannot be fetched.

Mode B reads an `Authorization: Bearer <JWT>` header and checks the token offline, against the
public keys your Better Auth server publishes. It makes no call to the auth server per request.
The price is that it cannot see a sign-out or a ban until the token expires (longer with Better
Auth's `cookieCache`). See [Choosing a mode](choosing-a-mode.md) for the comparison.

## Quickstart

**Upstream prerequisite:** the [JWT plugin](https://better-auth.com/docs/plugins/jwt) has to be
mounted on your Better Auth server (`plugins: [jwt()]`). It serves `/api/auth/jwks`, the key set
verified against, and `/api/auth/token`, where a signed-in client fetches its token; without it
there is nothing here to verify. Then, in FastAPI:

```python
from typing import Annotated

from fastapi import Depends, FastAPI

from fastapi_better_auth import BetterAuth, JwtVerifier, Session, User

auth = BetterAuth(verifiers=[JwtVerifier(base_url="https://auth.example.com")])
CurrentSession = Annotated[Session[User], Depends(auth.current_session())]

app = FastAPI()


@app.get("/me")
async def me(session: CurrentSession) -> User:
    return session.user
```

`base_url` is the whole of the trust configuration: canonicalized once, it is the required `iss`,
the required `aud`, and the origin the key set is fetched from — and nothing is derived from the
incoming request. The key set is always fetched from `{base_url}/api/auth/jwks`; unlike
`RemoteVerifier`, `JwtVerifier` has no `base_path`. If your deployment already sets
`BETTER_AUTH_URL` for the Node side, `BetterAuth.from_env()` reads exactly that one variable,
raises if missing, and builds the same:

```python
from fastapi_better_auth import BetterAuth

auth = BetterAuth.from_env()
```

`from_env()` builds Mode B only. Every other setting stays a constructor argument.

## Start-up

**Pass `lifespan=auth.lifespan`,** or call `await auth.startup()` in a lifespan of your own, on the
event loop that serves the requests. The verifier then fetches the key set before the first token
needs it. The quickstart leaves it out only so that this page runs without an auth server:

```text
app = FastAPI(lifespan=auth.lifespan)
```

- **A wrong answer stops the application** with a `ConfigurationError` that names the address and what
  was wrong: any status but `200` and those below, a redirect, an answer that is not JSON or no key
  set, or a set that holds keys and none this verifier can use. The last one is what you get when
  the server signs with another algorithm than `algorithms=` accepts, and the message names both.
- **An auth server that cannot answer now does not stop it:** no connection, a timeout, a `408`, `425`,
  `429` or any `5xx`, or an answer that is over the size cap or content-encoded, whose status is not
  known. This mode outlives the auth server. The application starts, one `WARNING` names the cause,
  and tokens are refused until a fetch succeeds. A proxy that answers a `404` or a page of its own
  while the server is down is a wrong answer, and does stop it.
- **A key set with no keys in it does not stop it either,** and is the same `WARNING`. Better Auth
  answers one when `rotationInterval` is set and every key is past its grace period; it makes the
  next key with the next token it signs.

It is one fetch, with the transport's own timeout, and it is cancelled after 30 seconds; a `Transport`
of your own that cannot be cancelled holds the start for longer. The next fetch starts no sooner than
ten seconds after the start of this one, also when this one succeeded. So a token signed with a key
that was made after it can be refused for up to ten seconds.

A wrong answer stops the whole application, also while another verifier of the same `BetterAuth` could
serve. A start that succeeds does not prove that a token will verify: `base_url` can be a server's
right address and still not its `baseURL`.

## Call the factory

**Call the factory** — `Depends(auth.current_session())`, with the parentheses. Passed bare it would
make the factory itself the dependency, a silent bypass of every route beneath a router, so every
`Depends` and `Security` planting of a bare factory is refused with a `ConfigurationError` while
the route is registered and the application never starts. The one exception is a bare factory
assigned into `app.dependency_overrides`, a plain dict this library has no hook into: there the
application does start, and the same refusal fires on the first request touching that dependency —
still verifying nothing, and still serving nobody. This holds in every mode.

`/docs` needs no wiring: the security scheme is derived from each verifier's own credential source,
so the Authorize button works out of the box. See [OpenAPI and `/docs`](openapi.md).

## Configuration

Every parameter is keyword-only. An unusable value is a `ConfigurationError` at construction.

| Name | Default | Meaning |
|---|---|---|
| `base_url` | required | The Better Auth server's origin, exactly as its own `baseURL` is set. `http` is accepted only for a loopback host, which the default client reaches directly and never through a proxy; see [Proxies and the environment](http-clients.md#proxies-and-the-environment). |
| `transport` | `None` | The HTTP client for the key set. `None` builds an `HttpxTransport` at construction, which needs the `[httpx]` extra. See [HTTP clients](http-clients.md). |
| `algorithms` | `("EdDSA",)` | The signature algorithms accepted. Each must be one of `EdDSA`, `ES256`, `ES512`, `PS256`, `RS256`. No symmetric (`HS*`) algorithm can be configured. |
| `leeway` | `0.0` | Seconds of clock skew allowed on `exp` and `nbf`. At most 60. |
| `max_token_lifetime` | `None` | The largest `exp - iat` a token may declare, in seconds. `None` means 900 plus `leeway`, which is upstream's own token lifetime. At most 86400. |
| `cache_ttl` | `300.0` | Seconds a fetched key set stays fresh. At least 60. |
| `max_stale` | `86400.0` | Seconds after the last successful fetch that the key set is still used while refetching fails. Never below `cache_ttl`, always finite. There is no value that switches it off. |

**`cache_ttl` above 86400 needs an explicit `max_stale`** at least as large. Without it,
construction fails, because the default `max_stale` would be below `cache_ttl`.

## When the key set cannot be fetched

The key set is fetched [at start-up](#start-up), or on the first token without that, and kept for
`cache_ttl` seconds. These rules decide what happens after that. All ages are measured on the monotonic clock.

- **Fresh key set.** A token whose `kid` is in the set is verified with no fetch.
- **Older than `cache_ttl`, and the set holds the token's `kid`.** One request refreshes the set.
  Other requests that arrive while it does are answered from the set on hand at once; they do not
  wait for the refresh.
- **Refresh fails.** The set on hand keeps verifying for at most `max_stale` seconds after its last
  successful fetch. One `WARNING` is logged per failed refresh: `jwks refresh failed for <uri>;
  serving the key set on hand (<cause>)`.
- **Older than `max_stale`.** The set is no longer used. Every token is refused as
  `AuthServiceUnavailable`, the uniform `401` (or the `503` under
  [the `503` opt-in](errors.md#answering-503-while-the-auth-service-is-down)), until a refresh
  succeeds. A key the auth server withdrew therefore stops verifying here within `max_stale`, even
  when this service cannot reach the key set.
- **No usable key set.** Until the first fetch succeeds, every token is refused in the same way. Here
  and past `max_stale`, one `WARNING` is logged per failed fetch: `jwks fetch failed for <uri>
  (<cause>) and no usable key set is on hand; every token is refused until a fetch succeeds`.
- **Unknown `kid`.** The request triggers a fetch and waits for it. Fetches never overlap, and one
  that succeeds or fails holds off the next until 10 seconds after it started, however many new
  `kid` values arrive; until then the token is refused without a fetch. A fetch whose own request
  was cancelled does not count: the next request may start another at once. A `kid` the fetched set
  does not hold is remembered as unknown for 60 seconds.
- **One key will not load.** It is skipped, with a `WARNING` naming its `kid` each time the set is
  fetched. The rest of the set is still used. A set in which no key loads is refused.

The key-set body is capped at 64 KiB and 32 keys. A key published with `use` other than `sig`, a
`key_ops` without `verify`, or an RSA key under 2048 bits is skipped and never used to verify.

## What Mode B refuses

Every refusal is a `SessionError`, so the response is the uniform `401` whatever went wrong. See
[Errors](errors.md). The one exception is opt-in: `AuthServiceUnavailable` can answer `503`, and
then a forged token with a well-formed header and an unknown key id can get it, because the key
set is asked before any signature is checked. See
[Answering 503](errors.md#answering-503-while-the-auth-service-is-down).

- An algorithm outside the allowlist, checked against the token header before any key is looked
  at.
- A token that declares a `crit` header. Better Auth emits none, and none is supported.
- A missing or unusable `kid`. Published keys are never tried one after another.
- A missing `exp`, `iat`, `iss`, `aud` or `sub`. PyJWT requires no claim by default; this library
  requires all five on every decode.
- An `exp`, `iat` or `nbf` that is not a usable number: a bool, a string, `Infinity`, `NaN`, or an
  integer too large for a float.
- A token whose lifetime (`exp - iat`) is above `max_token_lifetime`, however well it is signed.

**Any token from that key set that passes these checks is a session here.** The verifier checks the
issuer, the audience, the subject and the lifetime, not what a token was made for. If your auth
server signs other tokens with the same keys, with `auth.api.signJWT` or the OAuth provider plugin,
give them another `aud` than the one this verifier expects.

What Mode B cannot do is see a ban or a sign-out: a JWT is verified offline and stays valid until it
expires. With Better Auth's `session.cookieCache` on, the delay can be longer: after a sign-out
elsewhere, a browser that still holds the cached cookie can get new JWTs for as long as Better Auth
accepts that cookie. Leave `cookieCache` off if a sign-out has to stop new JWTs. Before Better Auth
1.7.22, an expired session could get one as well, so use 1.7.22 or newer. Keep token lifetimes
short, and use [Mode A](mode-a-cookie.md) or [Mode C](mode-c-remote.md) where revocation must be
prompt.
