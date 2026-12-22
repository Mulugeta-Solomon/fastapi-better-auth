# HTTP clients

After reading this page you can choose the HTTP client that Mode B and Mode C use to reach your
Better Auth server, and control its proxy, TLS and timeout settings.

Python 3.10+. The distribution is `fastapi-better-auth-bridge` — the shorter spelling collides with
an unrelated package under PyPI's name-similarity rules — and the import is `fastapi_better_auth`.
The two modes that talk to your Better Auth server — `JwtVerifier` for the key set, `RemoteVerifier`
for `get-session` — do it through a pluggable `Transport`: pick the adapter for the client your
project already has, or install neither extra and pass your own `Transport`. Mode A never calls
the Better Auth server and needs no HTTP client.

| Extra | Installs | Adapter |
|---|---|---|
| `[httpx]` | `httpx>=0.27` | `HttpxTransport`, used by default when you pass no `transport=` |
| `[httpx2]` | `httpx2>=2.3.0` and `truststore>=0.10.5` | `Httpx2Transport` |

A verifier built without `transport=` builds an `HttpxTransport` at construction. Without the
`[httpx]` extra that is a `ConfigurationError`, so the application does not start, rather than
failing on its first request. With only `[httpx2]` installed, pass `transport=Httpx2Transport()`.

## Adapter parameters

`HttpxTransport` and `Httpx2Transport` take the same keyword-only parameters.

| Name | Default | Meaning |
|---|---|---|
| `timeout` | `5.0` | Seconds for the whole exchange, not per phase. |
| `client` | `None` | A client you built. `None` builds one. |

The adapter overrules two things on any client, including one you pass in: it never follows a
redirect, and its cookie jar is shut and emptied. A client you lend to an adapter therefore stops
carrying cookies for its other callers too, so give it a client used only for this. Everything else
about your client is left as you built it: proxies, TLS verification, the connection pool, and its
own per-phase timeouts. The whole-exchange `timeout` deadline still applies.

## Proxies and the environment

The default client honours the process environment the way `httpx` does: the proxy variables
(`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) and `SSL_CERT_FILE`/`SSL_CERT_DIR`. On
Windows and macOS, when no proxy variable at all is set, it also takes the proxy from the operating
system's own setting; do not rely on that setting's list of exceptions. That is usually what a
deployment behind an egress proxy or a private CA wants; if it is not, pass your own
`HttpxTransport(client=httpx.AsyncClient(trust_env=False))`. Either way the client never follows a
redirect and never keeps a cookie.

`trust_env=False` does not cover everything. `httpx2` checks certificates against the ones the
operating system provides, where `httpx` uses the `certifi` bundle, and on `httpx` 0.28 and 0.29
Python itself honours `SSLKEYLOGFILE`. [SECURITY.md](../SECURITY.md) spells out both.

A loopback `base_url` is the exception. The client the adapter builds reaches `localhost`, any
address in `127.0.0.0/8` and `[::1]` directly, and takes no proxy for them from the variables or
from the system's setting, so that host needs no `NO_PROXY` entry. Up to 0.8.1 a proxy applied to
it too, and an `http` call reached the proxy in clear text. The rest of the environment still
applies to a loopback origin as to any other.

A client you pass in keeps its own routing, so a proxy it uses is used for a loopback `base_url`
too, and the key-set fetch and the `get-session` call then go to that proxy in clear text. A
proxy on another machine sends them to its own loopback address, where they fail or reach
whatever listens there; a proxy on the same machine relays them and can read them. How to keep
them direct depends on where the client got its proxy:

- **From the environment.** Name the host in `NO_PROXY` as the library dials it: the host of
  `base_url` without a trailing dot, and `::1` for every way of writing the IPv6 loopback
  address. `localhost` does not cover `127.0.0.1`, and `httpx` does not match a range such as
  `127.0.0.0/8`. Do not write `[::1]`: `httpx` refuses to build its client when `NO_PROXY` holds
  it.
- **From you (`proxy=`).** `NO_PROXY` is not read at all. Give the client a route of its own for
  the host, for example `mounts={"all://127.0.0.1": None}`.
