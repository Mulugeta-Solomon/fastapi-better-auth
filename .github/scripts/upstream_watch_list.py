"""The built Better Auth files this library's behaviour was read from: which are hashed, which not.

Every `dist/` path the documents, `src/`, `tests/` and the harness notes cite is in one of the two
mappings below, with the reason; `tests/test_upstream_watch_list.py` fails on a citation that is
in neither, and on a line whose citation is gone. `upstream_files.py` hashes every watched file at
the version each swept dist-tag points at and compares it with `.github/upstream-baseline.json`.

`better-auth` is read at the tag's version. Every other watched package is read at the exact
version that `better-auth` release declares for it. `better-call` is never downloaded: only the
version `better-auth` declares for it is recorded, and a change of it is reported like a file's.

Standard library only: the canary runs this with the runner's python3.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

ROOT_PACKAGE: Final = "better-auth"
PINNED_PEER: Final = "better-call"
"""Signs the session cookie; its declared version is recorded, its files are not read."""

WATCHED: Final[Mapping[str, Mapping[str, str]]] = MappingProxyType(
    {
        "better-auth": MappingProxyType(
            {
                "dist/api/index.mjs": (
                    "every HTTP request awaits the schema check (docs/better-auth-server.md)"
                ),
                "dist/api/middlewares/origin-check.mjs": (
                    "the origin check that refuses a cookie-bearing POST without a trusted"
                    " Origin, which session.origin supplies (docs/sessions.md)"
                ),
                "dist/api/rate-limiter/index.mjs": (
                    "the rate limiter's key, its shared no-trusted-ip bucket and its rules, which"
                    " Mode C's 429 handling meets (docs/mode-c-remote.md)"
                ),
                "dist/api/routes/session.mjs": (
                    "get-session: the 200-null answer, the expiresAt check and the read-only"
                    " disableRefresh branch Mode C relies on (docs/mode-c-remote.md)"
                ),
                "dist/api/to-auth-endpoints.mjs": (
                    "every auth.api.* call awaits the schema check (docs/better-auth-server.md)"
                ),
                "dist/auth/base.mjs": (
                    "a failing schema check at init only logs (docs/better-auth-server.md)"
                ),
                "dist/context/create-context.mjs": (
                    "session lifetime and updateAge defaults, the rate limiter's defaults and"
                    " the registered schema check (docs/better-auth-server.md)"
                ),
                "dist/cookies/index.mjs": (
                    "the session cookie's name, __Secure- prefix, Domain and SameSite, which both"
                    " cookie modes read (docs/cross-origin.md)"
                ),
                "dist/db/get-migration.mjs": (
                    "the columns Better Auth's migrator creates, and where it clears a kept schema"
                    " mismatch (docs/user-models.md, COMPATIBILITY.md)"
                ),
                "dist/db/internal-adapter.mjs": (
                    "the secondary-storage keys RedisSessionStore reads: the raw token,"
                    " {session, user}, and revoked-sessions-before-<userId> (COMPATIBILITY.md)"
                ),
                "dist/db/schema.mjs": (
                    "sign-up's input check acts only on an explicit `required`"
                    " (docs/user-models.md)"
                ),
                "dist/plugins/admin/admin.mjs": (
                    "the admin plugin refuses a banned user when a session is created, not when"
                    " one is read (docs/choosing-a-mode.md)"
                ),
                "dist/plugins/admin/routes.mjs": (
                    "ban-user deletes the user's sessions (docs/choosing-a-mode.md)"
                ),
                "dist/plugins/admin/schema.mjs": (
                    "the four admin fields AdminUser parses (docs/user-models.md)"
                ),
                "dist/plugins/bearer/index.mjs": (
                    "how a bearer token becomes the session cookie, signed or not"
                    " (docs/better-auth-server.md)"
                ),
                "dist/plugins/organization/routes/crud-org.mjs": (
                    "activeOrganizationId is written by a route the client calls"
                    " (docs/authorization.md)"
                ),
                "dist/utils/constants.mjs": (
                    "Better Auth's default secret, which the library refuses as a placeholder"
                    " (tests/test_shared_secret.py)"
                ),
            }
        ),
        "@better-auth/core": MappingProxyType(
            {
                "dist/db/get-tables.mjs": (
                    "the tables and columns Better Auth defines, account.issuer included"
                    " (COMPATIBILITY.md)"
                ),
                "dist/db/schema-check.mjs": (
                    "runtime schema validation, on by default from 1.7.3; absent before"
                    " (docs/better-auth-server.md)"
                ),
                "dist/db/schema-diff.mjs": (
                    "what counts as schema drift, a required column never written included"
                    " (COMPATIBILITY.md)"
                ),
                "dist/db/schema/session.mjs": (
                    "the session fields the stores read (COMPATIBILITY.md)"
                ),
                "dist/db/schema/shared.mjs": (
                    "the fields the session and user definitions share (COMPATIBILITY.md)"
                ),
                "dist/db/schema/user.mjs": ("the user fields the stores read (COMPATIBILITY.md)"),
                "dist/db/type.d.mts": (
                    "a field's `required` default, and the secondary-storage interface the"
                    " harness's Redis adapter implements (docs/user-models.md)"
                ),
                "dist/env/env-impl.mjs": (
                    "NODE_ENV decides whether the rate limiter is on by default"
                    " (docs/mode-c-remote.md)"
                ),
                "dist/types/init-options.d.mts": (
                    "the crossSubDomainCookies and validateSchema options"
                    " (docs/cross-origin.md, docs/better-auth-server.md)"
                ),
                "dist/utils/ip.mjs": (
                    "the client address the rate limiter keys on (docs/mode-c-remote.md)"
                ),
            }
        ),
    }
)

EXCLUDED: Final[Mapping[str, Mapping[str, str]]] = MappingProxyType(
    {
        "auth": MappingProxyType(
            {
                "dist/index.mjs": (
                    "the CLI's bundled entry point: it changed in all 11 steps from 1.7.18 to"
                    " 1.7.29, so a watch on it would always fire"
                ),
            }
        ),
        "@better-auth/kysely-adapter": MappingProxyType(
            {
                "dist/index.mjs": (
                    "the adapter's bundled entry point: it changes on many releases, whatever"
                    " the schema check inside it does"
                ),
                "dist/sqlite-introspector-DSCAP82F.mjs": (
                    "its name carries a build hash, so the next build renames it and a watch"
                    " would only ever report it gone"
                ),
            }
        ),
        "better-call": MappingProxyType(
            {
                "dist/cookies.d.mts": (
                    "better-call is not downloaded; the exact version better-auth declares for"
                    " it is recorded instead"
                ),
            }
        ),
    }
)
