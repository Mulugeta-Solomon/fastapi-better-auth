"""The instrument the log-hygiene suites share: the enumeration, the manifest, and the capture.

Nothing this package logs, and nothing a consumer can log *from* it, carries a credential. The
rule the whole library is written to (D-018, D-087): a token, a signature, a secret or an
attacker-chosen `kid` reaches an operator only as a truncated fingerprint or a sanitized
label. Individual suites assert it for the `reason` each refusal builds. The three
`test_log_hygiene_*.py` suites assert it for the artefact those reasons actually end up in - a
`logging.LogRecord`, rendered the way a handler renders it, traceback included:

* `test_log_hygiene_manifest.py` proves this instrument, and that the manifest is honest;
* `test_log_hygiene_sites.py` drives every log site the library has, one scenario per entry;
* `test_log_hygiene_consumer.py` drives the channel a consumer logs a refusal through.

**Why the enumeration exists.** Two confirmed members of a set are not the set. `log_sites()`
is collected from `src/` by walking the AST, and `COVERED_BY` names the test that drives each
one; the two are asserted equal, so a future work package that adds a log site fails until it
is exercised rather than escaping silently. Each scenario then asserts *its own* template
appeared among the records, which is what keeps the manifest from being a declaration nobody
checks. The names in `COVERED_BY` resolve in `test_log_hygiene_sites.py`, and that file pins it.

**The collector reads the call, never the receiver's name** (D-104). An earlier cut matched the
receiver against log-shaped words, so `audit = logging.getLogger(...)`, `_L`, and `self._sink`
were all invisible - the enumeration was blind to precisely the site nobody anticipated, which
is the only kind it exists to catch. Every call of a logging method is collected whatever its
receiver is called; over-collection fails loud and gets classified on purpose, and two
structural pins keep that cheap to read: `getLogger` may only be bound to a module-level
`logger`, and a log message must be a literal `%`-style template (which is also the
log-injection-safe form - `logging` renders the arguments, so nothing a client chose can become
the template).

**The limit, stated because it is real.** `core._contained` logs the traceback of an
exception that escaped somebody else's verifier. If that verifier put the raw credential into
its own exception message, the traceback carries it - and that is the verifier author's leak,
not this library's. `test_a_verifier_that_leaks_into_its_own_exception_is_not_contained_by_us`
(in `test_log_hygiene_sites.py`) pins exactly where the boundary sits, so nobody mistakes these
suites for a promise they cannot keep.

A plain module rather than a test file - the peer of `tests/refusal_frames.py` and
`tests/stores.py` - so the three suites read one enumeration and one manifest rather than copies
that could drift apart.
"""

from __future__ import annotations

import ast
import contextlib
import logging
import pathlib
import sys
from collections.abc import Generator, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

from fastapi_better_auth import Session, User
from tests.tokens import ed25519_signer, key_set

UserModelT = TypeVar("UserModelT", bound=User)

SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
LIBRARY_LOGGER = "fastapi_better_auth"
CONSUMER_LOGGER = "some.application"

LEVELS = frozenset({"critical", "debug", "error", "exception", "info", "log", "warn", "warning"})
LOGGER_BINDING = "logger"
NON_LITERAL = "<non-literal>"
"""What `_template` returns for a message that is not a string literal - and never a real one."""
MIN_NEEDLE = 8
"""A needle shorter than this matches by accident, not by leak."""

SIGNER = ed25519_signer("wp6-1")
KEY_SET = key_set(SIGNER)
WRONG_KEY = ed25519_signer("wp6-1")
"""A different key published under the *same* kid - the substituted-key-set shape."""

ORIGIN = "https://auth.example.com"
HOSTILE_KID = 'evil-kid-9f3ab21c"\n2026-01-01 CRITICAL forged log line'
HOSTILE_NAMES = {
    "a newline": "Broken\n2026-01-01 CRITICAL forged log line",
    "an escape": "Broken\x1b[31m",
    "thousands of characters": "x" * 5000,
}
"""Names a class can be made with, none of which belongs in a log line."""
LEAKY_SECRET = "Zt7Qv1oXbK4mPr9wCyHnLdEuAsJf2Ng6"
STORE_TOKEN = "wBNhqX3M2CKkT7bmDTmeEMA1S1qCcWnn"
STORED_USER_ID = "cIrUeXmXVG5Kg0Pzt4rCozIxLv3oeOMG"
UNREADABLE = (
    f'{{"session": {{"token": "{STORE_TOKEN}", "userId": "{STORED_USER_ID}",'
    f' "expiresAt": "soon"}}, "user": {{"id": "{STORED_USER_ID}"}}}}'
)
"""A stored value whose expiry will not parse, so the whole record is refused - and both the key
it sat under and the ids inside it are candidates to leak into the line that refuses it."""
FORMATTER = logging.Formatter("%(name)s %(levelname)s %(message)s")


# ---------------------------------------------------------------- the enumeration


@dataclass(frozen=True)
class LogSite:
    """One `logger.<level>(...)` call in `src/`, keyed by nothing that moves with an edit.

    Deliberately not keyed on a line number: every edit above a site would rewrite the
    manifest, and a manifest people rewrite by reflex stops being read.
    """

    module: str
    level: str
    template: str


def _template(call: ast.Call) -> str:
    """The literal `%`-style template, or `NON_LITERAL` for anything the enumeration cannot key.

    A message built at the call site - an f-string, a pre-assembled variable - is unclassifiable
    here *and* is the shape that carries interpolated values into a log line in the first place.
    It is not silently tolerated: it becomes a sentinel that fails its own test (B4).
    """
    first = call.args[0] if call.args else None
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return NON_LITERAL


def collect_log_sites(tree: ast.Module, module: str) -> frozenset[LogSite]:
    """Every call of a logging method, whatever its receiver is called.

    Receiver spelling is *not* consulted (B3). A previous cut matched the receiver against
    log-shaped words, which meant `audit = logging.getLogger(...); audit.warning(...)` - or
    `_L`, or `self._sink` - was invisible to the enumeration whose entire job is to notice a
    new log site. Over-collection is the correct failure mode here: a non-logger `.warning(...)`
    landing in `src/` fails this suite loudly and gets classified on purpose.
    """
    return frozenset(
        LogSite(module=module, level=node.func.attr, template=_template(node))
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in LEVELS
    )


def _is_get_logger(func: ast.expr) -> bool:
    return (isinstance(func, ast.Attribute) and func.attr == "getLogger") or (
        isinstance(func, ast.Name) and func.id == "getLogger"
    )


def logger_binding_violations(tree: ast.Module, module: str) -> tuple[str, ...]:
    """Every `getLogger` call that is not bound to a module-level name `logger`.

    The convention is what makes B3's over-collection cheap to read: one logger per module,
    one name, bound where `grep` finds it. An inline `logging.getLogger("x").warning(...)`,
    a binding inside a function, and an alias all fail here.
    """
    bound = {
        id(statement.value): target.id
        for statement in tree.body
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call)
        if _is_get_logger(statement.value.func)
        for target in statement.targets
        if isinstance(target, ast.Name)
    }
    return tuple(
        f"{module}:{call.lineno} binds getLogger to {bound.get(id(call), '<nothing>')!r};"
        f" this package binds it once per module to a module-level `{LOGGER_BINDING}`"
        for call in ast.walk(tree)
        if isinstance(call, ast.Call) and _is_get_logger(call.func)
        if bound.get(id(call)) != LOGGER_BINDING
    )


def src_files() -> Iterator[pathlib.Path]:
    return (p for p in SRC.rglob("*.py") if "__pycache__" not in p.parts)


def parsed_src() -> Iterator[tuple[str, ast.Module]]:
    for path in src_files():
        yield path.stem, ast.parse(path.read_text(encoding="utf-8"))


def log_sites() -> frozenset[LogSite]:
    return frozenset(
        site for module, tree in parsed_src() for site in collect_log_sites(tree, module)
    )


COVERED_BY: Mapping[LogSite, str] = {
    LogSite(
        module="core",
        level="exception",
        template="%s.%s raised",
    ): "test_a_contained_verifier_escape_logs_no_credential",
    LogSite(
        module="core",
        level="error",
        template="%s.%s raised",
    ): "test_a_verifier_s_memory_failure_logs_no_credential_and_no_stack",
    LogSite(
        module="authz",
        level="exception",
        template="the %s raised",
    ): "test_an_escaped_authorization_callback_logs_no_credential",
    LogSite(
        module="authz",
        level="error",
        template="the %s raised",
    ): "test_a_rule_s_memory_failure_logs_no_credential_and_no_stack",
    LogSite(
        module="authz",
        level="error",
        template="the %s refused with %s, but %s; answered as the uniform refusal",
    ): "test_a_refusal_the_gate_will_not_honour_logs_no_header_no_detail_and_no_credential",
    LogSite(
        module="jwks",
        level="warning",
        template="jwks refresh failed for %s; serving the key set on hand (%s)",
    ): "test_a_jwks_refresh_failure_logs_no_attacker_chosen_kid",
    LogSite(
        module="jwks",
        level="warning",
        template=(
            "jwks fetch failed for %s (%s) and no usable key set is on hand; every token"
            " is refused until a fetch succeeds"
        ),
    ): "test_a_key_set_that_was_never_fetched_logs_no_token_and_no_kid",
    LogSite(
        module="remote_outage",
        level="warning",
        template=(
            "get-session at %s could not be used: %s. Every request that meets this is"
            " refused as AuthServiceUnavailable. The same cause is logged again only after"
            " a call has completed, and no more than once in %d seconds."
        ),
    ): "test_an_unusable_answer_warning_carries_no_credential",
    LogSite(
        module="remote_outage",
        level="warning",
        template=(
            "get-session at %s could not be used in more than %d distinct ways. Further"
            " causes are not logged until a call has completed and %d seconds have passed."
        ),
    ): "test_the_further_causes_notice_carries_no_credential",
    LogSite(
        module="jwks",
        level="warning",
        template="jwks key %s is not usable for signature verification (%s); it is skipped",
    ): "test_a_skipped_jwks_key_logs_neither_its_kid_nor_its_material",
    LogSite(
        module="diagnostics",
        level="warning",
        template="stored %s is unusable (%s); answering a miss [%s]",
    ): "test_a_malformed_stored_session_logs_no_token",
    LogSite(
        module="diagnostics",
        level="warning",
        template=(
            "table %s is missing better-auth columns this store reads: %s;"
            " the fields they feed will be absent from every record"
        ),
    ): "test_a_schema_drift_warning_carries_only_operator_owned_names",
    LogSite(
        module="diagnostics",
        level="warning",
        template=(
            "session store lookup could not complete (%s, SQLSTATE %s); every lookup failing"
            " this way answers AuthServiceUnavailable, and this line is not repeated for it until"
            " a lookup completes [%s]"
        ),
    ): "test_a_store_lookup_failure_warning_carries_no_token",
    LogSite(
        module="diagnostics",
        level="warning",
        template=(
            "session store lookups are failing in more than %d distinct ways since the last lookup"
            " that completed; further kinds are not reported until a lookup completes"
        ),
    ): "test_the_suppressed_kinds_notice_carries_no_token",
    LogSite(
        module="cookie_verifier",
        level="warning",
        template=(
            "a %s cookie was observed; the session-data cookie cache is out of scope in this"
            " version (CVE-2026-67337, a 2FA bypass through exactly that cache) and is never parsed"
        ),
    ): "test_a_session_data_observation_logs_no_cookie_value",
    LogSite(
        module="remote_backoff",
        level="warning",
        template="get-session is rate-limited upstream (429); backing off %ss before the next call",
    ): "test_a_backoff_latch_warning_carries_no_credential",
    LogSite(
        module="parsing",
        level="warning",
        template=(
            "%s declares required fields the upstream payload did not carry: %s. Every request"
            " carrying this payload shape is refused as a 401. If these are Better Auth"
            " additionalFields, the names shown are the wire keys this model expects - check them"
            " against the ones your Better Auth server actually sends."
        ),
    ): "test_a_missing_field_advisory_carries_no_payload_value",
    LogSite(
        module="remote_probe",
        level="warning",
        template=(
            "get-session accepted a manufactured bearer token and set a session cookie, so the"
            " bearer plugin is at its default requireSignature: false. A raw session token is then"
            " a bearer credential, so a token in a log, dump or backup is a credential leak. The"
            " one-line fix upstream is bearer({ requireSignature: true }). Advisory only: Mode C"
            " forwards a cookie, never a bearer."
        ),
    ): "test_the_advisory_require_signature_warning_carries_no_credential",
    LogSite(
        module="remote_probe",
        level="warning",
        template=(
            "RemoteVerifier(refuse_unsigned_bearer=True) passed get-session at %s without a control:"
            " a server that accepts an unsigned bearer token looks the same where its set-cookie"
            " does not arrive, as behind a proxy that removes it or with the customSession plugin"
            " of Better Auth before 1.7.8. Give RemoteVerifier the server's secret= to have the"
            " probe tell them apart."
        ),
    ): "test_a_pass_that_nothing_controlled_names_the_address_and_no_cookie",
    LogSite(
        module="remote_probe",
        level="warning",
        template=(
            "get-session readiness probe answered %d (%s), so the upstream could not answer now;"
            " every request is refused as AuthServiceUnavailable until a probe passes, and the"
            " probe is retried on its own window. Not repeated for this verifier."
        ),
    ): "test_a_transient_probe_status_warning_carries_no_body_or_credential",
    LogSite(
        module="diagnostics",
        level="warning",
        template=(
            "CookieVerifier: the store's statement_timeout (%s seconds) is not below"
            " lookup_timeout (%s seconds), so the request deadline can refuse a slow lookup"
            " before the server's timeout ends its statement. Set statement_timeout below"
            " lookup_timeout, or raise lookup_timeout."
        ),
    ): "test_a_statement_bound_warning_carries_no_url_and_no_secret",
    LogSite(
        module="diagnostics",
        level="warning",
        template=(
            "a stored session's createdAt has no time zone and, read as UTC, lies more than"
            " %d minutes in the future. Expiry and bans are then wrong by the same amount. Run the"
            " Better Auth server with TZ=UTC and, on MySQL, use the same time_zone on both"
            " connections. Sessions stored before that change keep the old time. See"
            ' "Stored times" in docs/stores.md.'
        ),
    ): "test_a_stored_time_warning_carries_nothing_from_the_row",
    LogSite(
        module="diagnostics",
        level="warning",
        template=(
            "two columns of table %s may hold the same thing, %s and %s. This store reads the first"
            " and takes the second for a column of your own. If Better Auth writes the second,"
            " remove the first."
        ),
    ): "test_a_second_spelling_warning_carries_only_names",
}


SHARED_LOG_FUNCTIONS: Mapping[str, Mapping[str, str]] = {
    "report_once": {
        "sqlalchemy_store": "test_a_store_lookup_failure_warning_carries_no_token",
        "cookie_verifier": "test_a_contained_store_failure_warning_carries_no_token",
    },
    "lookup_failed": {
        "outage": "test_a_store_lookup_failure_warning_carries_no_token",
    },
    "lookup_kinds_suppressed": {
        "outage": "test_the_suppressed_kinds_notice_carries_no_token",
    },
    "failed": {
        "remote_probe": "test_an_unanswered_probe_warning_carries_no_credential",
        "remote_response": "test_an_unusable_answer_warning_carries_no_credential",
        "remote_verifier": "test_an_unanswered_call_warning_carries_no_credential",
    },
}
"""The report path's functions, each calling module, and the scenario that drives it.

`COVERED_BY` keys a *site*, and one site can be reached from two places that hand it different
material - R47's line takes a store's error in one and a verifier-contained one in the other - so
each caller is enumerated from `src/` by AST and driven by a scenario of its own (R47a). Both go
through `outage.report_once`, and the two log functions behind it are pinned to that one caller,
so nothing can reach either line around the best-effort guard (D-410).

`failed` is `UpstreamOutage`'s: a call without an answer, an answer that is no use, and the readiness
probe each hand it a cause of their own.
"""


def _called_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def callers_of(
    function: str, trees: Iterable[tuple[str, ast.Module]] | None = None
) -> frozenset[str]:
    """Every module in `src/` (or in `trees`) that calls `function`, however it was imported."""
    return frozenset(
        module
        for module, tree in (parsed_src() if trees is None else trees)
        if _calls(tree, _names_for(tree, function))
    )


def _names_for(tree: ast.Module, function: str) -> frozenset[str]:
    """Every local name bound to `function`: itself, an `import ... as` alias, and a rebinding.

    A module alias needs nothing here - `d.lookup_failed(...)` is an attribute call on the
    function's own name. Rebindings are followed to a fixed point, so `a = warn; b = a` counts.
    """
    names = {function} | {
        alias.asname
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.name == function and alias.asname
    }
    while True:
        rebound = {
            target.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Name)
            and node.value.id in names
            for target in node.targets
            if isinstance(target, ast.Name)
        }
        if rebound <= names:
            return frozenset(names)
        names |= rebound


def _calls(tree: ast.Module, names: frozenset[str]) -> bool:
    return any(
        isinstance(node, ast.Call) and _called_name(node.func) in names for node in ast.walk(tree)
    )


# ---------------------------------------------------------------- capture and assertion


class _Collector(logging.Handler):
    def __init__(self, into: list[logging.LogRecord]) -> None:
        super().__init__(logging.DEBUG)
        self._into = into

    def emit(self, record: logging.LogRecord) -> None:
        self._into.append(record)


class _BrokenFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        raise RuntimeError("a deployment's log filter is broken")


@contextlib.contextmanager
def broken_log_filter() -> Generator[None, None, None]:
    """A filter on this library's logger that raises: `Logger.handle` does not contain it, so it
    is the one way a report can raise out of `logger.warning` itself."""
    library = logging.getLogger(LIBRARY_LOGGER)
    broken = _BrokenFilter()
    library.addFilter(broken)
    try:
        yield
    finally:
        library.removeFilter(broken)


class _BrokenHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        raise RuntimeError("a deployment's log handler is broken")


@contextlib.contextmanager
def broken_log_handler() -> Generator[None, None, None]:
    """A handler on this library's logger whose `emit` raises, with nothing of its own to
    contain it: the raise leaves through `logger.warning` too."""
    library = logging.getLogger(LIBRARY_LOGGER)
    broken = _BrokenHandler()
    library.addHandler(broken)
    try:
        yield
    finally:
        library.removeHandler(broken)


class _InterruptingHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        raise KeyboardInterrupt


@contextlib.contextmanager
def interrupted_log() -> Generator[None, None, None]:
    """`Ctrl-C` while a line is written. It is no `Exception`, so no guard around a report contains
    it, and it leaves with every frame below the log call on its traceback."""
    library = logging.getLogger(LIBRARY_LOGGER)
    interrupting = _InterruptingHandler()
    library.addHandler(interrupting)
    try:
        yield
    finally:
        library.removeHandler(interrupting)


class _InFlightHandler(logging.Handler):
    def __init__(self, into: list[BaseException | None]) -> None:
        super().__init__()
        self._into = into

    def emit(self, record: logging.LogRecord) -> None:
        self._into.append(sys.exc_info()[1])


@contextlib.contextmanager
def errors_in_flight() -> Generator[list[BaseException | None], None, None]:
    """What `sys.exc_info()` gives a handler for each line, which some formatters add to it."""
    library = logging.getLogger(LIBRARY_LOGGER)
    seen: list[BaseException | None] = []
    handler = _InFlightHandler(seen)
    library.addHandler(handler)
    try:
        yield seen
    finally:
        library.removeHandler(handler)


@contextlib.contextmanager
def capturing() -> Generator[list[logging.LogRecord], None, None]:
    """Every record on the root logger at DEBUG - this library's and a consumer's alike.

    Each suite wraps this in its own `records` fixture: a fixture imported from here would read
    as an unused import, so the behaviour has one home and the fixture sits beside its tests.
    """
    collected: list[logging.LogRecord] = []
    handler = _Collector(collected)
    root = logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield collected
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


def rendered(records: list[logging.LogRecord]) -> str:
    """What a handler would actually write out: the message, the args, and the traceback."""
    return "\n".join(f"{FORMATTER.format(record)} {record.args!r}" for record in records)


def needles(*credentials: str) -> tuple[str, ...]:
    """A credential and each of its segments - a signature alone is enough to be a leak."""
    parts = [piece for value in credentials for piece in (value, *value.split("."))]
    return tuple(dict.fromkeys(part for part in parts if len(part) >= MIN_NEEDLE))


def assert_no_leak(records: list[logging.LogRecord], *credentials: str) -> None:
    assert records, "nothing was logged; this scenario proves nothing"
    written = rendered(records)
    for needle in needles(*credentials):
        assert needle not in written, f"a credential substring reached a log record: {needle[:12]}…"


def assert_template_fired(records: list[logging.LogRecord], site: LogSite) -> None:
    fired = [r for r in records if r.name == LIBRARY_LOGGER and r.msg == site.template]
    assert fired, f"the scenario never reached {site.module}.logger.{site.level}"
    assert fired[0].levelname.lower() in {site.level, "error"}


def consumer() -> logging.Logger:
    return logging.getLogger(CONSUMER_LOGGER)


def manifest_site(head: str, *, level: str | None = None) -> LogSite:
    """The manifest entry whose template starts with `head`, and exactly one of them.

    Selected on the template rather than on the module: `jwks` emits two lines now, and
    `next(s for s in COVERED_BY if s.module == ...)` would have picked whichever one the set
    happened to yield first - a scenario silently asserting about the other line's template.
    `level` tells apart two calls that share a template: `logger.exception` inside a handler,
    and `logger.error` with `exc_info=` given for a memory failure.
    """
    found = [
        site
        for site in COVERED_BY
        if site.template.startswith(head) and level in (None, site.level)
    ]
    assert len(found) == 1, f"{head!r} names {len(found)} log sites, not one"
    return found[0]


# ---------------------------------------------------------------- the verifier doubles


class QuietlyRaisingVerifier:
    """Escapes with an exception that does *not* name the credential - so what reaches the
    log is only what this library put there."""

    credential_source = "header:x-quiet"

    def extract(self, connection: Any) -> str | None:
        return connection.headers.get("x-quiet")

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        raise RuntimeError("upstream client blew up")


class OutOfMemoryVerifier(QuietlyRaisingVerifier):
    """Escapes with a `MemoryError` raised in a frame that holds the credential."""

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        raise MemoryError


class LeakyVerifier(QuietlyRaisingVerifier):
    """Puts the credential into its own exception message - somebody else's bug, pinned here."""

    credential_source = "header:x-leaky"

    def extract(self, connection: Any) -> str | None:
        return connection.headers.get("x-leaky")

    async def verify(self, credential: str, user_model: type[UserModelT]) -> Session[UserModelT]:
        raise RuntimeError(f"blew up on {credential}")
