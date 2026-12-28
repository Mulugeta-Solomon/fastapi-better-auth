"""The dispatcher, and the two dependencies user code declares."""

from __future__ import annotations

import contextlib
import inspect
import logging
import os
import sys
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from typing import Any, NoReturn, TypeVar, cast

from fastapi import Depends
from starlette.requests import HTTPConnection

from .authz import Membership, membership_dependency, require_dependency
from .best_effort import best_effort
from .construction import validate_user_model, validated_verifiers
from .containment import caught_as, starved_leaf, unwrapped
from .errors import (
    AmbiguousCredentials,
    AuthServiceUnavailable,
    BetterAuthError,
    ConfigurationError,
    InvalidCredential,
    MissingCredential,
    SessionError,
)
from .frameless import frameless
from .models import Session, User
from .openapi import declaring, schemes_for
from .outages import Outage, OutageState
from .own_frames import empty_own_frames
from .unavailable import UNAUTHORIZED, UnavailablePolicy, unavailable_policy
from .verifiers import PreparedVerifier, Verifier

logger = logging.getLogger("fastapi_better_auth")

BASE_URL_ENV = "BETTER_AUTH_URL"

BARE_FACTORY = (
    "current_session / optional_session / require / require_membership was passed to Depends()"
    " without being called. Write Depends(auth.current_session()), Depends(auth.optional_session()),"
    " Depends(auth.require(...)) or Depends(auth.require_membership(...)) - with the parentheses."
    " Passed bare, the factory itself becomes the dependency: FastAPI calls it, discards the"
    " dependency it returns, and nothing verifies or authorizes the request. At router level that"
    " is a silent bypass of every route under the router, so it is refused rather than run: while"
    " the route is being registered, or on the first request touching it if the factory was"
    " assigned into app.dependency_overrides."
)

UserModelT = TypeVar("UserModelT", bound=User)
GrantT = TypeVar("GrantT")

Resolver = Callable[[HTTPConnection], Awaitable["Session[Any] | None"]]
Dependency = Callable[..., Awaitable[Any]]
Presented = list["tuple[Verifier, OutageState, Any]"]


class _NotADependency:
    """The type of the guard parameter on both factories, and never a dependency's type.

    FastAPI builds a pydantic field for every parameter of a dependency it does not recognize
    as one of its own, and it does so while the route is being registered. A factory passed to
    `Depends` *without* being called therefore reaches this hook at import time - the last
    moment before an application carrying a silent authentication bypass would have booted
    healthy. A normal call never touches pydantic, so nothing about the supported spelling
    changes.

    The one planting it cannot reach that early is `app.dependency_overrides`, a plain dict
    with no hook to refuse an assignment; FastAPI builds the dependant for an override on the
    first request that uses it, so the hook fires there instead, and the request fails closed
    (D-107).
    """

    @classmethod
    def __get_pydantic_core_schema__(cls, source: object, handler: object) -> NoReturn:
        raise ConfigurationError(BARE_FACTORY)

    def __repr__(self) -> str:
        return "<not a dependency>"


NOT_A_DEPENDENCY = _NotADependency()


class BetterAuth:
    """The bridge: verifiers composed into the dependencies your routes declare.

    One instance owns the modes an application accepts and the dependency callables it
    hands to FastAPI:

        auth = BetterAuth(verifiers=[JwtVerifier(base_url="https://auth.example.com")])

        Current = Annotated[Session[MyUser], Depends(auth.current_session(user_model=MyUser))]
        Maybe = Annotated[Session[MyUser] | None, Depends(auth.optional_session(user_model=MyUser))]

        @app.get("/me")
        async def me(session: Current) -> MyUser:
            return session.user

    **Which verifier answers is decided by which credential is present**, in the order the
    verifiers were declared, and the decision is made from extraction alone - before
    anything is verified:

    - *Exactly one credential.* That verifier verifies it, and its answer is final. If it
      refuses, the request is refused: falling through to the next verifier would let an
      attacker forge the weakest credential in the list and be re-checked by another mode.
    - *Two or more credentials.* `AmbiguousCredentials`, raised before any verification. A
      request that presents two identities has not said who it is, and choosing one for it
      would let the client choose which verifier answers.
    - *No credential.* `current_session` raises `MissingCredential`; `optional_session`
      returns `None`. That is the only case in which `optional_session` returns `None`.

    Everything that can be wrong with the configuration is raised while the application is
    being built - an empty verifier list, the same verifier twice, an object that is not a
    verifier, a user model that is not a `User` - so a deployment that could not verify
    safely never finishes starting up. The two faults that cannot be seen until a request
    arrives, because `Verifier` is a structural protocol, are still answered as
    `ConfigurationError` rather than as a refusal: a `verify` that is not awaitable, and
    one that answers with something other than a `Session` of the requested user model.
    Degrading either into a 401 would hide a broken verifier permanently, and a `None`
    answer taken at face value would read as "nobody asked".

    An exception that escapes a verifier is contained: it is logged with its traceback and
    answered as `InvalidCredential`. `extract` parses attacker-supplied bytes, so a crafted
    credential that makes a parser raise would otherwise produce a 500 - the one
    request-time answer a client can tell apart from every other.

    Args:
        verifiers: One or more verifiers, in the order their credentials should be looked
            for. Each must satisfy the `Verifier` protocol and validate its own
            configuration in its own `__init__`.
        unavailable_status: What an `AuthServiceUnavailable` answers: `401` (the default), the
            uniform refusal every other credential failure gets, or `503`, with `Retry-After`,
            the body `{"detail": "Service unavailable"}` and no `WWW-Authenticate` challenge.
            Nothing else changes. Every other refusal keeps its answer.
        unavailable_retry_after: Whole seconds for `Retry-After`, from 1 to 300. Only with
            `unavailable_status=503`, where it defaults to 10.

    Raises:
        ConfigurationError: For every construction-time refusal, all of them before a request
            exists: `unavailable_status` is not 401 or 503, or `unavailable_retry_after` is
            given without 503 or is not whole seconds in range; the sequence is empty or is
            not a sequence; an entry does not implement
            `Verifier`, has a non-callable `extract`/`verify`, declares an `async def extract`,
            or declares a blank `credential_source`; the same verifier appears twice; two
            verifiers declare the same `credential_source` - or cookie labels naming one cookie
            plain and behind `__Secure-` or `__Host-` - so every request carrying it would
            be ambiguous; or two `credential_source` labels would be published under one
            OpenAPI security-scheme name, where one definition would silently replace the
            other.
    """

    def __init__(
        self,
        *,
        verifiers: Sequence[Verifier],
        unavailable_status: int = UNAUTHORIZED,
        unavailable_retry_after: int | None = None,
    ) -> None:
        self._unavailable = unavailable_policy(unavailable_status, unavailable_retry_after)
        self._verifiers = validated_verifiers(verifiers)
        self._watched = tuple(
            [(each, OutageState(each.credential_source)) for each in self._verifiers]
        )
        self._nothing = _nothing_presented(self._verifiers)
        self._declared = declaring(schemes_for(self._verifiers))
        self._resolvers: dict[type[User], Resolver] = {}
        self._required: dict[type[User], Dependency] = {}
        self._optional: dict[type[User], Dependency] = {}

    @classmethod
    def from_env(cls) -> BetterAuth:
        """Build a JWT-mode bridge from the environment, reading exactly one variable.

        `BETTER_AUTH_URL` - the same name the Better Auth server itself reads for its
        `baseURL`, so a deployment that already sets it needs nothing new:

            auth = BetterAuth.from_env()

        That is the whole of it, and it is exactly equivalent to writing
        `BetterAuth(verifiers=[JwtVerifier(base_url=<that value>)])` by hand. **No other
        variable is consulted.** The algorithm allowlist, `leeway`, the token-lifetime
        ceiling, the transport, a second verifier - all of them stay constructor arguments,
        where the code that chose them is the code you read in review. A variable that could
        widen `leeway` would be an environment able to extend session lifetimes without a
        deploy; one that could move the key set would be a bypass with no signature left to
        fall back on.

        Returns:
            A `BetterAuth` composing a single `JwtVerifier` on the configured origin.

        Raises:
            ConfigurationError: If `BETTER_AUTH_URL` is missing or blank, or is not a usable
                origin. Raised while the application is being built, so a deployment that
                could not verify anything never finishes starting up.
        """
        # Imported here, not at module scope: the dispatcher knows the Verifier protocol,
        # and nothing about which modes exist.
        from .jwt_verifier import JwtVerifier

        value = os.environ.get(BASE_URL_ENV, "")
        if not value.strip():
            raise ConfigurationError(
                f"{BASE_URL_ENV} is not set. from_env() reads exactly that one variable, and"
                " it must be your Better Auth server's origin - the same value its own"
                " baseURL is set to, such as 'https://auth.example.com'. Everything else is a"
                " constructor argument: BetterAuth(verifiers=[JwtVerifier(base_url=...)])."
            )
        return cls(verifiers=[JwtVerifier(base_url=value)])

    @property
    def verifiers(self) -> tuple[Verifier, ...]:
        """The verifiers, in declared extraction order. A snapshot taken at construction."""
        return self._verifiers

    def outages(self) -> tuple[Outage, ...]:
        """The verifiers that keep refusing because a service they need cannot answer.

        A verifier is listed once it has refused with `AuthServiceUnavailable` at least three times
        one after another, over at least 30 seconds, with no session verified in between. It stays
        listed until it verifies one:

            for outage in auth.outages():
                print(outage.credential_source, outage.since, outage.last)

        Ask when you like: from a task of your own, or for a private metrics page. The answer is
        read from memory, so nothing is awaited and no service is called. **Empty means "no lasting
        refusals", not "healthy"**: a service that nobody has asked anything has refused nobody.

        Every dependency of this bridge counts, and only what its verifiers answer. An
        `AuthServiceUnavailable` raised by a `require` rule or a `require_membership` lookup does
        not. Each process has a state of its own, and so has each bridge.

        Not for a readiness or liveness check: an instance taken out of traffic is asked for no
        session, so its entry would never end. `docs/outages.md` has a recipe for one alert and one
        all-clear, and lists what is not seen here.

        Returns:
            One `Outage` for each verifier listed, in the order the verifiers were declared.
        """
        found = [state.outage() for _verifier, state in self._watched]
        return tuple([each for each in found if each is not None])

    async def startup(self) -> None:
        """Run every verifier's optional `prepare()`, in declared order.

        A verifier that implements `PreparedVerifier` has its startup work done here; one that does
        not is skipped, so this is safe to call whatever the modes are. `CookieVerifier` looks a
        made-up session up in its store, `JwtVerifier` fetches its key set, and `RemoteVerifier`
        probes get-session. The first fault stops, and the verifiers after it are not asked.
        Sequential rather than a task group: a
        `ConfigurationError` from one verifier must reach the operator as itself, not wrapped in an
        `ExceptionGroup` they then have to unwrap, and there are at most a handful of verifiers.
        Idempotent, because every `prepare()` is.

        Call it from a lifespan handler, on the event loop that serves the requests - a database
        driver's or an HTTP client's pooled connections belong to the loop that opened them - or use
        `lifespan` directly:

            app = FastAPI(lifespan=auth.lifespan)

        Raises:
            ConfigurationError: If a verifier's `prepare()` decides the deployment cannot serve:
                for `CookieVerifier`, a store that cannot answer a lookup, an unreachable one
                included; for `JwtVerifier`, an address that answers and has no key set it can use,
                but not an auth server that cannot answer now; for `RemoteVerifier`, a get-session
                server that cannot be reached at boot or that does not honour the 200-null contract.
                It propagates out of the lifespan and stops the server from taking traffic.
        """
        starved: MemoryError | None = None
        try:
            try:
                for verifier in self._verifiers:
                    if isinstance(verifier, PreparedVerifier):
                        await verifier.prepare()
                return
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            starved = None

    @contextlib.asynccontextmanager
    async def lifespan(self, app: Any) -> AsyncGenerator[None]:
        """The ASGI lifespan that runs `startup()` on the way in and nothing on the way out.

            app = FastAPI(lifespan=auth.lifespan)

        `app` is accepted and ignored - it is the object FastAPI passes its lifespan, and this one
        needs nothing from it. A verifier's `startup()` refusal propagates as an `ASGI lifespan
        startup failed` and the server does not begin serving.
        """
        await self.startup()
        yield

    def current_session(
        self,
        *,
        user_model: type[UserModelT] = User,
        _guard: _NotADependency = NOT_A_DEPENDENCY,
    ) -> Callable[..., Awaitable[Session[UserModelT]]]:
        """Build the dependency that requires a verified session.

        Returns the *same* callable every time it is asked for a given `user_model`, and
        that identity is load-bearing: FastAPI keys its per-request dependency cache on the
        callable, so a router-level dependency and a route-level one resolve to one cache
        entry and the request is verified exactly once. A factory that returned a fresh
        closure each call would verify twice - two JWKS lookups, two calls against
        upstream's rate limit, and two chances for the answers to disagree.

        `optional_session` shares the same underlying resolver, so declaring both on one
        route also verifies once.

        **Call it.** `Depends(auth.current_session())`, with the parentheses. Passing the
        factory itself - `Depends(auth.current_session)` - used to be a bypass rather than an
        error: at router level FastAPI resolved *it* as the dependency, called it, discarded
        the callable it returned, and no verification happened on any route under that router.
        It is now refused with a `ConfigurationError` naming the missing parentheses. Every
        `Depends` and `Security` planting - on a route, a router, or the application - is
        refused while the route is being registered, so a deployment carrying that mistake
        never starts up. The one exception is a bare factory assigned into
        `app.dependency_overrides`, a dict this library has no hook into: there it is not seen
        until the first request touching that dependency, where it raises the same error and
        still verifies nothing.

        Routes built from this dependency declare a security scheme derived from the
        verifiers' own `credential_source` labels, so `/docs` gets a working Authorize
        button. The scheme is documentation only: what it would extract is never read, and
        every credential still comes from the verifier that owns it.

        Args:
            user_model: The `User` subclass to parse the upstream payload into. The
                returned dependency is typed `Session[user_model]`.

        Returns:
            A dependency callable to pass to `Depends`.

        Raises:
            ConfigurationError: If `user_model` is not a `User` subclass; while a route is
                being registered, if this factory was passed to `Depends` or `Security`
                without being called (at the first request instead, if it was assigned into
                `app.dependency_overrides`); at request time, if a verifier answers with
                something that is not a `Session[user_model]`.
            MissingCredential: At request time, when no verifier found a credential.
            AmbiguousCredentials: At request time, when two or more verifiers did.
            SessionError: At request time, whatever the chosen verifier raised.
        """
        validate_user_model(user_model)
        cached = self._required.get(user_model)
        if cached is None:
            cached = self._required.setdefault(user_model, self._require(user_model))
        return cast("Callable[..., Awaitable[Session[UserModelT]]]", cached)

    def optional_session(
        self,
        *,
        user_model: type[UserModelT] = User,
        _guard: _NotADependency = NOT_A_DEPENDENCY,
    ) -> Callable[..., Awaitable[Session[UserModelT] | None]]:
        """Build the dependency that allows an anonymous request through.

        `None` means *nobody asked* - and nothing else. A credential that was presented and
        did not verify still raises: an endpoint that quietly degraded a forged token to
        "anonymous" would hand attackers a way to probe which credentials this deployment
        rejects, and would turn a revoked session into a silent downgrade rather than a
        refusal.

        Memoized on `user_model`, and sharing one resolver with `current_session`, for the
        reasons in that method's documentation.

        **Call it.** `Depends(auth.optional_session())`, with the parentheses - passing the
        factory itself is refused while the route is registered, or at the first request if it
        was assigned into `app.dependency_overrides`. See `current_session`.

        A route built from this dependency declares the same security scheme a required one
        does. OpenAPI cannot say "optional" from inside a dependency, and a route Swagger
        would not send a credential to could not be exercised from `/docs` at all - which is
        the failure that would actually reach somebody reading the page.

        Args:
            user_model: The `User` subclass to parse the upstream payload into.

        Returns:
            A dependency callable to pass to `Depends`, resolving to `Session[user_model]`
            or `None`.

        Raises:
            ConfigurationError: If `user_model` is not a `User` subclass; while a route is
                being registered, if this factory was passed to `Depends` or `Security`
                without being called (at the first request instead, if it was assigned into
                `app.dependency_overrides`); at request time, if a verifier answers with
                something that is not a `Session[user_model]`.
            AmbiguousCredentials: At request time, when two or more verifiers found one.
            SessionError: At request time, for any credential that was presented and did
                not verify.
        """
        validate_user_model(user_model)
        cached = self._optional.get(user_model)
        if cached is None:
            cached = self._optional.setdefault(user_model, self._allow(user_model))
        return cast("Callable[..., Awaitable[Session[UserModelT] | None]]", cached)

    def require(
        self,
        predicate: Callable[[Session[UserModelT]], bool],
        *,
        reason: str,
        user_model: type[UserModelT] = User,
        _guard: _NotADependency = NOT_A_DEPENDENCY,
    ) -> Callable[..., Awaitable[Session[UserModelT]]]:
        """Build a dependency that requires a verified session *and* a rule about it.

            Editor = Annotated[
                Session[Member],
                Depends(auth.require(is_editor, reason="editor role", user_model=Member)),
            ]

            @app.get("/drafts")
            async def drafts(session: Editor) -> list[str]:
                ...

        Build it once, at module level, beside the `Annotated` aliases - each call makes a new
        dependency, so building one per request would defeat FastAPI's per-request cache.
        Composed on `current_session(user_model=...)`, which is memoized, so a route declaring
        both the session and the gate still verifies exactly once.

        **Authentication first.** An anonymous request is `MissingCredential` and a forged one
        is `InvalidCredential` - both `401` - and neither reaches `predicate`. Only a request
        that has proved who it is can be told it may not do something, which is what keeps the
        `403` from being an oracle for which credentials this deployment accepts.

        **Only `True` passes.** `predicate` is synchronous and its answer is compared with
        `is True`, so a truthy accident - a database row, a non-empty error string, a coroutine
        object - refuses instead of admitting. An `async def` predicate is a
        `ConfigurationError` rather than a permanent, silent `403` for the same reason: its
        coroutine is always truthy and never `True`.

        **A predicate that raises fails closed.** The traceback is logged and the request is
        answered `NotAuthorized`, because a `500` is the one request-time answer a client can
        tell apart from every other. A `SessionError` or a `BetterAuthError` the predicate
        raised on purpose is re-raised as itself, so a refusal you chose keeps its own shape,
        except that an `AuthServiceUnavailable` takes this bridge's `unavailable_status` form -
        and an `AuthorizationRefused` reaches the client with the status and body you built it
        with, which is how a rule explains why it refused.

        Args:
            predicate: A synchronous callable taking the `Session` and answering `True` to
                allow the request. It never sees the connection: an authorization rule that
                read a header or a URL would be reading attacker-influenced input.
            reason: What this rule is, in the operator's own words. It reaches `.reason`, a
                registered handler and your logs - together with the user id - and never the
                client. Required and non-blank.
            user_model: The `User` subclass to parse the upstream payload into; the returned
                dependency is typed `Session[user_model]`.

        Returns:
            A dependency callable to pass to `Depends`, resolving to `Session[user_model]`.

        Raises:
            ConfigurationError: At build time, if `predicate` is not callable, `reason` is
                blank, or `user_model` is not a `User` subclass; while a route is being
                registered, if this factory was passed to `Depends` or `Security` without
                being called; at request time, if `predicate` answers with an awaitable.
            NotAuthorized: At request time, when the predicate does not answer `True`, or
                raises anything this library does not honour.
            AuthorizationRefused: At request time, when the predicate raises one on purpose.
        """
        current = self.current_session(user_model=user_model)
        built = require_dependency(current, predicate, reason, self._unavailable)
        return cast("Callable[..., Awaitable[Session[UserModelT]]]", built)

    def require_membership(
        self,
        id_param: str,
        member: Callable[[str, Session[UserModelT]], Awaitable[GrantT | None]],
        *,
        reason: str,
        user_model: type[UserModelT] = User,
        _guard: _NotADependency = NOT_A_DEPENDENCY,
    ) -> Callable[..., Awaitable[Membership[UserModelT, GrantT]]]:
        """Build a dependency that scopes a verified session to *this request's* resource.

            async def member_of(org_id: str, session: Session[Member]) -> str | None:
                ...  # your query; None means "not a member"

            OrgMember = Annotated[
                Membership[Member, str],
                Depends(
                    auth.require_membership(
                        "org_id", member_of, reason="organization member", user_model=Member
                    )
                ),
            ]

            @app.get("/orgs/{org_id}/invoices")
            async def invoices(access: OrgMember) -> list[str]:
                ...

        **The resource id comes from the request.** `id_param` becomes a required `str`
        parameter of this dependency, so FastAPI resolves it from the path when the route
        declares one by that name - and from the query string when it does not. It never comes
        from a session field: `activeOrganizationId` records which organization the client last
        selected, not which one this request is about, and authorizing on it lets any member of
        any organization read every organization's data.

        **Membership is your query.** This library owns no database, so `member` is a coroutine
        you write; whatever it returns other than `None` or `False` is the grant - a role, a
        row, a set of scopes - and it reaches the route on `Membership.grant`, typed. To refuse
        with a body that explains - naming what the user does cover, from the rows you just
        read - raise an `AuthorizationRefused` from `member`; it reaches the client as built.

        Build it once at module level, like `require`. Composed on
        `current_session(user_model=...)`, so authentication happens first and exactly once.

        Args:
            id_param: The name FastAPI should bind the resource id to. A Python identifier,
                and not `session` or `connection`, which this dependency uses itself.
            member: An `async` callable taking the resource id and the `Session`, answering the
                grant, or `None` / `False` for no membership. It never sees the connection.
            reason: What this rule is, in the operator's own words. It reaches `.reason` and
                your logs - with the user id and the sanitized resource id - and never the
                client. Required and non-blank.
            user_model: The `User` subclass to parse the upstream payload into.

        Returns:
            A dependency callable to pass to `Depends`, resolving to
            `Membership[user_model, grant]`.

        Raises:
            ConfigurationError: At build time, if `id_param` is not a usable parameter name,
                `member` is not callable, `reason` is blank, or `user_model` is not a `User`
                subclass; while a route is being registered, if this factory was passed to
                `Depends` or `Security` without being called; at request time, if `member`
                answers with something that is not awaitable.
            NotAuthorized: At request time, when the resource id is not a usable identifier,
                when `member` answers `None` or `False`, or when it raises anything this
                library does not honour.
            AuthorizationRefused: At request time, when `member` raises one on purpose.
        """
        current = self.current_session(user_model=user_model)
        built = membership_dependency(current, id_param, member, reason, self._unavailable)
        return cast("Callable[..., Awaitable[Membership[UserModelT, GrantT]]]", built)

    def _require(self, user_model: type[UserModelT]) -> Dependency:
        resolve = self._resolver_for(user_model)

        async def require(session: Session[Any] | None = Depends(resolve)) -> Session[Any]:
            if session is None:
                raise MissingCredential(reason=self._nothing)
            return session

        return require

    def _allow(self, user_model: type[UserModelT]) -> Dependency:
        resolve = self._resolver_for(user_model)

        async def allow(session: Session[Any] | None = Depends(resolve)) -> Session[Any] | None:
            return session

        return allow

    def _resolver_for(self, user_model: type[UserModelT]) -> Resolver:
        cached = self._resolvers.get(user_model)
        if cached is not None:
            return cached
        return self._resolvers.setdefault(user_model, self._resolve(user_model))

    def _resolve(self, user_model: type[UserModelT]) -> Resolver:
        """The one anchor both dependencies hang off - and so the one place a scheme is hung.

        Declaring on the shared resolver rather than on each wrapper is what makes a route
        carrying `current_session`, `optional_session` or both document itself identically.
        """
        declared = self._declared
        if declared is None:

            async def resolve(connection: HTTPConnection) -> Session[UserModelT] | None:
                return await self._authenticate(connection, user_model)

            return resolve

        async def documented(
            connection: HTTPConnection, _declared: None = Depends(declared)
        ) -> Session[UserModelT] | None:
            return await self._authenticate(connection, user_model)

        return documented

    async def _authenticate(
        self, connection: HTTPConnection, user_model: type[UserModelT]
    ) -> Session[UserModelT] | None:
        starved: MemoryError | None = None
        presented: Presented = []
        credential: object | None = None
        answer: Any = None
        refusal: AuthServiceUnavailable | None = None
        try:
            try:
                try:
                    for verifier, state in self._watched:
                        credential = _extracted(verifier, connection)
                        if credential is not None:
                            presented.append((verifier, state, credential))
                    credential = None
                    if len(presented) > 1:
                        names = [_named(each) for each, _state, _credential in presented]
                        raise AmbiguousCredentials(reason=_ambiguity(names))
                    if not presented:
                        return None
                    chosen, asked, credential = presented[0]
                    noted = asked.version
                    try:
                        answer = await _verified(chosen, credential, user_model, self._unavailable)
                    except AuthServiceUnavailable as caught:
                        refusal = caught
                finally:
                    credential = None
                    presented.clear()
                # Counted for `outages()` here: the credential is dropped, and nothing is in flight.
                # The refusal is raised again as itself, once the handler that caught it is left.
                if refusal is not None:
                    asked.answered(noted, refused=True)
                    raise refusal
                answer = _checked(answer, chosen, user_model)
                asked.answered(noted, refused=False)
                return answer
            except MemoryError as exc:
                starved = exc
            frameless(starved)
            raise starved
        finally:
            answer = refusal = starved = None


def _extracted(verifier: Verifier, connection: HTTPConnection) -> object | None:
    starved: MemoryError | None = None
    credential: object = None
    try:
        try:
            credential = verifier.extract(connection)
        except BetterAuthError:
            raise
        except MemoryError as exc:
            # `failure` too, so it is bound on every path for the checker; replaced below.
            starved = failure = exc
        except Exception as exc:  # noqa: BLE001 - see _contained: a 500 here is the leak
            failure = unwrapped(exc)
            starved = starved_leaf(failure, (BetterAuthError,))
            if starved is None:
                failure = _resolved(failure, verifier, "extract", (BetterAuthError,))
        else:
            return _presence(credential, verifier)
        if starved is not None:
            failure = _contained_frameless(starved, verifier, "extract")
        # Decided inside the handler (so _contained logs the escape), raised outside it: raised in
        # there, even `from None` keeps the verifier's exception - and what it quotes - on
        # __context__. Dropped once raised: this frame is on the logged traceback, which would
        # keep the refusal.
        try:
            raise failure from None
        finally:
            del failure
    finally:
        credential = None
        starved = None


def _presence(credential: object, verifier: Verifier) -> object | None:
    try:
        if inspect.isawaitable(credential):
            if inspect.iscoroutine(credential):
                credential.close()
            raise ConfigurationError(
                f"{type(verifier).__name__}.extract() returned an awaitable. extract() is a"
                " synchronous presence check, and an awaitable is never None, so this verifier"
                " would claim every request. Declare it with `def` - and note that a decorator"
                " hides an `async def` from the check made at construction."
            )
        return credential
    finally:
        credential = None


async def _verified(
    verifier: Verifier,
    credential: object,
    user_model: type[UserModelT],
    unavailable: UnavailablePolicy,
) -> Any:
    # Every refusal of every verifier passes through this frame, which holds the raw credential
    # in a parameter: a parameter is a frame local, and a locals-capturing reporter reads it
    # (D-094, D-180). Scrubbed in `finally`, so no path can skip it - and before `_resolved`
    # too, which logs while this frame is live and first on the logged traceback.
    #
    # It is also the one place `AuthServiceUnavailable` takes this bridge's form. A refusal the
    # policy leaves alone is re-raised as itself, the same object `main` raised, and carries
    # whatever frames it was raised through: a custom verifier's frames are that verifier's to
    # scrub. One the policy replaces is a new object, raised outside the handler and `from None`.
    # Once raised, no local of this frame keeps it or the refusal it replaced, so neither the
    # new one nor a logged accident can reach either.
    starved: MemoryError | None = None
    answer: Any = None
    try:
        try:
            answer = verifier.verify(credential, user_model)
            if not inspect.isawaitable(answer):
                raise ConfigurationError(
                    f"{type(verifier).__name__}.verify() did not return an awaitable. Declare"
                    " it with `async def`."
                )
            return await answer
        except BetterAuthError:
            raise
        except SessionError as refusal:
            failure = unavailable.replacing(refusal)
            if failure is None:
                raise
        except MemoryError as exc:
            # `failure` too, so it is bound on every path for the checker; replaced below.
            starved = failure = exc
        except Exception as exc:  # noqa: BLE001 - see _contained: a 500 here is the leak
            credential = answer = None
            failure = unwrapped(exc)
            starved = starved_leaf(failure, (BetterAuthError, SessionError))
            if starved is None:
                # One name only: a second one would keep the replaced leaf, and its traceback, alive.
                failure = _resolved(failure, verifier, "verify", (BetterAuthError, SessionError))
                failure = unavailable.replacing(failure) or failure
        if starved is not None:
            failure = _contained_frameless(starved, verifier, "verify")
            failure = unavailable.replacing(failure) or failure
        raise failure from None  # outside the handler, as in `_extracted`
    finally:
        # `answer` is `verify`'s coroutine, and holds the credential until it has run.
        credential = answer = None
        failure = starved = None


def _resolved(
    leaf: BaseException,
    verifier: Verifier,
    method: str,
    honoured: tuple[type[BaseException], ...],
) -> BaseException:
    """Decide whether an escaping exception is an answer or an accident.

    `leaf` is what `unwrapped` gave for it. `anyio` task groups - the concurrency tool this
    library mandates - wrap a child's exception in a `BaseExceptionGroup`, and a group whose
    leaves are all `Exception` is itself an `Exception`. Without unwrapping, a verifier's
    deliberate `CsrfFailure` (403, no challenge) raised from inside a task group is rewritten
    as `InvalidCredential` (401, with a challenge) - a wire-shape change nothing else in the
    suite can see.

    A single-leaf group is that leaf, and an honoured leaf is re-raised **as itself**, so
    its class, status, headers and `reason` all survive. A group with more than one leaf is
    not one verifier's answer, so it stays contained rather than guessed at.
    """
    if caught_as(leaf, honoured):
        return leaf
    return _contained(leaf, verifier, method)


def _contained(exc: BaseException, verifier: Verifier, method: str) -> InvalidCredential:
    """Turn an escaping exception into the uniform refusal, and log the real one.

    A 500 is the only request-time answer a client can tell apart from every other, and
    `extract` parses attacker bytes by definition - so a crafted credential that makes a
    parser raise becomes a probe for which verifiers this deployment runs. Under a debug
    handler the 500 body is a traceback carrying the credential out of the frame locals.
    Operators still get the whole traceback, through the log.
    """
    name = type(verifier).__name__
    accident = sys.exc_info()[1]
    empty_own_frames(accident)
    with best_effort.beside(accident):
        logger.exception("%s.%s raised", name, method)
    return InvalidCredential(reason=f"{type(exc).__name__} escaped {name}.{method}")


def _contained_frameless(
    failure: MemoryError, verifier: Verifier, method: str
) -> InvalidCredential:
    """`_contained` for a memory failure, called once the handler that caught it is left.

    Its traceback and its links come off first, so the record carries no traceback and no linked
    error, and nothing is being handled while it is emitted.
    """
    frameless(failure)
    name = type(verifier).__name__
    with best_effort:
        logger.error("%s.%s raised", name, method, exc_info=failure)
    return InvalidCredential(reason=f"{type(failure).__name__} escaped {name}.{method}")


def _checked(session: Any, verifier: Verifier, user_model: type[UserModelT]) -> Session[UserModelT]:
    """Check the answer rather than assume it: `Verifier` is a structural protocol.

    `None` is the dispatcher's absence signal, so returning it unchecked would degrade a
    credential that *was* presented into an anonymous request - which `optional_session`
    answers with a 200. A loud refusal is the right answer to a broken verifier; a uniform
    401 would hide it forever.
    """
    name = type(verifier).__name__
    if not isinstance(session, Session):
        raise ConfigurationError(
            f"{name}.verify() returned {type(session).__name__} for a credential it"
            " accepted; it must return a Session or raise a SessionError."
        )
    typed = cast("Session[UserModelT]", session)
    if not isinstance(typed.user, user_model):
        raise ConfigurationError(
            f"{name}.verify() ignored user_model: it returned a"
            f" {type(typed.user).__name__} where {user_model.__name__} was asked for."
        )
    return typed


def _named(verifier: Verifier) -> str:
    """Class name plus declared source. Operator-supplied labels, never client data."""
    return f"{type(verifier).__name__}({verifier.credential_source})"


def _nothing_presented(verifiers: Sequence[Verifier]) -> str:
    asked = ", ".join(_named(verifier) for verifier in verifiers)
    return f"no credential presented; verifiers asked: {asked}"


def _ambiguity(names: Sequence[str]) -> str:
    return f"{len(names)} credentials presented at once: {', '.join(names)}"
