"""The data a verified request hands to user code."""

from __future__ import annotations

import operator
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Annotated, Any, Generic, SupportsIndex, TypeVar

from pydantic import (
    AfterValidator,
    AliasGenerator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SecretStr,
    StrictBool,
)
from pydantic.alias_generators import to_camel

from .frozen import ReadOnlyMapping, plain

ID_MAX_LENGTH = 255
EMAIL_MAX_LENGTH = 320
NAME_MAX_LENGTH = 1000
IMAGE_MAX_LENGTH = 4096
ROLE_MAX_LENGTH = 255
BAN_REASON_MAX_LENGTH = 1000
MIN_PICKLE_PROTOCOL = 2


def _coerce_integer_id(value: Any) -> Any:
    # bool is an int subclass; coercing it would turn True into a usable id.
    if isinstance(value, bool) or not isinstance(value, int):
        return value
    return str(value)


def _reject_unusable_id(value: str) -> str:
    if not value.strip():
        raise ValueError("must contain a non-whitespace character")
    if any(char < "\x20" or char == "\x7f" for char in value):
        raise ValueError("must not contain control characters")
    return value


def _assume_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


class _RawMapping(ReadOnlyMapping):
    """`Session.raw`: the upstream payload, read-only, printed as its keys and no value.

    In cookie mode the payload holds the raw session token under `token`, and in every mode it
    can hold the user's own data, so `repr` and `str` show the keys alone (D-194). Every value
    stays reachable by key. Unlike a stored record's payload it pickles and copies, as a
    `Session` does. Its module, name and `_data` slot are what a pickled `Session` names.
    """

    __slots__ = ()

    def __reduce_ex__(self, protocol: SupportsIndex, /) -> str | tuple[Any, ...]:
        # An empty `__slots__` here hides the base's slot from `copyreg`, whose refusal at
        # protocols 0 and 1 would otherwise be skipped and the state silently dropped.
        if operator.index(protocol) < MIN_PICKLE_PROTOCOL:
            raise TypeError(
                f"cannot pickle {type(self).__name__!r} object below protocol {MIN_PICKLE_PROTOCOL}"
            )
        return object.__reduce_ex__(self, protocol)


def _freeze(value: Mapping[str, Any]) -> Mapping[str, Any]:
    return _RawMapping(value)


UserId = Annotated[
    str,
    BeforeValidator(_coerce_integer_id),
    Field(min_length=1, max_length=ID_MAX_LENGTH),
    AfterValidator(_reject_unusable_id),
]
UpstreamDatetime = Annotated[datetime, AfterValidator(_assume_utc)]
# `plain` first: pydantic is handed this library's own read-only rows as an exact `dict`.
RawPayload = Annotated[Mapping[str, Any], BeforeValidator(plain), AfterValidator(_freeze)]


class User(BaseModel):
    """A Better Auth user, parsed from a JWT payload or a `get-session` response.

    Fields are snake_case and the camelCase names Better Auth puts on the wire are
    accepted as aliases, so `emailVerified` populates `email_verified`. Aliases are
    validation-only: this model always *dumps* snake_case, whichever door it left by.
    Keys it does not declare are ignored here and stay readable on `Session.raw`.

    Only `id` is required. Integer ids are accepted and stored as strings, because
    Better Auth's `advanced.database.useNumberId` makes them a supported configuration.
    Every other field is optional and defaults to `None`.

    Users compare and hash by value, so a `User` is usable as a dict key or set member.

    Subclass it to type the fields your deployment actually has:

        class Member(User):
            role: str | None = None

    Then pass the subclass where a user model is expected; `Session[Member].user` is
    typed as `Member`. If the fields you want are the ones Better Auth's `admin()` plugin
    adds, `AdminUser` is that subclass already written.

    Do not treat these fields as trusted assertions about the user. A Better Auth
    `additionalFields` entry defaults to `input: true`, which means the account holder
    could set it at sign-up; only server-controlled plugin fields (the admin plugin's
    `role` and `banned`, for instance) reflect a decision your system made. Read `None`
    as "unknown", never as "safe" - a missing `banned` is not an unbanned user.

    Instances are immutable.
    """

    model_config = ConfigDict(
        alias_generator=AliasGenerator(validation_alias=to_camel),
        extra="ignore",
        frozen=True,
        populate_by_name=True,
    )

    id: UserId
    email: str | None = Field(default=None, max_length=EMAIL_MAX_LENGTH)
    name: str | None = Field(default=None, max_length=NAME_MAX_LENGTH)
    email_verified: bool | None = None
    image: str | None = Field(default=None, max_length=IMAGE_MAX_LENGTH)
    created_at: UpstreamDatetime | None = None
    updated_at: UpstreamDatetime | None = None


class AdminUser(User):
    """A `User` with the four fields Better Auth's `admin()` plugin adds, already declared.

    Pass it where a user model is expected - `Depends(auth.current_session(user_model=AdminUser))` -
    and `session.user.role` is typed. It is exactly the subclass a deployment would otherwise
    hand-write, so nothing here is new behaviour: the fields are parsed by the same alias
    generator as every other, from the store payload (Mode A), the JWT claims (Mode B) or the
    `get-session` body (Mode C).

    **Only meaningful when the upstream server mounts `admin()`.** The plugin declares all four
    columns `input: false`, so they are server-controlled and an account holder can never set one
    at sign-up - which is what makes them worth typing at all, unlike an `additionalFields` entry.
    A payload from a deployment without the plugin carries none of the keys and every field reads
    `None`, which means **unknown** and never *safe*: a missing `banned` is not an unbanned user.

    **A view, not a decision.** In Modes A and C the ban is enforced by the verifier, from the
    store record or the upstream document, before this model is built - a live ban is a 401 and
    the route never runs. So a `banned=True` reaching your route is a ban that has *lapsed*
    (`ban_expires` in the past), or Mode B data, where a JWT carries whatever was true when it was
    minted. Authorize on your own rules, never on this flag alone.

    Attributes:
        role: The plugin's role column, `"admin"` or `"user"` by default, and whatever names
            `adminRoles`/`defaultRole` were configured with otherwise.
        banned: Whether the user is banned, as a strict boolean: a `1`, a `"true"` or anything
            else is refused rather than guessed at, because a guess on a ban flag is a guess in
            the direction of letting a banned user in (D-182).
        ban_reason: The operator's own text for the ban. Never rendered by this library.
        ban_expires: When the ban lifts, timezone-aware. `None` on a banned user means the ban
            is permanent, not that it has lapsed.

    Instances are immutable.
    """

    role: str | None = Field(default=None, max_length=ROLE_MAX_LENGTH)
    banned: StrictBool | None = None
    ban_reason: str | None = Field(default=None, max_length=BAN_REASON_MAX_LENGTH)
    ban_expires: UpstreamDatetime | None = None


# The `_co` suffix PLC0105 asks for cannot be applied: this name is exported API.
UserT = TypeVar("UserT", bound=User, covariant=True)  # noqa: PLC0105


class Session(BaseModel, Generic[UserT]):
    """A verified session, generic over the user model it carries.

    Instances are built by this library's verifiers once verification has succeeded.
    They are never parsed from an upstream response, so an unknown keyword argument is
    rejected rather than ignored.

    `Session` is covariant in its user type: a `Session[AdminUser]` may be passed
    wherever a `Session[User]` is expected.

    Attributes:
        user: The authenticated user. `Session[AdminUser].user` is typed `AdminUser`.
        expires_at: Session expiry, timezone-aware. Required, and deliberately without a
            default: every mode carries an expiry somewhere, so a verifier that forgot to
            map one would otherwise produce a session that never expires. Pass `None`
            only as a visible statement that this credential has no expiry. Naive values
            are rejected - this library enforces expiry, and a naive value reads the
            wrong clock.
        token: The raw session token in cookie mode; `None` in JWT mode, which has no
            server-side session token to hand back. Held as a `SecretStr`, so it is
            masked in reprs and dumps and excluded from responses; read it deliberately
            with `.get_secret_value()`.
        impersonated_by: The admin's user id when Better Auth's `admin()` plugin created this
            session through its impersonation endpoint. It is **provenance, not permission**:
            it says an administrator is acting as `user`, never that the request may do
            anything more. `None` covers three different situations that are not worth
            distinguishing on this field - nobody is impersonating, the plugin is not mounted,
            and Mode B, where a JWT carries the user object alone and no session column can
            reach it. It stays readable on `raw` as `impersonatedBy` too.
        id: The session's own id - Better Auth's `session.id`, the row key - which is not a
            credential. Mode A reads it from the store: the SQL store requires it (a row without
            one is refused), the Redis store takes it when the stored document carries one, and
            a store of your own sets it on `StoredSession.id` or leaves it `None`. Mode C takes
            it from the `get-session` body when that carries one. `None` in Mode B, always: the
            JWT plugin's default payload is the user object, so its `id` claim is the *user's*
            id, and it is never read as this one.
        cookie: The session cookie the verifier accepted, as `(name, value)`: the name it read,
            `__Secure-` or `__Host-` prefix included, and the value exactly as accepted - still
            percent-encoded, and reassembled if it arrived in chunks. Sent on as
            `Cookie: {name}={value}` it is what Better Auth's own routes read. Set in Modes A and
            C once every check has passed; `None` in Mode B. The value is a live credential held
            as a `SecretStr`: masked in reprs, JSON dumps and `jsonable_encoder`, and read with
            `.get_secret_value()`.
        origin: The `allowed_origins` entry the CSRF check matched - the configured string, never
            the request's `Origin` header - on an unsafe method or a WebSocket handshake in Modes A
            and C under `OriginCheck` or `SignedDoubleSubmit`. `None` everywhere else: a safe
            method (no check runs), `CsrfDisabled`, a policy of your own (a subclass of a shipped
            one included), and Mode B.
        raw: The upstream payload as it arrived - the decoded JWT claims, or the `session`
            half of the `get-session` body (never the `{session, user}` wrapper; the user is
            `Session.user`). Everything this model does not promote to a field
            (`ipAddress`, `userAgent`, `activeOrganizationId`, plugin data) is reachable
            here, which is what keeps upstream field additions from being breaking
            changes. It is read-only and excluded from every serialization, so it never
            reaches a response body or an OpenAPI schema. In cookie mode it also carries
            the raw session token under `token`, and in every mode it can carry the user's
            own data: its `repr` and `str` show the keys and no value, but every value stays
            reachable by key, so do not log `dict(raw)` or its values wholesale.

    `raw` is copied one level deep: the mapping itself is new and read-only, but nested
    containers are shared with the payload that was passed in. Never hand one payload
    dict to two `Session` constructions, and deep-copy before caching one.

    Instances are immutable. `Session` is formally hashable, but `hash()` raises
    `TypeError` at call time because `raw` is a mapping - key on `session.user` instead.
    Two sessions are equal when every field is, `token` and `cookie` compared by value.
    Pickling one writes `token` and the `cookie` value into the stream in cleartext, as
    pickling any `SecretStr` does, so never pickle a session into a cache, a queue or a log.
    """

    # A refusal while building one is logged with its text: that text names the field and the
    # error type, never the input (the user, the row, a cookie).
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    user: UserT
    expires_at: AwareDatetime | None
    token: SecretStr | None = None
    impersonated_by: str | None = None
    id: str | None = None
    cookie: tuple[str, SecretStr] | None = None
    origin: str | None = None
    raw: RawPayload = Field(repr=False, exclude=True)
