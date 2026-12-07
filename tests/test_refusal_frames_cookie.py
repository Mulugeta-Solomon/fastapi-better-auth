"""D-094 walked rather than described, for Mode A: no cookie refusal leaves the credential behind.

A refusal path that still holds the raw session token in a frame local ships the victim's live
credential to whatever error reporter is listening, and the CSRF paths do it on the exact
attacker-induced cross-site request the control exists for. The other suites assert that one frame
at a time, from the inside; this one asserts it from the outside and for every cookie path at
once, through the resolver FastAPI itself awaits, so the dispatcher's own frames are on the
traceback too.

`TestTheWalker` proves the instrument before the matrix uses it: a planted unscrubbed frame is
caught, a chained exception is followed, a credential four containers deep is reached, and a
`SecretStr` is not a hit where the same value as a bare `str` is. `TestTheOneWalk` proves the
rest of the one walk from hand-made exceptions: a cause, a context, a group's members and a group
inside a group, an exception held in a frame local and followed into its own traceback, and the
`args` of an exception read as a value wherever the walk meets one.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any, TypeVar, cast

import pytest
from exceptiongroup import ExceptionGroup
from pydantic import SecretStr

from fastapi_better_auth import CookieVerifier, CsrfFacts, CsrfFailure, SessionStore
from tests.refusal_frames import (
    COOKIE_NAME,
    COOKIE_ROWS,
    COOKIE_VALUE,
    MAX_DEPTH,
    SECRET,
    TOKEN,
    WEBSOCKET_ROWS,
    Opaque,
    Store,
    buried,
    cookie_row,
    holding,
    refused,
    request,
    stored_session,
)
from tests.skips import platform_lacks_if
from tests.user_half import USER_NEEDLES, carries_the_user, with_needled_user

FILE = "test_refusal_frames_cookie.py"


def _nested(value: object, depth: int) -> object:
    """`value` wrapped in `depth` containers - one list per level the walk has to descend."""
    held: object = value
    for _ in range(depth):
        held = [held]
    return held


class _Spoken(Exception):
    """Only its text carries the token: no `args`, no attributes, no fields."""

    def __str__(self) -> str:
        return TOKEN


# ---------------------------------------------------------------- the instrument itself


class TestTheWalker:
    def test_it_sees_a_frame_that_does_not_scrub(self) -> None:
        """The liveness probe: a frame that keeps the token is reported, by name."""

        def leaky(session_token: str) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            leaky(TOKEN)

        assert holding(caught.value, TOKEN) == [f"{FILE}:leaky.session_token"]

    def test_a_secret_str_is_not_a_hit(self) -> None:
        def masked(session_token: SecretStr) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            masked(SecretStr(TOKEN))

        assert holding(caught.value, TOKEN) == []

    def test_an_ignored_object_is_not_a_hit(self) -> None:
        carrier = [TOKEN]

        def carrying(held: list[str]) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            carrying(carrier)

        assert holding(caught.value, TOKEN) != []
        assert holding(caught.value, TOKEN, ignore=[carrier]) == []

    def test_it_follows_a_chained_exception(self) -> None:
        def inner(session_token: str) -> None:
            raise ValueError("first")

        def outer() -> None:
            try:
                inner(TOKEN)
            except ValueError as exc:
                raise RuntimeError("second") from exc

        with pytest.raises(RuntimeError) as caught:
            outer()

        assert f"{FILE}:inner.session_token" in holding(caught.value, TOKEN)

    @pytest.mark.parametrize("depth", [1, 3, MAX_DEPTH], ids=str)
    def test_it_reaches_a_credential_as_deep_as_it_claims_to(self, depth: int) -> None:
        """`MAX_DEPTH` is a number in a module, which is worth nothing until a value planted at
        exactly that depth is found - the dispatcher nests one five containers down."""

        def buried(held: object) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            buried(_nested(TOKEN, depth))

        assert holding(caught.value, TOKEN) == [f"{FILE}:buried.held"]

    def test_it_stops_at_the_depth_it_claims_and_not_one_further(self) -> None:
        """The cap, pinned from the other side: an unbounded walk would recurse a live
        application's whole object graph, and a walk that quietly reached further would make the
        depth this instrument advertises a fiction."""

        def buried(held: object) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            buried(_nested(TOKEN, MAX_DEPTH + 1))

        assert holding(caught.value, TOKEN) == []

    def test_the_text_of_an_exception_at_the_depth_limit_is_read(self) -> None:
        """The limit bounds the walk through objects and not an exception's message: an exception
        in `MAX_DEPTH` lists is read, and its text with it, which is all it carries."""

        def buried(held: object) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            buried(_nested(_Spoken(), MAX_DEPTH))

        assert holding(caught.value, TOKEN) == [f"{FILE}:buried.held"]

    def test_an_exception_past_the_depth_limit_is_not_read_at_all(self) -> None:
        def buried(held: object) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            buried(_nested(_Spoken(), MAX_DEPTH + 1))

        assert holding(caught.value, TOKEN) == []

    @pytest.mark.parametrize("lists", [MAX_DEPTH - 2, MAX_DEPTH])
    def test_what_an_exception_at_the_depth_limit_holds_is_one_level_deeper(
        self, lists: int
    ) -> None:
        """An `Opaque` in its `args`, so no message shows the token: the object walk reaches the
        token from an exception `MAX_DEPTH - 2` lists down and not from one `MAX_DEPTH` down."""

        def buried(held: object) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            buried(_nested(ValueError("refused", Opaque(TOKEN)), lists))

        found = holding(caught.value, TOKEN)

        assert found == ([f"{FILE}:buried.held"] if lists < MAX_DEPTH else [])

    def test_an_excluded_exception_at_the_depth_limit_gives_no_text(self) -> None:
        spoken = _Spoken()

        def buried(held: object) -> None:
            raise ValueError("refused")

        with pytest.raises(ValueError) as caught:
            buried(_nested(spoken, MAX_DEPTH))

        assert f"{FILE}:buried.held" in holding(caught.value, TOKEN)
        assert holding(caught.value, TOKEN, ignore=[spoken]) == []


# ---------------------------------------------------------------- the one walk

Raised = TypeVar("Raised", bound=BaseException)

LEAKY = f"{FILE}:_leaky.session_token"
"""The one holder every hand-made exception below carries: the frame `_leaky` raised from."""

RAISED_VALUE_ERROR = "(raised):ValueError"
"""How `holding` names a hit on an exception it entered: `(raised):` and the type's name."""

RAISED_CARRYING = "(raised):Carrying"
RAISED_GROUP = "(raised):ExceptionGroup"


def _leaky(session_token: str, factory: Callable[[], BaseException]) -> None:
    raise factory()


def _leaked(factory: Callable[[], Raised]) -> Raised:
    """An exception raised through `_leaky`, so its traceback holds `TOKEN` and nothing else does.

    Built here, in a frame the caller's traceback never includes, so a test holds the exception
    only the way it means to: a test frame is on its own traceback and is walked like any other.
    """
    try:
        _leaky(TOKEN, factory)
    except Exception as caught:  # noqa: BLE001 - the factory decides which exception is built
        return cast("Raised", caught)
    raise AssertionError("_leaky did not raise")  # pragma: no cover


def _refuse(inner: object) -> None:
    raise RuntimeError("refused")


def _refusing(inner: object) -> RuntimeError:
    """`_refuse`'s refusal, caught: a second exception whose own frame holds `inner`."""
    try:
        _refuse(inner)
    except RuntimeError as caught:
        return caught
    raise AssertionError("_refuse did not raise")  # pragma: no cover


class Carrying(Exception):
    """An exception with the credential in an instance attribute, and nothing in `args`."""

    held: object = None


def _carrying(held: object) -> Carrying:
    carrying = Carrying("refused")
    carrying.held = held
    return carrying


class Failure(ValueError):
    token: str = ""

    def refuse(self) -> None:
        raise RuntimeError("refused")


def _failure() -> Failure:
    """A raised `Failure` that also carries the token as an attribute, set after it was raised."""
    failure = _leaked(Failure)
    failure.token = TOKEN
    return failure


class Holder:
    def __init__(self) -> None:
        self.token = TOKEN

    def refuse(self) -> None:
        raise ValueError("refused")


def _holding_itself(session_token: str) -> None:
    error = RuntimeError("refused")
    raise error


ARGS_SHAPES: dict[str, Callable[[str], object]] = {
    "bare": lambda token: ValueError(token),
    "second-argument": lambda token: ValueError("refused", token),
    "in-a-list-argument": lambda token: ValueError("refused", [token]),
    "bytes": lambda token: ValueError(token.encode()),
    "an-exception-argument": lambda token: ValueError(ValueError(token)),
    "in-a-list": lambda token: [ValueError(token)],
    "in-a-dict-value": lambda token: {"error": ValueError(token)},
    "in-a-dict-key": lambda token: {ValueError(token): "error"},
}
"""A frame local that holds `token` only through the `args` of an exception, one way each."""

HOLDING_SHAPES: dict[str, Callable[[object], object]] = {
    "in-args": lambda held: ValueError("refused", held),
    "in-a-list": lambda held: [ValueError("refused", held)],
    "in-an-attribute": lambda held: _carrying(held),
}
"""An exception holding any object `held`, by `args` or by an instance attribute."""

NOT_ENTERED_SHAPES = frozenset({"in-a-list", "in-a-dict-value", "in-a-dict-key"})
"""The `ARGS_SHAPES` whose exception sits inside a container, so it is read but not entered."""

HOLDING_ENTERED: dict[str, list[str]] = {
    "in-args": [RAISED_VALUE_ERROR],
    "in-a-list": [],
    "in-an-attribute": [RAISED_CARRYING],
}
"""The entry an exception in a `HOLDING_SHAPES` shape adds beside its frame local, if entered."""


class TestTheOneWalk:
    """`holding` is the only walk: it follows what an exception links to, and what a frame holds."""

    def test_it_follows_a_context_that_was_hidden_from_the_display(self) -> None:
        """`from None` stops the display printing the context; the walk still has to reach it."""

        def outer() -> None:
            try:
                _leaky(TOKEN, lambda: ValueError("first"))
            except ValueError:
                raise RuntimeError("second") from None

        with pytest.raises(RuntimeError) as caught:
            outer()

        assert caught.value.__cause__ is None
        assert caught.value.__context__ is not None
        assert holding(caught.value, TOKEN) == [LEAKY]

    def test_it_follows_a_group_s_members(self) -> None:
        group = ExceptionGroup("refused", [_leaked(ValueError)])

        assert holding(group, TOKEN) == [LEAKY]

    def test_it_follows_a_group_inside_a_group(self) -> None:
        inner = ExceptionGroup("inner", [_leaked(ValueError)])
        outer = ExceptionGroup("outer", [inner])

        assert holding(outer, TOKEN) == [LEAKY]

    def test_it_follows_an_exception_that_a_frame_local_holds(self) -> None:
        """The refusal itself is clean; the exception it was raised beside is not. A reporter
        that captures locals writes that exception's frames out too."""
        with pytest.raises(RuntimeError) as caught:
            _refuse(_leaked(ValueError))

        assert holding(caught.value, TOKEN) == [LEAKY]

    def test_it_follows_an_exception_held_by_an_exception_held_by_a_frame(self) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(_refusing(_leaked(ValueError)))

        assert holding(caught.value, TOKEN) == [LEAKY]

    def test_it_follows_an_exception_that_is_the_self_of_a_frame(self) -> None:
        """`self` is checked as a value, and an exception in it is followed like any other.

        The failure carries the token as an attribute, so it is a hit twice: as `refuse.self`,
        the frame local, and as `(raised):Failure`, the exception entered. Its own traceback is
        followed to `_leaky`.
        """
        with pytest.raises(RuntimeError) as caught:
            _failure().refuse()

        assert holding(caught.value, TOKEN) == ["(raised):Failure", LEAKY, f"{FILE}:refuse.self"]

    def test_a_local_named_self_is_checked_as_a_value(self) -> None:
        """A reporter that captures frame locals serializes `self` like any other local."""
        with pytest.raises(ValueError) as caught:
            Holder().refuse()

        assert holding(caught.value, TOKEN) == [f"{FILE}:refuse.self"]

    def test_it_checks_an_exception_in_a_local_as_a_value(self) -> None:
        """The instance attribute of an exception a frame holds is read, as it is for any object."""
        with pytest.raises(RuntimeError) as caught:
            _refuse(_carrying(TOKEN))

        assert holding(caught.value, TOKEN) == [RAISED_CARRYING, f"{FILE}:_refuse.inner"]

    @pytest.mark.parametrize("shape", ARGS_SHAPES)
    def test_it_reads_the_args_of_an_exception_a_frame_holds(self, shape: str) -> None:
        """`vars(ValueError(token))` is `{}` and `repr` shows `args`, which is what a reporter writes.

        A local that is itself an exception, or holds one in its `args`, is entered as well, so it
        is a second hit under its type's name. An exception inside a list or a dict is not entered.
        """
        with pytest.raises(RuntimeError) as caught:
            _refuse(ARGS_SHAPES[shape](TOKEN))

        entered = [RAISED_VALUE_ERROR] if shape not in NOT_ENTERED_SHAPES else []
        assert holding(caught.value, TOKEN) == [*entered, f"{FILE}:_refuse.inner"]

    @pytest.mark.parametrize("shape", HOLDING_SHAPES)
    def test_a_secret_str_in_an_exception_is_not_a_hit(self, shape: str) -> None:
        with pytest.raises(RuntimeError) as caught:
            _refuse(HOLDING_SHAPES[shape](SecretStr(TOKEN)))

        assert holding(caught.value, TOKEN) == []

    @pytest.mark.parametrize("shape", HOLDING_SHAPES)
    def test_an_ignored_object_inside_an_exception_is_not_a_hit(self, shape: str) -> None:
        """The precondition is the exact list: this test's own `carrier` local is on the
        traceback and would make any non-empty check pass, so the entries for the exception
        holding the carrier are named, and `ignore` has to clear all of them. The carrier is an
        `Opaque`: a list's `repr` would show the token in the exception's text, and `ignore` does
        not edit a message."""
        carrier = Opaque(TOKEN)

        with pytest.raises(RuntimeError) as caught:
            _refuse(HOLDING_SHAPES[shape](carrier))

        own_local = f"{FILE}:test_an_ignored_object_inside_an_exception_is_not_a_hit.carrier"
        expected = sorted([own_local, f"{FILE}:_refuse.inner", *HOLDING_ENTERED[shape]])
        assert holding(caught.value, TOKEN) == expected
        assert holding(caught.value, TOKEN, ignore=[carrier]) == []

    def test_an_ignored_exception_is_still_followed(self) -> None:
        """`ignore` skips an object as a value. It does not stop the walk entering the frames of
        an exception, because the connection and the store, which it is for, are not exceptions."""
        leaked = _leaked(ValueError)

        with pytest.raises(RuntimeError) as caught:
            _refuse(leaked)

        assert holding(caught.value, TOKEN, ignore=[leaked]) == [LEAKY]

    @pytest.mark.parametrize("where", ["args", "attribute"])
    def test_it_reads_args_no_deeper_than_it_reads_an_attribute(self, where: str) -> None:
        """An exception is a container like any object: the credential `MAX_DEPTH` levels down
        counts the exception as one of them, whichever way the exception holds it. The token sits
        in an `Opaque`, so the exception's text, which the depth limit does not bound, cannot
        show it."""

        def held(depth: int) -> object:
            deep = buried(TOKEN, depth)
            return ValueError("refused", deep) if where == "args" else _carrying(deep)

        entered = RAISED_VALUE_ERROR if where == "args" else RAISED_CARRYING
        with pytest.raises(RuntimeError) as caught:
            _refuse(held(MAX_DEPTH - 1))
        assert holding(caught.value, TOKEN) == [entered, f"{FILE}:_refuse.inner"]

        with pytest.raises(RuntimeError) as beyond:
            _refuse(held(MAX_DEPTH))
        assert holding(beyond.value, TOKEN) == []

    def test_a_cycle_by_context_ends(self) -> None:
        first = _leaked(ValueError)
        second = _leaked(KeyError)
        first.__context__ = second
        second.__context__ = first

        assert holding(first, TOKEN) == [LEAKY]

    def test_an_exception_held_in_its_own_frame_ends(self) -> None:
        with pytest.raises(RuntimeError) as caught:
            _holding_itself(TOKEN)

        assert holding(caught.value, TOKEN) == [f"{FILE}:_holding_itself.session_token"]


# ---------------------------------------------------------------- an entered exception


def _refusal(
    *, cause: BaseException | None = None, context: BaseException | None = None
) -> RuntimeError:
    """A refusal that was never raised, so no frame is on it, linked to `cause` and `context`."""
    refusal = RuntimeError("refused")
    refusal.__cause__ = cause
    refusal.__context__ = context
    return refusal


class TestAnEnteredExceptionIsCheckedAsAValue:
    """A reporter writes the message of every exception in the chain, so a credential in the
    `args` or an attribute of one is as exposed as one in a frame local. None of the exceptions
    here was raised, so no frame holds the credential and only the value check can find it."""

    @pytest.mark.parametrize(
        "kind", [ValueError, KeyError, OSError], ids=lambda kind: kind.__name__
    )
    def test_the_exception_passed_in_is_checked_and_named_by_its_type(
        self, kind: type[Exception]
    ) -> None:
        found = holding(kind(TOKEN), TOKEN)

        assert found == [f"(raised):{kind.__name__}"]

    def test_its_cause_is_checked(self) -> None:
        assert holding(_refusal(cause=ValueError(TOKEN)), TOKEN) == [RAISED_VALUE_ERROR]

    def test_its_context_is_checked(self) -> None:
        assert holding(_refusal(context=ValueError(TOKEN)), TOKEN) == [RAISED_VALUE_ERROR]

    def test_its_context_is_checked_when_from_none_hid_it_from_the_display(self) -> None:
        refusal = _refusal(context=ValueError(TOKEN))
        refusal.__suppress_context__ = True

        assert holding(refusal, TOKEN) == [RAISED_VALUE_ERROR]

    def test_a_group_member_is_checked(self) -> None:
        """The group's own `args` list its members, so the group is a hit as well as the member."""
        group = ExceptionGroup("refused", [ValueError(TOKEN)])

        assert holding(group, TOKEN) == [RAISED_GROUP, RAISED_VALUE_ERROR]

    def test_a_member_of_a_group_inside_a_group_is_checked(self) -> None:
        group = ExceptionGroup("outer", [ExceptionGroup("inner", [ValueError(TOKEN)])])

        assert holding(group, TOKEN) == [RAISED_GROUP, RAISED_VALUE_ERROR]

    def test_an_exception_held_only_by_a_frame_local_is_checked_when_it_is_entered(self) -> None:
        """Beside the frame local that holds it, the exception is entered, and entered once."""
        with pytest.raises(RuntimeError) as caught:
            _refuse(ValueError(TOKEN))

        assert holding(caught.value, TOKEN) == [RAISED_VALUE_ERROR, f"{FILE}:_refuse.inner"]

    def test_an_instance_attribute_is_checked(self) -> None:
        assert holding(_refusal(cause=_carrying(TOKEN)), TOKEN) == ["(raised):Carrying"]

    @platform_lacks_if(sys.version_info < (3, 11), reason="add_note is Python 3.11 and later")
    def test_a_note_is_checked(self) -> None:
        noted = ValueError("refused")
        cast("Any", noted).add_note(TOKEN)

        assert holding(_refusal(cause=noted), TOKEN) == [RAISED_VALUE_ERROR]

    def test_a_secret_str_in_the_args_is_not_a_hit(self) -> None:
        assert holding(_refusal(cause=ValueError(SecretStr(TOKEN))), TOKEN) == []

    def test_an_ignored_object_in_the_args_is_not_a_hit(self) -> None:
        carrier = Opaque(TOKEN)

        assert holding(ValueError(carrier), TOKEN) == [RAISED_VALUE_ERROR]
        assert holding(ValueError(carrier), TOKEN, ignore=[carrier]) == []

    def test_an_ignored_exception_is_not_a_hit_as_a_value_but_is_still_entered(self) -> None:
        leaked = _leaked(lambda: ValueError(TOKEN))

        assert holding(leaked, TOKEN) == [RAISED_VALUE_ERROR, LEAKY]
        assert holding(leaked, TOKEN, ignore=[leaked]) == [LEAKY]

    def test_an_entered_exception_is_read_no_deeper_than_a_local_is(self) -> None:
        """The exception is one level, as it is when a frame local holds it. The token is in an
        `Opaque` because the depth limit does not bound the text of a list."""
        within = ValueError("refused", buried(TOKEN, MAX_DEPTH - 1))
        beyond = ValueError("refused", buried(TOKEN, MAX_DEPTH))

        assert holding(within, TOKEN) == [RAISED_VALUE_ERROR]
        assert holding(beyond, TOKEN) == []


# ---------------------------------------------------------------- the matrix


class TestCookieRefusals:
    @pytest.mark.anyio
    @pytest.mark.parametrize("label", COOKIE_ROWS)
    async def test_no_frame_holds_the_session_token(self, label: str) -> None:
        verifier, connection, model, store = cookie_row(label)

        error = await refused(verifier, connection, model=model)

        assert holding(error, TOKEN, ignore=[connection, store]) == []

    @pytest.mark.anyio
    @pytest.mark.parametrize("label", COOKIE_ROWS)
    async def test_no_frame_holds_the_whole_cookie_value(self, label: str) -> None:
        """The signature is credential material too: it is what makes a stolen token usable."""
        verifier, connection, model, store = cookie_row(label)

        error = await refused(verifier, connection, model=model)

        assert holding(error, COOKIE_VALUE, ignore=[connection, store]) == []


NO_USER = {
    "store miss": "the store answers no session, so no user is ever read",
    "store raises": "the store raises before it answers anything",
}
"""The rows whose store holds no user, each saying why (`tests/user_half.py`)."""

_BEFORE_THE_STORE = (
    "refused before the store is asked, so no user is in reach: a guard against a change that"
    " would look the session up before the cookie's own checks, not a proof of any drop"
)

GUARDS = {
    "malformed value": _BEFORE_THE_STORE,
    "duplicate cookie name": _BEFORE_THE_STORE,
    "bad signature": _BEFORE_THE_STORE,
    "origin cross-site": _BEFORE_THE_STORE,
    "origin absent": _BEFORE_THE_STORE,
    "websocket origin cross-site": _BEFORE_THE_STORE,
    "websocket origin absent": _BEFORE_THE_STORE,
    "double submit header absent": _BEFORE_THE_STORE,
    "double submit header forged": _BEFORE_THE_STORE,
}
"""The rows that refuse before any user is read. They are kept as guards and counted in no
tally of rows that prove a drop; nothing short of reordering the verifier gives one a reason to
fail. `NO_USER`'s two rows are the same: their store answers no user at all."""

PROOFS = {
    "expired": "the record, its user in it, is read and refused: `_resolved` and `check_expiry`"
    " drop it (the token's drops, which carry the user's too)",
    "banned": "the user is read and refused: `check_ban` drops it",
    "parse_user failure": "the user is read and refused: `parse_user` and `_session` drop it",
}
"""The rows that refuse after the user was read: each fails if a drop on its path is undone."""


def needled_row(label: str) -> tuple[CookieVerifier, Any, Any, Store]:
    """`cookie_row(label)`, its stored user's payload carrying both user needles."""
    verifier, connection, model, store = cookie_row(label)
    if store.session is not None:
        store.session = with_needled_user(store.session)
    return verifier, connection, model, store


class TestCookieRefusalsHoldNoUser:
    """The same matrix, for the user half: every frame, the dispatcher's and the test's own, and
    nothing a frame holds may carry the stored user's email or name (`tests/user_half.py`)."""

    def test_every_row_is_a_guard_a_proof_or_carries_no_user(self) -> None:
        kinds = (set(GUARDS), set(NO_USER), set(PROOFS))

        assert sorted(label for kind in kinds for label in kind) == sorted(COOKIE_ROWS)

    @pytest.mark.parametrize("label", COOKIE_ROWS)
    def test_every_row_carries_the_user_or_says_why_not(self, label: str) -> None:
        _verifier, _connection, _model, store = needled_row(label)
        user = None if store.session is None else store.session.user

        assert carries_the_user(user) is (label not in NO_USER)

    @pytest.mark.anyio
    @pytest.mark.parametrize("label", COOKIE_ROWS)
    async def test_no_frame_holds_the_user(self, label: str) -> None:
        verifier, connection, model, store = needled_row(label)

        error = await refused(verifier, connection, model=model)

        assert [
            where
            for needle in USER_NEEDLES.values()
            for where in holding(error, needle, ignore=[connection, store])
        ] == []


# ---------------------------------------------------------------- the WebSocket handshake


class TestWebSocketHandshake:
    """A handshake carries no `method` at all, so `requires_check` is forced on by the scope type
    (`CsrfFacts.websocket`) rather than chosen by a method test. It is therefore the CSRF refusal
    a method-driven matrix cannot reach - and the frames it lands in are the ones that hold the
    victim's live session token, on a request a cross-site page opened."""

    @pytest.mark.anyio
    @pytest.mark.parametrize("label", WEBSOCKET_ROWS)
    async def test_the_handshake_is_refused_as_a_csrf_failure(self, label: str) -> None:
        """Asserted separately from frame-cleanliness: a row that stopped being a CSRF refusal
        would still walk clean, and would be pinning nothing."""
        verifier, connection, model, _store = cookie_row(label)

        error = await refused(verifier, connection, model=model)

        assert isinstance(error, CsrfFailure)

    @pytest.mark.parametrize("label", WEBSOCKET_ROWS)
    def test_the_scope_is_what_forces_the_check(self, label: str) -> None:
        """The instrument for the rows above: the snapshot has no method and checks anyway."""
        verifier, connection, _model, _store = cookie_row(label)
        captured = CsrfFacts.from_connection(connection, policy=verifier.csrf)

        assert captured.method is None
        assert captured.websocket is True
        assert captured.requires_check is True


# ---------------------------------------------------------------- the third-party contract


class Careless:
    """A third-party policy that refuses while its own frame still holds the session token."""

    required_header = None

    def check(self, facts: CsrfFacts, session_token: str) -> None:
        raise CsrfFailure(reason="refused, and the token is still in this frame")


@pytest.mark.anyio
async def test_a_policy_that_does_not_scrub_is_visible_to_the_walker() -> None:
    """The library cannot scrub a frame it does not own, which is why `CsrfPolicy.check` says so.

    A third-party policy that raises while still holding `session_token` puts the victim's live
    token on the traceback from *its* frame. This is that hazard, demonstrated - and the reason
    the protocol docstring makes the `finally` an obligation rather than a suggestion. Everything
    the library owns on that same traceback is clean, which is what makes the remaining frame
    attributable.
    """
    store = Store(session=stored_session())
    verifier = CookieVerifier(secret=SECRET, store=store, csrf=Careless(), secure_cookies=False)
    connection = request("POST", cookies=[f"{COOKIE_NAME}={COOKIE_VALUE}"])

    error = await refused(verifier, connection)

    assert holding(error, TOKEN, ignore=[connection, store]) == [f"{FILE}:check.session_token"]


def test_the_store_protocol_is_still_what_the_fakes_implement() -> None:
    """The fakes here stand in for a real store; if they drifted, every row above would be a lie."""
    assert isinstance(Store(), SessionStore)
