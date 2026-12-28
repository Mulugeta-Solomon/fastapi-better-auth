"""The README is executable, or it is a lie nobody notices.

Documentation drifts silently: a factory grows a keyword, a name moves, a route stops being
refused — and the snippet that taught every reader how to use the library keeps rendering
perfectly on PyPI while describing an API that no longer exists. This file removes the silence.
Every python fence in the shipped documents - the README, COMPATIBILITY.md and every page under
`docs/` - is extracted, executed as a module of its own, and the
applications those snippets build are driven over the wire: the protected route has to answer 401
to a forged credential, and the document has to publish the bearer scheme `/docs` needs before it
can show an Authorize button. Executing a snippet proves it parses; asking it for a refusal proves
it is the real API doing real enforcement. "Every" is enforced by a census wider than the
extractor's own gate, so a fence spelled some other way fails loudly instead of vanishing.

The documented routes come in two shapes and both are driven. A secured **GET** is a bearer route,
so it is probed with a forged token. A secured **POST** is a cookie route — cookie modes are
documented on unsafe methods on purpose, because that is where their CSRF policy earns its place —
so it is probed with a forged session cookie, same-origin so the probe reaches the credential
rather than stopping at a 403. Without that half, a cookie-mode quickstart could document a route
this page never once asked to refuse anything.

Nothing here touches the network, and that is asserted rather than assumed: every snippet
refuses its credential on shape alone, before a key set or a get-session call is ever wanted, and
`refuse_network` records any fetch the shipped transport attempts anyway — asserted per route, so
a snippet that reaches upstream to decide a forgery names the route it did it from.
"""

from __future__ import annotations

import functools
import json
import pathlib
import re
import sys
import types
import urllib.parse
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, NamedTuple, cast

import anyio
import httpx
import httpx2
import pytest
from fastapi import FastAPI, testclient
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine

import fastapi_better_auth
from fastapi_better_auth import (
    BetterAuth,
    CookieVerifier,
    OriginCheck,
    Session,
    SessionError,
    SharedSecret,
    User,
)
from tests.cookies import COOKIE, FakeStore, sign, stored_session
from tests.cookies import SECRET as COOKIE_SECRET
from tests.cookies import http as cookie_request
from tests.cookies import run as run_cookie_mode
from tests.fakes import TestClient


class Heading(NamedTuple):
    """A heading line on one page. Headings repeat across pages, so the page is part of the key."""

    document: pathlib.Path
    text: str


ROOT = pathlib.Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
DOCS = ROOT / "docs"
DOC_PAGES = tuple(sorted(DOCS.glob("*.md")))
"""Every page under `docs/`, found by glob, so a page added later is executed the day it lands."""
DOCUMENTS = (README, ROOT / "COMPATIBILITY.md", *DOC_PAGES)

FENCE = "```"
PYTHON_FENCE = "```python"

BEARER_NAME = "BetterAuthBearer"
BEARER_DEFINITION = {"type": "http", "scheme": "bearer"}
BEARER_REQUIREMENT: list[dict[str, list[str]]] = [{BEARER_NAME: []}]

UNAUTHENTICATED = {"detail": "Not authenticated"}
FORGED = ("not-a-jwt", "a.b.c")
"""Two credentials refused on shape alone — before a `kid`, and so before any key set."""

ALLOWED_ORIGIN = "https://app.example.com"
"""The one origin every cookie-mode snippet on the page allows.

A cookie mode checks CSRF *before* it looks at the credential, so a cross-site probe would be a
403 and would prove nothing about the cookie behind it. The forged-cookie probe is therefore sent
same-origin, and a snippet that allowed some other origin fails here rather than passing on a 403.
"""

COOKIE_SCHEME = "BetterAuthCookie"
"""The OpenAPI key of an application's only cookie scheme, whatever that cookie is called."""

COOKIE_NAMES = ("better-auth.session_token", "__Secure-better-auth.session_token")
"""Both spellings of the one cookie Better Auth sets.

A verifier accepts exactly one of them — the `__Secure-` form by default, the plain one under
`secure_cookies=False` — and ignores the other, so presenting both is how the probe stays correct
whichever a snippet configures. They are different names, so this is never a duplicate cookie.
"""

FORGED_COOKIES = ("not-a-signed-cookie", "forged.short", "forged." + "A" * 43 + "=")
"""Three forged session cookies, refused without asking anyone: no signature separator at all, a
signature of the wrong length, and a well-formed envelope whose HMAC does not verify."""

BASE_URL = "https://auth.example.com"
KEY_SET_ADDRESS = f"{BASE_URL}/api/auth/jwks"
BROKEN_SNIPPET = "```python\nfrom fastapi_better_auth import BetterAuht\n```\n"

TESTING_HEADING = Heading(DOCS / "testing.md", "## Override the session dependency")
CLOCK_HEADING = Heading(DOCS / "testing.md", "## Moving the verifier's clock")
HTTP_CLIENTS = ("httpx", "httpx2")
"""The two libraries a bare `fastapi-better-auth-bridge` install has neither of (#65)."""

FACTORY = "create_app"
FACTORY_SETTINGS = "Settings"
OFFLINE_DATABASE_URL = "sqlite+aiosqlite://"
"""What the lane hands a documented factory: an engine that builds on every lane with no server.

The page names no driver; the lane picks the one the dev group installs everywhere. The forged
cookies are refused at the signature, so the store behind it is never asked anything.
"""
LANE_SECRET = "readme-lane-secret-that-signs-nothing-it-is-shown"
FACTORY_FAKE_ID = "u-factory-fake"
FACTORY_HEADING = Heading(DOCS / "mode-a-cookie.md", "## With an application factory")

UNOPENED_SPELLINGS = ("```py", "~~~python", "```python3", "   ```python")
"""Fence openers a reader calls python and `snippets` does not open. None may be silent."""

FENCE_OPENER = re.compile(r"^[ \t]*(?:`{3,}|~{3,})[ \t]*py", re.IGNORECASE | re.MULTILINE)
"""Deliberately looser than the extractor's gate: a backtick *or* tilde run, indented or not,
whose info string starts with `py`. A closing fence carries no info string and never matches."""


def refusal_names() -> tuple[str, ...]:
    """Every exported name of a refusal — the words a response body may never contain.

    Read off `__all__` rather than listed here, so a subclass added later is covered the day it
    is exported instead of the day somebody remembers this file.
    """
    found: list[str] = []
    for name in fastapi_better_auth.__all__:
        member: object = getattr(fastapi_better_auth, name)
        if isinstance(member, type) and issubclass(member, SessionError):
            found.append(name)
    return tuple(found)


REFUSAL_NAMES = refusal_names()


def python_fence_openers(text: str) -> int:
    """Count every fence a reader would call a python block, however it is spelled."""
    return len(FENCE_OPENER.findall(text))


class Snippet(NamedTuple):
    """One fenced python block, and where a failure should send the reader."""

    document: str
    line: int
    code: str

    @property
    def id(self) -> str:
        return f"{self.document}:L{self.line}"

    @property
    def module_name(self) -> str:
        """The name the snippet runs under: unique per document and line, a valid identifier."""
        return "doc_snippet_" + re.sub(r"[^0-9A-Za-z]", "_", self.document) + f"_{self.line}"


def document_name(path: pathlib.Path) -> str:
    """The path a reader would open: relative to the repository, or the bare name outside it."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def snippets(path: pathlib.Path) -> tuple[Snippet, ...]:
    """Every ```python fence in one document, in the order it is read on the page."""
    found: list[Snippet] = []
    opened: int | None = None
    body: list[str] = []
    name = document_name(path)
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.rstrip()
        if opened is None:
            if stripped == PYTHON_FENCE:
                opened, body = number, []
            continue
        if stripped == FENCE:
            found.append(Snippet(document=name, line=opened, code="\n".join(body) + "\n"))
            opened = None
            continue
        body.append(line)
    assert opened is None, f"{name}: a python fence opened at line {opened} is never closed"
    return tuple(found)


ALL_SNIPPETS = tuple(snippet for path in DOCUMENTS for snippet in snippets(path))


def closes(line: str, heading: str) -> bool:
    """Whether `line` is a heading at `heading`'s level or above: a `##` section ends at the next
    `##`, a `###` subsection at the next `###` or `##`. A page's one `#` is its title, above every
    section, so it never closes one - and a `# comment` inside a fence must not either."""
    level = len(heading) - len(heading.lstrip("#"))
    return any(line.startswith("#" * depth + " ") for depth in range(2, level + 1))


def fences_under(heading: Heading) -> tuple[Snippet, ...]:
    """One page's python fences between `heading` and the next heading closing it, in page order.

    The heading must appear on its page exactly once: a guard that matched the first of two
    would quietly read the wrong section the day a page grew a second heading with that text.
    """
    lines = heading.document.read_text(encoding="utf-8").splitlines()
    where = document_name(heading.document)
    count = lines.count(heading.text)
    assert count == 1, f"{where}: {heading.text!r} appears {count} times, not once"
    index = lines.index(heading.text)
    end = next(
        (
            number
            for number, line in enumerate(lines[index + 1 :], index + 2)
            if closes(line, heading.text)
        ),
        len(lines) + 1,
    )
    return tuple(
        snippet
        for snippet in ALL_SNIPPETS
        if snippet.document == where and index + 1 < snippet.line < end
    )


def run(snippet: Snippet) -> dict[str, Any]:
    """Execute one snippet in a namespace of its own, and hand back what it defined.

    Compiled with `dont_inherit=True`: a reader's module does not have this file's
    `from __future__ import annotations`, so the snippet must not run under it either.

    Run as a real module, registered in `sys.modules` while its top level executes, because a
    reader's file is one: pydantic 2.14 looks the module up by `__name__` when a generic model
    is parametrized at module level. Unregistered afterwards, success or failure, so no
    snippet outlives its run or is found by the next one. The name carries the document as well
    as the line, so two pages with a fence on the same line never share one.
    """
    name = snippet.module_name
    assert name not in sys.modules, f"{name} is already a module; snippets must not nest"
    module = types.ModuleType(name)
    code = compile(snippet.code, f"<{snippet.id}>", "exec", dont_inherit=True)
    sys.modules[name] = module
    try:
        # The source is this repository's own documentation, and running it IS the test.
        exec(code, module.__dict__)  # noqa: S102
    finally:
        del sys.modules[name]
    return module.__dict__


def factory_apps(namespace: Mapping[str, Any]) -> tuple[FastAPI, ...]:
    """The application a fence's `create_app(settings)` builds from the lane's own settings.

    A factory fence has no module-level app to find, so the lane calls the factory the way a
    reader's test suite does. Its `Settings` fields are named here: renaming one is a loud
    `TypeError`, and renaming the factory is caught by the factory rung's own census.
    """
    factory = namespace.get(FACTORY)
    settings = namespace.get(FACTORY_SETTINGS)
    if not callable(factory) or not isinstance(settings, type):
        return ()
    built = factory(
        settings(
            database_url=OFFLINE_DATABASE_URL,
            better_auth_secret=SharedSecret(LANE_SECRET),
            front_end_origin=ALLOWED_ORIGIN,
        )
    )
    assert isinstance(built, FastAPI), f"{FACTORY} built a {type(built).__name__}"
    return (built,)


def apps_in(namespace: Mapping[str, Any]) -> tuple[FastAPI, ...]:
    found = tuple(value for value in namespace.values() if isinstance(value, FastAPI))
    return found + factory_apps(namespace)


def secured_paths(document: Mapping[str, Any], method: str = "get") -> tuple[str, ...]:
    """The operations of one method the published document says need a credential."""
    paths: Mapping[str, Any] = document.get("paths", {})
    found: list[str] = []
    for path, operations in paths.items():
        operation: Mapping[str, Any] = operations.get(method, {})
        if "security" in operation:
            found.append(path)
    return tuple(found)


def secured_routes(document: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """Every secured `(method, path)` of the two methods the page documents routes on."""
    return tuple(
        (method, path) for method in ("get", "post") for path in secured_paths(document, method)
    )


def forged_cookie_header(value: str) -> str:
    """One `Cookie` header carrying the forgery under both spellings of the session cookie."""
    return "; ".join(f"{name}={value}" for name in COOKIE_NAMES)


def rewrites_refusals(app: FastAPI) -> bool:
    """Whether this snippet registered a handler of its own over the refusal family.

    A snippet that reshapes the body owns the body, so the default-body pin cannot apply to it —
    but the property that pin was protecting still has to, in the shape the snippet chose.
    """
    return any(
        isinstance(key, type) and issubclass(key, SessionError) for key in app.exception_handlers
    )


VOLATILE_HEADERS = frozenset({"date"})
"""Header names a client cannot read a refusal's class out of, whatever they say."""


def whole_answer(response: httpx2.Response) -> tuple[int, bytes, frozenset[tuple[str, str]]]:
    """Everything a caller receives, reduced to what two refusals could differ by.

    Bodies are the obvious oracle and the only one a body comparison catches. A handler that
    puts the class in a *header* — its own, or an extra one merged into `headers=` — answers
    with two identical bodies and two distinguishable responses, so the property is the whole
    response: the status, the body, and every header pair that is not volatile.
    """
    headers = frozenset(
        (name.lower(), value)
        for name, value in response.headers.multi_items()
        if name.lower() not in VOLATILE_HEADERS
    )
    return response.status_code, response.content, headers


def assert_one_answer(refusals: Sequence[httpx2.Response], where: str) -> None:
    """A snippet's own envelope, held to what the default response gives for free.

    An envelope handler is where the uniform 401 goes to die: read `type(exc).__name__` or
    `exc.reason` into the answer and an unauthenticated caller can sort "expired" from "forged"
    from "no such session", which is the whole oracle this library exists to remove. Anonymous
    versus forged is the pair that proves it, because those are two different exception classes
    and every other 401 sits between them; the challenge has to survive the rewrite as well,
    since a handler that forgets `headers=` silently drops it.
    """
    for response in refusals:
        assert response.status_code == 401, where
        assert response.headers["www-authenticate"] == "Bearer", where
        named = [name for name in REFUSAL_NAMES if name in response.text]
        assert named == [], f"{where}: the response body names {named}"
    # Counted before the assertion so a failure reports the count and never dumps the responses.
    distinguishable = len({whole_answer(response) for response in refusals})
    assert distinguishable == 1, f"{where}: {distinguishable} distinguishable responses"


@pytest.fixture
def snippet_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """What a reader's shell already has. `from_env()` reads exactly this one name."""
    monkeypatch.setenv("BETTER_AUTH_URL", BASE_URL)


@pytest.fixture
def refuse_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record — and refuse — any fetch the shipped transport attempts.

    A snippet that reached upstream would make this file a networked test pretending to be a
    unit one: green on a laptop, hanging in CI. Patching the client the snippets actually build
    catches that at the one boundary it can happen through, and leaves sockets alone, which the
    event loop underneath `TestClient` needs for itself.
    """
    attempted: list[str] = []

    def refused(_self: object, _method: str, url: str, **_kwargs: object) -> object:
        attempted.append(url)
        raise AssertionError(f"a snippet fetched {url}; snippets must not need the network")

    monkeypatch.setattr(httpx.AsyncClient, "stream", refused)
    return attempted


@pytest.fixture
def refuse_database(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record — and refuse — any connection a documented engine tries to open.

    The factory fence builds a real `AsyncEngine`; construction is offline, a checkout is not.
    Refused at `AsyncEngine.connect`, the one door both the store's discovery and its lookups use.
    """
    attempted: list[str] = []

    def refused(engine: AsyncEngine) -> object:
        attempted.append(engine.url.drivername)
        raise AssertionError("a snippet opened a database connection; snippets must not need one")

    monkeypatch.setattr(AsyncEngine, "connect", refused)
    return attempted


def test_the_docs_pages_are_in_the_census() -> None:
    """`docs/` is where most snippets live; a glob that found nothing would run none of them."""
    assert DOC_PAGES, "docs/ holds no pages"
    assert set(DOC_PAGES) <= set(DOCUMENTS)
    assert sum(1 for snippet in ALL_SNIPPETS if snippet.document.startswith("docs/")) >= 10


def test_every_python_fence_in_the_documents_is_extracted() -> None:
    """The census of what a reader calls a python block, against what the extractor opened.

    An extractor that quietly found nothing would make every other test in this file pass on an
    empty parameter list, which is the failure mode that looks exactly like success.
    """
    for path in DOCUMENTS:
        text = path.read_text(encoding="utf-8")
        assert len(snippets(path)) == python_fence_openers(text), path.name
    assert len(ALL_SNIPPETS) >= 3


@pytest.mark.parametrize("opener", UNOPENED_SPELLINGS)
def test_a_python_fence_the_extractor_will_not_open_is_never_silent(
    opener: str, tmp_path: pathlib.Path
) -> None:
    """The census has to be wider than the gate, or a variant spelling escapes both.

    `snippets` opens one spelling on purpose — a exact ```` ```python ```` line — because an
    extractor that guesses would start executing prose. The hazard is a fence a *reader* calls
    python that the extractor never opens: it would be missed by the extraction and by the guard
    above at once, with no signal anywhere. Counting openers more loosely than they are opened is
    what turns that silence into a failure.
    """
    document = tmp_path / "VARIANT.md"
    document.write_text(f"{opener}\nimport fastapi_better_auth\n```\n", encoding="utf-8")

    assert python_fence_openers(document.read_text(encoding="utf-8")) == 1
    assert snippets(document) == ()


def test_the_extractor_catches_a_snippet_that_stopped_working(tmp_path: pathlib.Path) -> None:
    """Prove the instrument: a document that lies has to fail here, not slip through."""
    broken = tmp_path / "BROKEN.md"
    broken.write_text(BROKEN_SNIPPET, encoding="utf-8")

    extracted = snippets(broken)

    assert len(extracted) == 1
    with pytest.raises(ImportError):
        run(extracted[0])


MODULE_LEVEL_GENERIC = """\
import sys

from fastapi_better_auth import Session, User


class Member(User):
    pass


MemberSession = Session[Member]
importable = sys.modules[__name__].__dict__ is globals()
"""
"""What a reader's module does at top level: parametrize a generic model, and be importable.

Pydantic 2.14 registers a module-level `Session[Member]` in `sys.modules[__name__]`, so a
snippet that runs in a namespace no module owns fails where the reader's file would not.
"""


def test_a_snippet_runs_as_an_importable_module_and_leaves_none_behind() -> None:
    snippet = Snippet(document="RUNNER.md", line=1, code=MODULE_LEVEL_GENERIC)
    before = set(sys.modules)

    namespace = run(snippet)

    assert namespace["importable"] is True
    assert set(sys.modules) - before == set()


def test_a_snippet_that_fails_leaves_no_module_behind() -> None:
    snippet = Snippet(document="RUNNER.md", line=2, code="raise RuntimeError('fence')")
    before = set(sys.modules)

    with pytest.raises(RuntimeError, match="fence"):
        run(snippet)

    assert set(sys.modules) - before == set()


@pytest.mark.parametrize("snippet", ALL_SNIPPETS, ids=[snippet.id for snippet in ALL_SNIPPETS])
@pytest.mark.usefixtures("snippet_environment")
def test_every_snippet_runs(
    snippet: Snippet, refuse_network: list[str], refuse_database: list[str]
) -> None:
    """Construction and route registration are the whole of what a snippet may do."""
    run(snippet)

    assert refuse_network == []
    assert refuse_database == []


def test_the_testing_recipe_runs_on_an_install_with_no_http_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#65: a Mode A install carries neither HTTP client, and `## Testing` is where it lands.

    The recipe is about the override, not about a mode, so it has to construct on the bare
    install. Found by its heading, not by a line number: prose edited above the section moves
    every line, and a guard that quietly matched nothing would pass on an empty section. The
    clock subsection's fence is a test module - it imports `TestClient` - and has its own rung.
    """
    clock = fences_under(CLOCK_HEADING)
    found = [snippet for snippet in fences_under(TESTING_HEADING) if snippet not in clock]
    assert len(found) == 1, f"{TESTING_HEADING} holds {len(found)} recipe fences, not one"
    for library in HTTP_CLIENTS:
        monkeypatch.setitem(sys.modules, library, None)

    namespace = run(found[0])

    assert apps_in(namespace), "the recipe builds no application to override"
    assert isinstance(namespace.get("auth"), BetterAuth)


@pytest.mark.usefixtures("snippet_environment")
def test_the_applications_the_snippets_build_enforce_and_document_themselves(
    refuse_network: list[str], refuse_database: list[str]
) -> None:
    """The snippets are the real API, refusing real requests — not code that merely imports.

    A forged credential is the assertion that covers every route the documents show: it is a
    terminal 401 for `optional_session` exactly as it is for `current_session`, so the whole
    documented surface can be held to one wire shape. Anonymity is the half that differs, so it
    is asserted where it is decidable — some route among the snippets must refuse it.

    A secured POST is a cookie route, and it is driven with a forged cookie for the same reason:
    the page documents cookie modes on unsafe methods, so without this the only thing ever asked
    to refuse anything would be the bearer half. `refuse_network` is asserted per route as well as
    once at the end, because a cookie mode that had to *ask upstream* to reject a forgery would
    still answer 401 — the refusal would be right and the documented behaviour ("refused locally,
    before any upstream call") would be false. `refuse_database` is the same instrument for a
    documented engine: a factory fence owns a real one, and a forgery must never check it out. What
    a documented lifespan asks before the first request is not a request's, and is held apart: a
    fence with a bearer verifier asks for its key set there, and starts although nobody answers.

    A snippet that registers a handler over the refusal family owns the body and is held to the
    property the default body carries for free instead: anonymous and forged answered
    byte-identically, the challenge still on the response, and no exception class named in it.
    The page teaches that shape, so the page has to be the thing that proves it.
    """
    published: list[Mapping[str, Any]] = []
    anonymous: list[int] = []
    refused_posts: list[str] = []
    enveloped: list[str] = []
    starting: dict[str, list[str]] = {}

    for snippet in ALL_SNIPPETS:
        for app in apps_in(run(snippet)):
            rewritten = rewrites_refusals(app)
            with TestClient(app) as client:
                if refuse_network:
                    starting[snippet.document] = refuse_network.copy()
                    refuse_network.clear()
                document: dict[str, Any] = client.get("/openapi.json").json()
                schemes: Mapping[str, Any] = document.get("components", {}).get(
                    "securitySchemes", {}
                )
                if BEARER_NAME in schemes:
                    published.append(schemes[BEARER_NAME])
                for path in secured_paths(document):
                    where = f"{snippet.id} GET {path}"
                    assert document["paths"][path]["get"]["security"] == BEARER_REQUIREMENT, where
                    refusals: list[httpx2.Response] = []
                    for credential in FORGED:
                        forged = client.get(path, headers={"Authorization": f"Bearer {credential}"})
                        assert forged.status_code == 401, where
                        assert forged.headers["www-authenticate"] == "Bearer", where
                        if not rewritten:
                            assert forged.json() == UNAUTHENTICATED, where
                        refusals.append(forged)
                    unauthenticated = client.get(path)
                    anonymous.append(unauthenticated.status_code)
                    if rewritten:
                        # The envelope rung lives here because every snippet that registers a
                        # handler documents GET routes. A cookie-mode POST snippet that registers
                        # one reddens the POST default-body pin below; extend the rung there then.
                        assert_one_answer([*refusals, unauthenticated], where)
                        enveloped.append(where)
                for path in secured_paths(document, "post"):
                    where = f"{snippet.id} POST {path}"
                    requirement = document["paths"][path]["post"]["security"]
                    assert requirement and all(len(r) == 1 for r in requirement), where
                    assert {COOKIE_SCHEME: []} in requirement, where
                    for cookie in FORGED_COOKIES:
                        headers = {
                            "Cookie": forged_cookie_header(cookie),
                            "Origin": ALLOWED_ORIGIN,
                        }
                        forged = client.post(path, headers=headers)
                        assert forged.status_code == 401, where
                        assert forged.headers["www-authenticate"] == "Bearer", where
                        assert forged.json() == UNAUTHENTICATED, where
                        assert refuse_network == [], where
                        assert refuse_database == [], where
                    refused_posts.append(where)
                assert refuse_network == [], f"{snippet.id}: a request asked the network"

    assert published, "no snippet builds an application that documents the bearer scheme"
    assert refused_posts, "no documented POST route was proven to refuse a forged cookie"
    assert enveloped, "no snippet documents a handler of its own over the refusal family"
    assert all(
        {key: definition[key] for key in BEARER_DEFINITION} == BEARER_DEFINITION
        and definition["description"]
        for definition in published
    )
    assert 401 in anonymous, "no documented route refuses an anonymous request"
    assert set(anonymous) <= {200, 401}
    assert starting == {"docs/outages.md": [KEY_SET_ADDRESS]}
    assert refuse_network == []
    assert refuse_database == []


@pytest.mark.usefixtures("snippet_environment")
def test_the_documented_fake_session_serves_the_snippets_own_routes(
    refuse_network: list[str],
) -> None:
    """The testing recipe, executed — because nothing else on the page may execute it.

    The fence teaches an override installed from a fixture and never at import, which is exactly
    what leaves it untested: every other rung here drives applications that still refuse, so
    `fake_session` and `with_fake_session` would ship as text, and a `Session(...)` or `User(...)`
    keyword the models never had would read perfectly on PyPI and fail in the reader's suite. This
    is the one place they run. The route is refused first, so the 200 that follows is the override
    and not a snippet that was already open; the map is cleared and it is refused again, which is
    the half the fence's teardown line promises. The served id is read off the session the fence
    itself builds — a literal here would keep passing against a recipe that had quietly stopped
    building the documented user. Secured routes of both documented methods are driven, because
    the recipe's own route is a cookie-mode `POST` (it builds on the bare install, #65).
    """
    driven: list[str] = []

    for snippet in ALL_SNIPPETS:
        namespace = run(snippet)
        install = namespace.get("with_fake_session")
        build = namespace.get("fake_session")
        if install is None or build is None:
            continue
        session: Any = anyio.run(build)
        for app in apps_in(namespace):
            with TestClient(app) as client:
                document: dict[str, Any] = client.get("/openapi.json").json()
                routes = secured_routes(document)
                for method, path in routes:
                    where = f"{snippet.id} {method.upper()} {path}"
                    assert client.request(method, path).status_code == 401, f"refused: {where}"
                install(app, namespace["auth"])
                for method, path in routes:
                    where = f"{snippet.id} {method.upper()} {path}"
                    served = client.request(method, path)
                    assert served.status_code == 200, where
                    assert served.json()["id"] == session.user.id, where
                    driven.append(where)
                app.dependency_overrides.clear()
                for method, path in routes:
                    where = f"{snippet.id} {method.upper()} {path}"
                    assert client.request(method, path).status_code == 401, f"cleared: {where}"

    assert driven, "no snippet documents a fake session for a route to be served under"
    assert refuse_network == []


def clock_fence_test(backend: str) -> Callable[[], object]:
    """The clock fence's one `test_` function, with its `TestClient` bound to `backend`.

    Counted, so a fence that grew a second test or lost its only one fails here rather than
    running nothing; and kept out of the rung's own frame, which then holds no fence literal.
    """
    found = fences_under(CLOCK_HEADING)
    assert len(found) == 1, f"{CLOCK_HEADING} holds {len(found)} python fences, not one"
    namespace = run(found[0])
    tests = [value for name, value in namespace.items() if name.startswith("test_")]
    assert len(tests) == 1, f"the clock fence defines {len(tests)} test functions, not one"
    # The class a reader imports, not the typed one the rest of this file uses.
    bound = functools.partial(testclient.TestClient, backend=backend)  # pyright: ignore[reportArgumentType]
    namespace["TestClient"] = bound
    return tests[0]


def test_the_clock_fence_turns_a_200_into_a_401(
    client_backend: str, refuse_network: list[str]
) -> None:
    """§Testing's clock subsection, run as the reader runs it: its one test function, called.

    The fence's own assertions are the property - served, then refused once `now` is moved past
    the thirty-minute session - so this rung makes sure they run, once per backend. A fence whose
    test stopped moving the clock, or whose verifier lost `now=`, fails its own second assert.
    """
    clock_fence_test(client_backend)()

    assert refuse_network == []


async def factory_fake_session() -> Session[User]:
    return Session(
        user=User(id=FACTORY_FAKE_ID),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        raw={"id": FACTORY_FAKE_ID},
    )


def override_through(app: FastAPI, auth: BetterAuth) -> None:
    """§Testing's recipe, with both keys a factory app's routes can hold."""
    app.dependency_overrides[auth.current_session()] = factory_fake_session
    app.dependency_overrides[auth.optional_session()] = factory_fake_session


def test_the_factory_app_is_overridden_through_the_instance_it_built(
    refuse_network: list[str], refuse_database: list[str]
) -> None:
    """§Testing's factory sentence, held against the Mode A page's own factory (#69).

    Two calls build two `BetterAuth` instances, and each memoizes its own dependencies: keys taken
    off the other call's instance override nothing, so a forged cookie is refused for real; keys
    taken off `app.state.auth` serve the fake session. Counted, so a renamed `create_app` fails
    here rather than dropping out of the lane. Asyncio only, as every store-backed lane is: the
    factory owns a SQLAlchemy `AsyncEngine`, an asyncio library.
    """
    built = [
        namespace
        for namespace in map(run, fences_under(FACTORY_HEADING))
        if factory_apps(namespace)
    ]
    assert len(built) == 1, f"{FACTORY_HEADING} holds {len(built)} fences defining {FACTORY}"
    (app,), (other,) = factory_apps(built[0]), factory_apps(built[0])
    assert app.state.auth is not other.state.auth
    headers = {"Cookie": forged_cookie_header(FORGED_COOKIES[-1]), "Origin": ALLOWED_ORIGIN}

    with TestClient(app) as client:
        routes = secured_routes(client.get("/openapi.json").json())
        override_through(app, other.state.auth)
        missed = [client.request(method, path, headers=headers) for method, path in routes]
        app.dependency_overrides.clear()
        override_through(app, app.state.auth)
        served = [client.request(method, path, headers=headers) for method, path in routes]

    assert routes, f"{FACTORY} documents no secured route"
    assert [answer.status_code for answer in missed] == [401] * len(routes)
    assert [answer.status_code for answer in served] == [200] * len(routes)
    assert all(FACTORY_FAKE_ID in answer.json().values() for answer in served)
    assert refuse_network == []
    assert refuse_database == []


SESSION_FACTS = Heading(DOCS / "sessions.md", "## What a verified session carries")
FORWARD = "revoke_upstream"
FORWARDED_NAME = "__Secure-better-auth.session_token"
FORWARDED_VALUE = "forwarded-session-token.c2lnbmF0dXJl%2Bc2lnbmF0dXJl%3D"
FORWARDED_TOKEN = "forwarded-session-token"
RECIPE_ORIGINS = (ALLOWED_ORIGIN, "https://admin.example.com", "http://localhost:5173")
"""The allowlist a real verifier admits the forwarded sessions under. More than one entry, so a
recipe that sent any one literal would send the wrong `Origin` for every other position."""
ADMITTED_TOKEN = "Kd7Qm2Xv9Lp4Rt1Yw6Nb3Hs8Cj5Fg0Az"
ADMITTED_COOKIE = urllib.parse.quote(sign(ADMITTED_TOKEN), safe="")
"""The browser's cookie as Better Auth sets it, percent-encoded - a recipe that decoded it would
forward something the verifier never accepted."""
EXPECTED_COOKIE = SecretStr(f"{COOKIE}={ADMITTED_COOKIE}")
EXPECTED_TOKEN = SecretStr(ADMITTED_TOKEN)

Forward = Callable[[httpx.AsyncClient, Session[User], SecretStr], Awaitable[httpx.Response | None]]


def forwarding_recipe() -> Forward:
    """The one fence under the session-facts heading, run, and the function it defines."""
    found = fences_under(SESSION_FACTS)
    assert len(found) == 1, f"{SESSION_FACTS} holds {len(found)} python fences, not one"
    recipe = run(found[0]).get(FORWARD)
    assert callable(recipe), f"the fence under {SESSION_FACTS} defines no {FORWARD}"
    return cast("Forward", recipe)


def verified(*, cookie: bool = True, origin: str | None = ALLOWED_ORIGIN) -> Session[User]:
    """A session shaped as Modes A and C build it, or as a GET or Mode B leaves it."""
    return Session(
        user=User(id="u1"),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        token=SecretStr(FORWARDED_TOKEN),
        cookie=(FORWARDED_NAME, SecretStr(FORWARDED_VALUE)) if cookie else None,
        origin=origin,
        raw={},
    )


async def forwarded(session: Session[User]) -> tuple[httpx.Response | None, list[httpx.Request]]:
    """Run the recipe against an upstream that records each request and says yes."""
    sent: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"status": True})

    assert session.token is not None
    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        response = await forwarding_recipe()(client, session, session.token)
    return response, sent


async def admitted_at(position: int) -> Session[User]:
    """The session a real `CookieVerifier` builds for a POST from `RECIPE_ORIGINS[position]`."""
    built = CookieVerifier(
        secret=COOKIE_SECRET,
        store=FakeStore(sessions={ADMITTED_TOKEN: stored_session(ADMITTED_TOKEN)}),
        csrf=OriginCheck(allowed_origins=list(RECIPE_ORIGINS)),
        secure_cookies=False,
    )
    connection = cookie_request(
        "POST", cookie=f"{COOKIE}={ADMITTED_COOKIE}", origin=RECIPE_ORIGINS[position]
    )
    session = await run_cookie_mode(built, connection)
    assert session is not None
    return session


async def admitted_and_forwarded(
    position: int,
) -> tuple[Session[User], httpx.Response | None, list[httpx.Request]]:
    session = await admitted_at(position)
    answer, sent = await forwarded(session)
    return session, answer, sent


def secrets_sent(request: httpx.Request) -> tuple[SecretStr, list[str], SecretStr]:
    """The forwarded cookie, the body's keys and its token - the two credentials masked, so a
    failing comparison renders `**********` rather than either value."""
    body = json.loads(request.content)
    return SecretStr(request.headers["cookie"]), sorted(body), SecretStr(body["token"])


@pytest.mark.parametrize("position", range(len(RECIPE_ORIGINS)), ids=RECIPE_ORIGINS)
def test_the_forwarding_recipe_sends_what_revoke_session_reads(position: int) -> None:
    """The cookie as accepted, the `Origin` the request matched, and `{token}` - nothing re-read.

    The session comes from a real verifier over a multi-entry allowlist, one request per entry,
    so a recipe that forwarded a literal instead of `session.origin` is wrong at every position
    but one.
    """
    session, answer, sent = anyio.run(admitted_and_forwarded, position)

    assert session.origin == RECIPE_ORIGINS[position], "the verifier matched another entry"
    assert answer is not None and answer.status_code == 200
    (request,) = sent
    assert request.method == "POST"
    assert str(request.url) == f"{BASE_URL}/api/auth/revoke-session"
    assert request.headers["origin"] == RECIPE_ORIGINS[position]
    cookie, keys, token = secrets_sent(request)
    assert cookie == EXPECTED_COOKIE
    assert keys == ["token"]
    assert token == EXPECTED_TOKEN


@pytest.mark.parametrize(
    ("cookie", "origin"),
    [(True, None), (False, None), (False, ALLOWED_ORIGIN)],
    ids=["a GET: no origin", "Mode B: neither", "no cookie"],
)
def test_the_forwarding_recipe_sends_nothing_without_a_cookie_and_a_matched_origin(
    cookie: bool, origin: str | None
) -> None:
    answer, sent = anyio.run(forwarded, verified(cookie=cookie, origin=origin))

    assert answer is None
    assert sent == []
