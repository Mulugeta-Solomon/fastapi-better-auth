# Contributing

After reading this page you can set up the project, run every check CI runs, run the live
conformance tests, and prepare a change the way the maintainer reviews it.

## Setup

The project uses [uv](https://docs.astral.sh/uv/). `pyproject.toml` pins the uv version
(`[tool.uv] required-version`), and the build backend `uv_build` is pinned to the same release
line, so use a uv inside that range. The range starts at the uv Dependabot ships, not at the
newest one: uv refuses to run outside it, and Dependabot cannot update the Python dependencies
with a uv older than the floor. A test holds that version and fails if the floor rises past it,
so read Dependabot's own pin again before you raise either. Install the locked development
environment:

```bash
uv sync --locked
```

`--locked` fails if `uv.lock` does not match `pyproject.toml`, instead of quietly updating it. If
you change a dependency, run `uv lock` and commit `uv.lock` with the change.

## The checks

Run all of these before you open a pull request. CI runs the same lint, format, type, test and
build checks on every pull request and every push to `main`, and it also installs with
`uv sync --locked`.

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest -q
uv build
```

- `pyright` runs in strict mode over `src/`, `tests/` and `.github/scripts/`.
- `pytest -q` runs the unit tests. Warnings are errors (`filterwarnings = ["error", ...]` in
  `pyproject.toml`).
- Many tests run on both anyio backends, asyncio and trio.
- `tests/test_readme.py` runs every Python example in `README.md`, `COMPATIBILITY.md` and
  `docs/*.md`. If you change an example, run it. An example that cannot run offline (it needs a
  database, a network or your own application) goes in a `text` block, not a `python` block.
- `tests/test_doc_links.py` checks that every link in the README and `docs/` resolves. Links in
  `README.md` must be absolute `https://` URLs, because PyPI renders the README and relative links
  break there. Links between `docs/` pages are relative.
- `uv build` builds the wheel and the sdist. The README is the package's long description.
- A skipped test is green, so every skip goes through `tests/skips.py` and says which of three
  kinds it is (`tests/test_skip_sites.py` fails on a raw `pytest.skip`, `importorskip` or skip
  mark anywhere else). **The environment is incomplete** (a driver or test dependency is not
  installed, a helper cannot be imported, the harness cannot be reached): when `CI` is set to
  anything but empty, `0`, `false`, `no` or `off`, this fails and names what is missing; locally
  it skips. **The build under test predates the feature** (the canary runs today's live tests
  against the published wheel) and **the interpreter or platform lacks it** skip everywhere.

CI also runs the unit tests on every supported Python version, on macOS and Windows, against the
lowest declared dependency versions, and on the next Python pre-release (advisory only). See
`.github/workflows/test.yml` and [COMPATIBILITY.md](COMPATIBILITY.md).

## The live conformance tests

The tests marked `e2e` and those marked `mysql` run against real Better Auth servers. Both are
excluded by default (`addopts = "-m 'not e2e and not mysql'"` in `pyproject.toml`), so
`uv run pytest -q` never needs Docker.

The servers are defined in `harness/docker-compose.yml`: Better Auth on Node with Postgres, and
optional profiles for Redis secondary storage, the strict `bearer` posture, a rate-limited
`get-session`, and `postures`, which runs the production cookie settings, the `customSession`
plugin and the two servers whose database generates serial or uuid ids. Start every profile, as CI
does, then run the marked tests:

```bash
docker compose -f harness/docker-compose.yml --profile redis --profile strict --profile throttled --profile postures up --build -d --wait
uv run pytest -m e2e -q
docker compose -f harness/docker-compose.yml --profile redis --profile strict --profile throttled --profile postures down -v
```

`harness/docker-compose.yml` runs the default backend line, Postgres 18 and Redis 8.10. CI also
runs every test on the other lines listed in [COMPATIBILITY.md](COMPATIBILITY.md#backend-lines).
To run one of them locally, add its override file after the base file in the `up` command, for
example the held older line:

```bash
docker compose -f harness/docker-compose.yml -f harness/backends/postgres-17-redis-7.4/docker-compose.yml --profile redis --profile strict --profile throttled --profile postures up --build -d --wait
```

The `pytest` and `down` commands stay the same. Compose takes the project name from the first
file's directory, so a command that names only the base file still reaches the same containers.

The host port of each service, and its default, is in `harness/docker-compose.yml`. Every port is
published on `127.0.0.1` only. If a default port is taken on your machine, set the matching
`HARNESS_*_PORT` variable (for example `HARNESS_POSTGRES_PORT`) before both commands: Compose and
the tests read the same variables. The tests can also be pointed at other servers with
`HARNESS_URL`, `REDIS_HARNESS_URL`, `STRICT_HARNESS_URL`, `THROTTLED_HARNESS_URL`,
`COOKIES_HARNESS_URL`, `PRESERVE_HARNESS_URL`, `CUSTOM_SESSION_HARNESS_URL`, `SERIAL_HARNESS_URL`,
`UUID_HARNESS_URL`, `HARNESS_POSTGRES_URL`, `HARNESS_SERIAL_POSTGRES_URL`,
`HARNESS_UUID_POSTGRES_URL` and `HARNESS_REDIS_URL` (defaults in `tests/e2e/conftest.py`). A Postgres
volume created before the serial and uuid databases existed lacks them: take the harness down with
`down -v` once. Locally, a test whose profile is not running is skipped with a reason; in CI it
fails. `harness/README.md` describes each server.

### The tests on MySQL

The tests marked `mysql` have a harness of their own, `harness/mysql/docker-compose.yml`, and need
the drivers in the `mysql` dependency group:

```bash
uv sync --locked --group mysql
docker compose -f harness/mysql/docker-compose.yml up --build -d --wait
uv run --no-sync pytest tests/e2e -m mysql -q
docker compose -f harness/mysql/docker-compose.yml down -v
```

The test command is the one CI runs. A later `uv sync --locked` without the group takes the drivers
out again.
Its three ports are `HARNESS_MYSQL_PORT`, `HARNESS_AUTH_MYSQL_PORT` and
`HARNESS_AUTH_MYSQL_SERIAL_PORT`. A live module on MySQL is named `test_mysql_*.py` and has the
`mysql` marker and not `e2e`; `tests/test_harness_mysql.py` holds that.

### Writing a live test

The live tests hold session cookies and tokens, and CI logs are public, so a failing live test must
not print one.

- **Bind a verdict to a bare name before you assert it.** Write
  `accepted = upstream_accepts(base, cookie, token)` and then `assert accepted`. A failing
  `assert upstream_accepts(base, cookie, token) == expected` prints both operands, and the
  arguments of the call inside them.
- **Describe a response with `response_note(resp)`** from `tests/e2e/response_note.py`:
  `assert resp.status_code == 200, response_note(resp)`. It says the status and, from 400 up,
  upstream's error code, and never a body or a header. `tests/test_live_assertion_messages.py`
  fails on an assertion message that reads `.text`, `.content`, `.headers`, `.cookies`, `.json()`
  or `json.loads`.
- **Under `CI`, a failing live test prints no argument values and no locals.** Fixtures and helpers
  carry cookies and tokens as arguments, and pytest's default traceback prints the arguments of the
  first and last frame (`-l` prints every local, `--full-trace` the arguments of every frame).
  When `CI` is set, a hook in `tests/e2e/conftest.py` turns the default and the long style into
  the short one and switches locals and the full trace off for a live test's failure. Without `CI`
  the output is unchanged. `tests/test_live_tracebacks.py` proves it, and
  `tests/e2e/test_traceback_hygiene.py` proves it again on the pytest the canary's published-wheel
  legs install.
- **The hook does not cover** assertion operands, assertion messages, exception text or captured
  log sections. Where pytest's short test summary lists failures, it prints a failing assertion's
  message and operands a second time. Those are the test's own job, which is what the first two
  points are for. Nothing here makes live output free of credentials.

## How to make a change

- **A bug fix starts with a failing test.** Commit the test that reproduces the bug, see it fail,
  then fix the code. The pull request says which test failed before the fix.
- **Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/):**
  `<type>: <description>`, where the type is one of `feat`, `fix`, `refactor`, `docs`, `test`,
  `chore`, `perf` or `ci`.
- **A change a user can observe adds a line to [CHANGELOG.md](CHANGELOG.md)** under "Unreleased",
  in the same pull request. If it changes what a user must do when upgrading, the line goes under
  "Upgrade notes".
- **A change in behaviour updates its `docs/` page in the same pull request.** The docs describe
  the `main` branch.
- **A change to the public surface updates `tests/public_surface.json`.** The file records, for
  every name in `__all__`, its parameters, defaults, annotations, methods, attributes, model
  fields and error responses, and `tests/test_public_surface.py` fails when the package differs
  from it, naming each difference. If the change is meant, rewrite the file with
  `uv run python .github/scripts/public_surface.py`, commit it with the change and add the
  changelog line; a removed or renamed name or parameter, or a changed default, goes under
  "Upgrade notes".
- **`main` is protected.** Every change arrives through a pull request, and nobody can push to
  `main` directly. A pull request is merged with a merge commit (squash and rebase are switched
  off), and only when the required checks pass: every unit lane on a released Python version,
  `pyright`, the lowest-versions lane and the live conformance lane (which includes one run of
  the live tests with the declared floors installed, on the default backend line). If you rename
  or remove a CI job, the list of required checks in the repository settings must change in the
  same sitting.
- **Security problems** are reported privately; see [SECURITY.md](SECURITY.md).

## When Better Auth changes a file this library reads

Every canary run that sweeps compares the built Better Auth files this library reads with
`.github/upstream-baseline.json`; [COMPATIBILITY.md](COMPATIBILITY.md#better-auths-own-files)
says what is watched and why. When one changed on a released line, an issue named for that line
is open on `main`, and that run's summary holds the diff. Then:

1. Read what moved, in the run's summary or in full on your machine. `diff` refuses to run inside
   GitHub Actions, because it prints upstream text:

   ```bash
   python .github/scripts/upstream_files.py diff --tag latest
   ```

   `--package better-auth --path dist/db/internal-adapter.mjs` narrows it to one file, and
   `--from 1.7.28 --to 1.7.29` compares two versions instead of the tag and its baseline.
2. If anything this library depends on moved, write it down in
   [COMPATIBILITY.md](COMPATIBILITY.md) under a "Between X and Y" heading, as the existing ones
   are, citing the file and the lines at the version you read. A change that breaks a behaviour
   needs its fix or its test in the same pull request.
3. Record what you have seen, naming the tag the issue is for:

   ```bash
   python .github/scripts/upstream_files.py baseline latest
   ```

   With no tag names it records every tag as it resolves now, and prints each one that moved since
   the last record: recording a release marks it as seen, so read what moved first. This command
   is the only writer of the baseline; never edit the file by hand.
4. Commit the baseline and the COMPATIBILITY.md change in one pull request. The comparison runs
   on the weekly canary and on days Better Auth publishes, so the issue closes at the next such
   run after the merge, or when the canary is dispatched by hand on `main`.

Closing the issue by hand does not stop it: the next run that compares opens it again, until the
baseline is recorded.

A change on `beta` files no issue: it is in the run's summary, for when you want to know what is
coming, and a `beta` that cannot be compared is a warning and a line in the summary, nothing more.
If the job could not compare a released line, or was cancelled before it finished (most likely by
its time limit), its own issue says so, and the job's error names the cause.

A built Better Auth file newly cited in a document, in `src/` or in a test fails
`tests/test_upstream_watch_list.py` until it has a line in `.github/scripts/upstream_watch_list.py`,
watched or excluded, with its reason. A newly watched file changes what the baseline must hold, so
record the baseline again in the same pull request, with no tag names. A baseline that lacks the
new file cannot be rewritten in part: `baseline latest` against one is refused and leaves the file
as it was. With no tag names every tag is recorded as it resolves now, and the command prints each
one that moved. Recording a tag that moved says that release was seen, so read it first
(`diff --from <recorded> --to <new>`) and do step 2 for it.

Moving the Better Auth pin in `harness/auth-server/package.json` past the version the baseline holds
for `latest` fails `tests/test_upstream_baseline_pin.py`: the pin may not run ahead of what the
baseline has seen. Read what moved first (`diff --from <recorded> --to <new>`), do step 2 for it,
record the baseline (`baseline latest`), and commit it in the same pull request as the pin. The
baseline may be newer than the pin, and then the test passes.

## When the canary reports a Dependabot run

Dependabot's own update runs are listed in Actions as "Dependabot Updates", and a failed one turns
nothing red. Every canary run reads the last 21 days of them, from the start of that day in UTC, and
keeps two kinds of issue on `main`. "Dependabot's scheduled run failed: `<ecosystem>` in
`<directory>`" means the latest scheduled run for that ecosystem and directory failed (a run for
named dependencies never counts, for or against): open the run the issue links, read its log, and
fix the cause. It also means that a configured ecosystem and directory had none completed in that
window: that issue links no run, so look at the repository's Dependabot page and at its block in
`.github/dependabot.yml`. An open issue keeps the text it was filed with, also when the one state
turns into the other: the latest canary run says which it is now. It closes by itself at the next
canary run after a later scheduled run of that ecosystem and directory passes; closing it by hand
does not stop it, because the next run files it again while that is still so.
"Dependabot's own runs cannot be checked" means the job could not read them (GitHub's answer was
not what it must be, no scheduled run completed in the window, or the job was cancelled, most
likely by its time limit): read that job's error in the canary run. It closes at the next run that
can read them.

## How a release happens

The maintainer releases. The steps:

1. A release pull request sets the new version in both `pyproject.toml` (`version`) and
   `src/fastapi_better_auth/__init__.py` (`__version__`), and updates the package's own entry in
   `uv.lock`. A unit test fails if `__version__` and the installed package version differ. The
   same pull request renames the changelog's "Unreleased" section to the version and its date.
2. After it is merged, the maintainer can rehearse the release: run the `release` workflow by hand
   on `main` (Actions, "release", "Run workflow"). It does everything except publish. A tag and a
   PyPI version can never be reused, so a workflow problem is better found here.
3. The maintainer publishes a GitHub release with the tag `vX.Y.Z` on the merge commit. A `v*` tag
   cannot be moved or deleted afterwards.
4. Publishing the release runs `.github/workflows/release.yml`. It refuses a tag whose commit is
   not on `main`, runs the whole test workflow for that commit (the live conformance lane
   included), builds with `uv build --no-sources`, and refuses to continue if the tag does not
   equal the built wheel's version or if the wheel does not ship `py.typed`. Only then does it
   upload to PyPI, with Trusted Publishing from the `pypi` environment. No API token is stored
   anywhere.
5. After the upload, the maintainer runs the `canary` workflow by hand on `main` (Actions,
   "canary", "Run workflow") with `wheel-version` set to the version just published. Each
   published-wheel leg waits for the index to serve that version: it installs, reads the version
   it got and tries again every 30 seconds, for up to ten minutes. A stale index did serve the
   older wheel three minutes after 0.8.0 was uploaded. If the index still serves the older wheel
   after that, everything is as before: the published-wheel legs fail before their tests, the
   report fails with one error naming both versions, and no issue is filed; wait a few minutes
   and run it again. The canary
   keeps one pending run per branch, so a dispatched run can be cancelled when another canary
   run queues behind it; if the step-5 run shows as cancelled, dispatch it again. The weekly
   canary also tests the published wheel, without that check.
6. The "Last green on the published wheel" column of [COMPATIBILITY.md](COMPATIBILITY.md) is
   updated by hand from the run in step 5, never from a run whose published-wheel legs installed
   another version.
