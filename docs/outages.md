# Outages

After reading this page you can tell when a verifier cannot use the service it depends on, send one
alert when that begins and one all-clear when it is over, and know what this does not see.

## What it answers

A database, a key set or a Better Auth server that cannot be used turns requests into refusals:
`AuthServiceUnavailable`, which a client sees as the uniform `401`, or as a `503` with
[the opt-in](errors.md#answering-503-while-the-auth-service-is-down). `auth.outages()` tells your
application about it:

```text
>>> auth.outages()
(Outage(credential_source='cookie:__Secure-better-auth.session_token',
        since=datetime.datetime(2026, 12, 25, 9, 0, 4, tzinfo=datetime.timezone.utc),
        last=datetime.datetime(2026, 12, 25, 9, 2, 31, tzinfo=datetime.timezone.utc),
        refusals=112),)
```

A verifier is listed once it has refused with `AuthServiceUnavailable` at least **three times, one
after another, over at least 30 seconds**, with no session verified in between. It stays listed
until it verifies a session. These two numbers are fixed. If you want to wait longer, compare
`last - since` yourself. Both are times of the wall clock, so a clock that is set in between
changes the difference.

| Field | What it says |
|---|---|
| `credential_source` | Which verifier, by the label it declares. |
| `since` | When the first of these refusals was made. Aware, in UTC. |
| `last` | When the latest counted one was made. Aware, in UTC. It says how fresh the entry is. |
| `refusals` | How many were counted. See [What is counted](#what-is-counted). |

Ask when you like. The answer is read from memory: nothing is awaited, no service is called, and
asking changes nothing. **Empty means "no lasting refusals". It does not mean "healthy".**

## One alert and one all-clear

This task looks every 30 seconds. It sends one alert when it finds a verifier listed, and one
all-clear when that outage is over. An outage that is listed and over between two looks is not seen.

```python
import asyncio
import contextlib
import logging
from collections.abc import AsyncGenerator

import anyio
from fastapi import FastAPI

from fastapi_better_auth import BetterAuth, JwtVerifier, Outage

logger = logging.getLogger("myapp.auth")

LOOK_EVERY = 30.0
SEND_WITHIN = 10.0

auth = BetterAuth(verifiers=[JwtVerifier(base_url="https://auth.example.com")])


async def send(text: str) -> None:
    """Put your own pager, chat or mail call here."""
    logger.error("%s", text)


async def delivered(text: str) -> bool:
    """Whether `send` took the message. One that it did not take is tried at the next look."""
    try:
        with anyio.fail_after(SEND_WITHIN):
            await send(text)
    except Exception:
        logger.exception("an outage message was not sent; it is tried again at the next look")
        return False
    return True


async def tell_changes(told: dict[str, Outage]) -> None:
    """Send what has changed since the last look. `told` holds what an alert was sent for."""
    listed = {outage.credential_source: outage for outage in auth.outages()}
    for source, outage in list(told.items()):
        now = listed.get(source)
        if now is not None and now.since == outage.since:
            told[source] = now  # the same outage, still going on
            continue
        text = f"{source}: verifies again. Last refusal seen {outage.last:%Y-%m-%d %H:%M} UTC"
        if await delivered(text):
            del told[source]
    for source, outage in listed.items():
        if source not in told or told[source].since != outage.since:
            text = f"{source}: refusing, no session since {outage.since:%Y-%m-%d %H:%M} UTC"
            if await delivered(text):
                told[source] = outage


async def watch() -> None:
    told: dict[str, Outage] = {}
    while True:
        await asyncio.sleep(LOOK_EVERY)
        try:
            await tell_changes(told)
        except Exception:
            logger.exception("a look for outages failed; the next one is made as usual")


def ended(task: asyncio.Task[None]) -> None:
    """The task ended, and not because the application stops."""
    error = None if task.cancelled() else task.exception()
    logger.critical("nobody watches for outages until the next restart", exc_info=error)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    await auth.startup()
    watching = asyncio.create_task(watch())
    watching.add_done_callback(ended)
    try:
        yield
    finally:
        watching.remove_done_callback(ended)
        while not watching.done():  # Python 3.10 can lose a cancellation, so it is sent again
            watching.cancel()
            await asyncio.wait([watching], timeout=1)


app = FastAPI(lifespan=lifespan)
```

- **A message that cannot be sent is tried again.** A message counts as sent only when `send` has
  returned. If `send` raises, or takes longer than `SEND_WITHIN`, that is logged and the same message
  is tried at the next look, so one that did arrive can arrive twice. The other messages of this look
  are still sent, each after at most `SEND_WITHIN` for the one before it. If the outage is over
  before its alert was taken, nothing more is sent, not even an all-clear.
- **Every outage has its own pair.** An outage is told from the next one by its `since`. If an
  all-clear cannot be sent and the verifier fails again, both messages are tried, the all-clear
  first. Once the new alert was taken, the old all-clear is given up: it would no longer be true.
- **The task does not die unseen.** An error in a look is logged, and the task goes on. If the task
  ends in some other way, `ended` logs one `CRITICAL` line, and the application goes on serving.
- **The application stops cleanly.** The lifespan cancels the task and waits for it.
- **`told` is lost with the process.** After a restart during an outage, the alert comes a second
  time. If the outage ends while the application restarts, no all-clear comes. Do not hand `told` over
  to the new process: that one has counted nothing yet, so the task would send an all-clear while the
  outage goes on.

`await auth.startup()` is what `lifespan=auth.lifespan` would run. In this example it fetches the key
set; see [Mode B](mode-b-jwt.md#start-up), and for the others [Mode A](mode-a-cookie.md#start-up) and
[Mode C](mode-c-remote.md#startup-probe). Pass this `lifespan` in its place: with the other one the task
never starts, and nothing says so. An application that is mounted in another one does not run its
lifespan at all, so there the task belongs in the outer application's.

## Several workers

Each process has a state of its own, and knows only the requests it answered itself. So with four
workers, the task above runs four times and can send four alerts. A worker that gets no request
lists nothing.

With more than one worker, do not send from the task. Export a number from each process, for example
`len(auth.outages())` with the process id as a label, and let your monitoring alert on the
**largest** one. It is back at zero when every worker has verified a session again, or was replaced.

Two `BetterAuth` objects in one process also have a state each, even if they share a verifier.

## What is counted

- Only what a verifier answers. `current_session`, `optional_session`, `require`,
  `require_membership`, WebSocket routes and a bridge from `BetterAuth.from_env()` all count. An
  `AuthServiceUnavailable` raised by a `require` rule or a `require_membership` lookup of your own
  does not: its verifier had just verified the session.
- Only a verified session ends an entry. A miss, an expired session, a banned user, a bad credential,
  a cancelled request and every other error change nothing. They do not count, and they end
  nothing.
- **"One after another"** means that a refusal counts only if its request began after the last
  counted one ended. Lookups that wait together and fail together count once. So an entry needs
  three waits: with every lookup running into a `lookup_timeout` of 5 seconds it comes after about
  35 seconds, and with 60 seconds after about three minutes.
- **`refusals` says that there were enough.** It is not the number of requests refused, and it cannot
  be compared between two causes. While Mode C holds back after a `429`, for example, a request is
  refused at once, so nearly every one of them counts.
- Before a verifier is listed, a gap of more than two hours between two refusals starts the count
  again. Three quick refusals today and one tomorrow are not an outage of a day. Once listed, only a
  session ends the entry.

## What it does not do

- **It does not see a store that answers some requests and refuses others.** Each session it verifies
  ends the entry. Watch the share of refused requests in your own request metrics.
- **It does not know that an outage is over before the next session is verified.** A quiet service
  stays listed until then; `last` says how old the entry is. Keep the last entry you saw if you want
  the length of the outage afterwards, as `told` does above.
- **It does not see an outage nobody meets.** If a load balancer takes the instance out after ten
  seconds of refusals, no more requests come and nothing is listed. With fewer than one request in
  two hours, nothing is ever listed.
- **It does not see a store that hangs with `lookup_timeout=None`.** Nobody is refused then, so
  nothing is counted.
- **It does not see callers that give up first.** If your own deadline is shorter than
  `lookup_timeout`, the lookup is cancelled, and a cancelled lookup is not a refusal.
- **In Mode B, it does not see an outage of the key set while a key set is on hand.** Tokens with a
  known key go on verifying for up to `max_stale`, and each one ends the entry. The `WARNING` for
  each failed fetch does not depend on this; see [Logging](logging.md#what-is-logged).
- **It does not say why.** The cause is in the log line of the verifier; see
  [Logging](logging.md#what-is-logged).
- **In Mode C without `secret=`, an entry can come from one client.** A client can send a cookie that
  makes the auth server fail. Three such requests over 30 seconds, with no signed-in user in
  between, make an entry, and the next signed-in user ends it. With `secret=`, the signature is
  checked first. One `429` from the auth server can refuse every request for up to 60 seconds, which
  is also enough for an entry.

## Where not to use it

- **Not on a public page.** An entry says that a uniform `401` was really "unavailable", which this
  library does not tell clients. It would also let a client watch what its own requests do. Show it
  on private pages only.
- **Not in a readiness or liveness check.** An instance that is taken out gets no more requests, so
  it verifies no session and its entry never ends.
