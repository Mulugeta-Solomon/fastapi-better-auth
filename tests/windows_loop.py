"""The one report a Windows event loop makes about itself that must not fail a test.

Python's Windows loop keeps a read on a socket of its own, so that another thread can wake it.
`run_until_complete` cancels that read as it returns, and the next call starts a new one. Rarely
a read ends with WinError 995 ("operation aborted") and is not seen as cancelled, and the loop
hands that to its exception handler (python/cpython#83191). anyio's test runner starts the loop
again for each fixture and test, keeps every exception handed to the handler and raises it, so
the report fails whichever fixture or test was there.

It is not ours: the read, its cancel and the report are all CPython's, and it has been seen on a
bare `asyncio.ProactorEventLoop`. Dropping the report changes nothing about the read: reported or
not, CPython starts no new one until the loop's next start.

Still reported, to the same handler as before: everything that is not all three of this message,
an exception whose type is exactly `ConnectionResetError`, and WinError 995. That includes any
other failure of the same read. The dropped report reaches no handler, a test's own included.

`conftest.py` installs this once, on the loop's class, so that it covers every such loop in the
test process, whoever makes it. `tests/test_windows_self_pipe.py` proves it.
"""

from __future__ import annotations

import asyncio
import sys
from typing import Any

SELF_PIPE_MESSAGE = "Error on reading from the event loop self pipe"
"""CPython's own words, in `asyncio/proactor_events.py`."""
ERROR_OPERATION_ABORTED = 995


def is_aborted_self_pipe_read(context: dict[str, Any]) -> bool:
    """Whether an exception handler's `context` is the report described above."""
    exception = context.get("exception")
    return (
        context.get("message") == SELF_PIPE_MESSAGE
        and type(exception) is ConnectionResetError
        and getattr(exception, "winerror", None) == ERROR_OPERATION_ABORTED
    )


def drop_aborted_self_pipe_reads() -> None:
    """Keep that one report from the handler of every Proactor loop. Does nothing off Windows."""
    if sys.platform == "win32":
        original = asyncio.ProactorEventLoop.call_exception_handler

        def call_exception_handler(
            self: asyncio.ProactorEventLoop, context: dict[str, Any]
        ) -> None:
            if not is_aborted_self_pipe_read(context):
                original(self, context)

        asyncio.ProactorEventLoop.call_exception_handler = call_exception_handler
