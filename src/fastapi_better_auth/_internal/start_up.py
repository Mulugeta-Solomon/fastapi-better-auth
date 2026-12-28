"""What the start-up work of the verifiers shares: how long one service may keep it waiting."""

from __future__ import annotations

START_UP_LIMIT = 30.0
"""Seconds `prepare()` waits for a session store or a key set before it says that none answered.

Not a lookup's own deadline: at a start-up the connection is new, a SQL store reads its schema
first, and a database that sleeps when nobody asks has to wake. But a start that hangs is worse
than one that fails, and neither a connection that is accepted and never answered nor a `Transport`
of one's own has to have a limit.
"""
