"""What `RemoteVerifier` tells an operator when `get-session` cannot be used: one line per cause.

An auth server that is down, or answers something that is no session, refuses every request, and
the `reason` of the refusal reaches only a handler the deployment wrote. So the verifier says it
in the log, through the latch the session stores use (`stores/outage.py`): once for each cause,
until a call completes. Here a cause also waits `REPEAT_AFTER` seconds from its last line. A full
queue, or a cookie that makes the auth server answer `500`, can alternate with calls that
complete, and a client can choose to send such a cookie, so without the wait the line could come
at the request rate.

A call completed when the auth server answered with something this library can use: a session, or
the `null` that says there is none. A cookie answered from the negative cache was no call.

A cause is a phrase of this library's own, with at most a status number or an error's class name
in it. Nothing of the request, of the answer or of an error's text is handed to this module.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from .frameless import frameless
from .stores.outage import MAX_REPORTED_KINDS, Admission, OutageLatch

logger = logging.getLogger("fastapi_better_auth")

REPEAT_AFTER = 60.0
"""Seconds from a cause's line before the same cause can have another."""


class UpstreamOutage:
    """The causes one verifier has reported. Each verifier has its own upstream, so its own latch.

    Args:
        uri: The pinned get-session URI, built from the operator's configuration.
        clock: The verifier's monotonic clock.
    """

    __slots__ = ("_latch", "_uri")

    def __init__(self, *, uri: str, clock: Callable[[], float]) -> None:
        self._uri = uri
        self._latch = OutageLatch(repeat_after=REPEAT_AFTER, clock=clock)

    def failed(self, cause: str) -> None:
        """Say that a request is refused for `cause`, unless it has been said; never raise.

        Best effort, as `report_once`: a clock, a log filter or a handler that raises may not
        replace the refusal the caller is about to raise.
        """
        try:
            admission = self._latch.admit(cause)
            if admission is Admission.REPORT:
                logger.warning(
                    "get-session at %s could not be used: %s. Every request that meets this is"
                    " refused as AuthServiceUnavailable. The same cause is logged again only after"
                    " a call has completed, and no more than once in %d seconds.",
                    self._uri,
                    cause,
                    REPEAT_AFTER,
                )
            elif admission is Admission.OVERFLOW:
                logger.warning(
                    "get-session at %s could not be used in more than %d distinct ways. Further"
                    " causes are not logged until a call has completed and %d seconds have passed.",
                    self._uri,
                    MAX_REPORTED_KINDS,
                    REPEAT_AFTER,
                )
        except Exception as unsaid:  # noqa: BLE001 - reporting may not change the answer
            frameless(unsaid)

    def completed(self) -> None:
        """The auth server answered with something this library can use."""
        self._latch.rearm()
