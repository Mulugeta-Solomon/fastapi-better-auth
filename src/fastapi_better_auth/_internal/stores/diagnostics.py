"""What an operator is told about a store, no line of it carrying a credential."""

from __future__ import annotations

import logging

from ..best_effort import best_effort
from ..once import Once
from ..reasons import class_name, fingerprint, safe_label

logger = logging.getLogger("fastapi_better_auth")

MAX_REPORTED_COLUMNS = 12


def unusable(kind: str, why: str, subject: str) -> None:
    """A stored record this store refuses to believe, named by fingerprint and never by value.

    The subject is a session token or a user id - both credential-adjacent, both on their way
    into an operator's log - so it goes through `fingerprint` (D-018). `why` is written by this
    package, never by the data.
    """
    try:
        named = fingerprint(subject)
        with best_effort:
            logger.warning(
                "stored %s is unusable (%s); answering a miss [%s]",
                safe_label(kind),
                why,
                named,
            )
    finally:
        # An interrupt while the line is written leaves through this frame and every caller's, and
        # a reporter that captures frame locals reads them there.
        subject = ""


def lookup_failed(driver_error: str, sqlstate: str | None, marker: str) -> None:
    """A lookup the store could not complete, reported once per kind (R47, R47a).

    Two callers: the SQL stores, for a statement the database refused, and `CookieVerifier`, for
    anything else a store raised untranslated. Everything on the line is chosen here or by them -
    a class name, a validated SQLSTATE and the subject's fingerprint (`marker`, never the subject).
    The error's own text never reaches it: SQLAlchemy puts the bound token there (A1).
    """
    logger.warning(
        "session store lookup could not complete (%s, SQLSTATE %s); every lookup failing"
        " this way answers AuthServiceUnavailable, and this line is not repeated for it until"
        " a lookup completes [%s]",
        safe_label(driver_error),
        "none" if sqlstate is None else sqlstate,
        marker,
    )


def lookup_kinds_suppressed(limit: int) -> None:
    """The one notice that a latch has reached its cap and is holding further kinds back.

    Constant text and one constant number: nothing from the failure that tripped it reaches the
    line, because the kinds past the cap are exactly the ones this line exists not to report.
    """
    logger.warning(
        "session store lookups are failing in more than %d distinct ways since the last lookup"
        " that completed; further kinds are not reported until a lookup completes",
        limit,
    )


def drifted(table: str, missing: tuple[str, ...]) -> None:
    """Columns better-auth's own schema has that this database does not.

    Loud on purpose, and once per store for the same table and columns (`CoreStore._drift_once`)
    rather than once per request: it means the upstream schema has moved, or a migration did not
    finish, and the fields those columns feed will be absent from every record this store answers
    with until it does.
    """
    named = ", ".join(safe_label(column) for column in missing[:MAX_REPORTED_COLUMNS])
    with best_effort:
        logger.warning(
            "table %s is missing better-auth columns this store reads: %s;"
            " the fields they feed will be absent from every record",
            safe_label(table),
            named,
        )


def created_ahead(minutes: int) -> None:
    """A stored session whose zoneless `createdAt`, read as UTC, lies in the future.

    Constant text and one constant number. No token, no id and no time from the row is handed
    here, so `fingerprint` and `safe_label` have nothing to do; the fault is the deployment's, not
    one session's. Once per store (`CoreStore._ahead_once`).
    """
    with best_effort:
        logger.warning(
            "a stored session's createdAt has no time zone and, read as UTC, lies more than"
            " %d minutes in the future. Expiry and bans are then wrong by the same amount. Run the"
            " Better Auth server with TZ=UTC and, on MySQL, use the same time_zone on both"
            " connections. Sessions stored before that change keep the old time. See"
            ' "Stored times" in docs/stores.md.',
            minutes,
        )


def unread_impersonator(once: Once, stored: object, read: str | None) -> None:
    """Say once for each store that an `impersonatedBy` is there and no id was read from it.

    Nobody is refused for it: the field is provenance and no permission. But `None` also says that
    nobody is impersonating, and here somebody may be. Blank text names nobody, so it is silent like
    a NULL. `stored` is the value as the database or the document has it, and only its type is said.
    """
    try:
        if read is not None or stored is None or (isinstance(stored, str) and not stored.strip()):
            return
        kind = class_name(type(stored))
        if once.fire():
            with best_effort:
                logger.warning(
                    "a stored session has an impersonatedBy that this store cannot read as a user"
                    " id: a value of the type %s. No session is refused for it, and its"
                    " impersonated_by is None, as if nobody were impersonating. This line is"
                    " written once for each store.",
                    safe_label(kind),
                )
    finally:
        stored = read = None  # as `unusable`


def bound_not_below_deadline(bound: float, lookup_timeout: float) -> None:
    """A SQL store's statement bound that the request's deadline gets to first (#206).

    True of both stores: one cancels its call at the deadline and one cannot, and in neither
    does the bound end the statement before the request is refused.
    """
    logger.warning(
        "CookieVerifier: the store's statement_timeout (%s seconds) is not below"
        " lookup_timeout (%s seconds), so the request deadline can refuse a slow lookup"
        " before the server's timeout ends its statement. Set statement_timeout below"
        " lookup_timeout, or raise lookup_timeout.",
        bound,
        lookup_timeout,
    )


def spelled_twice(table: str, read: str, other: str) -> None:
    """Two columns of one table that may be the same field of Better Auth's, which refuses nobody.

    The second may be left over, a copy, or the application's own, and nothing in the table says
    which, so the line does not either. Once per store, when the schema is read and both tables are
    accepted. Three names of tables and columns, nothing from a row.
    """
    with best_effort:
        logger.warning(
            "two columns of table %s may hold the same thing, %s and %s. This store reads the first"
            " and takes the second for a column of your own. If Better Auth writes the second,"
            " remove the first.",
            safe_label(table),
            safe_label(read),
            safe_label(other),
        )
