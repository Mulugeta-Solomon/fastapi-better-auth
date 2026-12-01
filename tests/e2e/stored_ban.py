"""The ban verdict a stored session document's own user earns: `check_ban` on its `user` half.

The live ban case asks whether the bridge judges a session by the user the Redis document carries
or by the database row a ban was written to. This answers the first, from the raw bytes Redis
holds, so the bridge is compared with the document and not with what its own store returned.

Imports library internals that post-date 0.1.0: a live module imports this inside its guard.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi_better_auth import SessionRevoked
from fastapi_better_auth._internal.refusal_clock import RefusalClock, check_ban
from fastapi_better_auth._internal.stores.session_document import USER_KEY, parse_stored_user

SUBJECT = "the stored document"
"""What a parse warning names; never the document, which carries the session token."""
OWNER = "document_admits"
JSON_STRINGIFY = (",", ":")
"""`json.dumps` separators that give `JSON.stringify`'s output: no space after either."""


def document_admits(document: bytes) -> bool:
    """Whether `check_ban` admits the user `document` carries, on the real clock.

    A user half the bridge could not parse has no ban verdict: that raises, so a case built on it
    fails instead of passing on a guess."""
    user: dict[str, Any] = json.loads(document)[USER_KEY]
    stored = parse_stored_user(user, SUBJECT)
    assert stored is not None, "the stored document's user does not parse"
    try:
        check_ban(stored, SUBJECT, RefusalClock(None, owner=OWNER))
    except SessionRevoked:
        return False
    return True


def rewritten(document: bytes, **user: Any) -> bytes:
    """`document` re-encoded as `JSON.stringify` encodes, with `user` laid over its user half.

    With no field it is the control: the same document through this encoder, so a refusal of the
    banned copy is the ban and not the re-encoding. The session half is never touched."""
    stored: dict[str, Any] = json.loads(document)
    changed = {**stored, USER_KEY: {**stored[USER_KEY], **user}}
    return json.dumps(changed, separators=JSON_STRINGIFY, ensure_ascii=False).encode()
