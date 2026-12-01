"""Whether an upstream `get-session` body is literally `null`, as a bool an assertion can print.

A session body carries the session token, and a failing `assert json.loads(resp.text) is None`
prints the body it parsed into the CI log of a public repository. Callers bind this bool to a bare
name and assert that, so the failing operand is `False` and not the body. The hook in
`conftest.py` keeps argument and local lines out of a CI traceback, not an operand line, so the
bool is still what keeps the body out.

Standard library only: `test_conformance` imports it and must import cleanly on the 0.1.0 wheel.
"""

from __future__ import annotations

import json


def is_null_body(text: str) -> bool:
    """`True` only for JSON `null`. A body that is not JSON raises: it is neither answer."""
    return json.loads(text) is None
