"""Which Better Auth versions this build was driven against, readable at runtime."""

from __future__ import annotations

VERIFIED_BETTER_AUTH: tuple[str, ...] = (
    "1.6.30",
    "1.7.1",
    "1.7.5",
    "1.7.6",
    "1.7.28",
    "1.7.29",
    "1.7.31",
    "1.7.32",
)
"""The Better Auth versions this release was **tested against**, oldest first, newest last.

Not a support matrix and not a promise: Better Auth publishes no wire-format stability
contract, and the cookie HMAC, the session-store layout and the JWT plugin's claims have all
moved across minor releases. Every version named here is one the conformance suite is actually
run against - the same list the weekly canary sweeps, minus its npm dist-tags (`latest`,
`release-1.6` and `beta`), which are not versions and so name something different every week. A version
absent from this tuple is untested here, which is not the same as broken.

**The newest entry is the version the gating lane runs on every pull request.** It is what
`latest` named when the pin was last moved. The canary sweeps it as a pinned entry beside the
`latest` tag itself, so it stays tested after the tag moves on. A release can be cut after `latest`
has moved again: the canary runs that version too, under the tag, and COMPATIBILITY.md records
which version the tag named.

**Advisory, and it can only ever be advisory.** Nothing in Modes A or B has a path to the
version the Node process is really running: Mode A reads a database or a Redis key, Mode B
verifies offline against a cached key set, and neither asks the server anything. So this
answers "what was this build verified against?" and never "what is deployed?". What it is for
is the other half of that comparison - log it at startup beside the Better Auth version your
own deployment pins, and a bump that outran this library shows up in a boot log and in code
review rather than in a support ticket:

    logger.info("better-auth verified against %s", VERIFIED_BETTER_AUTH)

`tests/test_verified_better_auth.py` keeps it equal to the canary workflow's matrix, in
version order, a superset of every version COMPATIBILITY.md's better-auth table names, and
inclusive of the conformance harness's own pin, so the four cannot be edited out of sync.
"""
