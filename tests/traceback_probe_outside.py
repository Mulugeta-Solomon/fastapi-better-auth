"""One failing test of the first shape, outside `tests/e2e/`: the hook there must not reach it.

NEVER COLLECTED: the file name matches neither `test_*.py` nor `*_test.py`. `tests/traceback_probes.py`
runs it by its path with `CI=true`, in one run with the live probe and after it, and expects the
argument values on the page, exactly as pytest prints them anywhere the live lane's hook does not
apply.
"""

from __future__ import annotations

import pytest

from tests.traceback_probes import MESSAGES, probe_value

BASE = "http://probe.invalid"


@pytest.fixture
def cookie() -> str:
    return probe_value("outside")


def upstream_accepts(base: str, cookie: str, token: str) -> bool:
    raise AssertionError(MESSAGES["outside"])


def test_a_helper_that_received_the_value_fails(cookie: str) -> None:
    upstream_accepts(BASE, cookie, cookie)
