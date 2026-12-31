"""The one place a test learns it has no network isolation: skip, or fail
where WEIR_TEST_REQUIRE_NETNS says CI must have it. A helper module so a
fixture of any scope can use it."""

from __future__ import annotations

import os

import pytest

from weir_run import isolation


def need_jail() -> isolation.Jail:
    try:
        return isolation.jail()
    except isolation.Unavailable as exc:
        if os.environ.get("WEIR_TEST_REQUIRE_NETNS"):
            pytest.fail(f"isolation is required here but was unavailable: {exc}")
        pytest.skip(f"network isolation is not available here: {exc}")
