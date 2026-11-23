"""Shared pytest fixtures for the harness test suite.

Module-level env pinning (see ../../docs/ARCHITECTURE.md): the
first thing this file does, at import time -- *before* pytest collects and
imports any test module in this directory -- is point
CODESCAN_HARNESS_ENV_FILE at a path that's guaranteed not to exist.

This matters because local_harness.config's .env loading runs once, at
module import time, computing plain module-level constants (MODEL,
MAX_SCAN_WORKERS, ...) rather than functions callable per-test. By the time
any function-scoped fixture in this file would run, local_harness.config has
already been imported (typically via `import local_harness.config as config`
at the top of a test module during collection) and its constants are already
frozen. A per-test fixture is too late to affect that; only something that
runs before collection -- this module-level statement -- can. Without it, a
developer's own real .env sitting in the harness directory or wherever
`pytest` happens to be invoked from would silently change MODEL, retry
timing, etc. for the whole test session, intermittently breaking
test_config.py's assertions on the documented defaults depending on whose
machine it runs on. `setdefault` leaves room for a test to deliberately set
its own CODESCAN_HARNESS_ENV_FILE (none currently do, but the hook doesn't
fight future ones that might, e.g. to test .env loading itself against a
fixture file rather than local_harness.config's real module-level constants).
"""

from __future__ import annotations

import os
import tempfile

os.environ.setdefault(
    "CODESCAN_HARNESS_ENV_FILE",
    os.path.join(tempfile.gettempdir(), "codescan-harness-test-unused.env"),
)

import pytest


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Strip any CODESCAN_HARNESS_* env var a previous test or the real
    shell may have set, for code paths that read them dynamically rather
    than through the module-level constants pinned above."""
    for key in list(os.environ):
        if key.startswith("CODESCAN_HARNESS_") and key != "CODESCAN_HARNESS_ENV_FILE":
            monkeypatch.delenv(key, raising=False)
