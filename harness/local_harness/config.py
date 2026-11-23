"""Shared constants for the CodeScan test harness.

Design note (see ../../docs/ARCHITECTURE.md): every tunable below can be
overridden via an env var (prefixed ``CODESCAN_HARNESS_``) and/or a ``.env``
file, on top of the hardcoded default below. This mirrors the
env/.env precedence used in ``codescan-agent/agent/config.py``: a real exported env var wins over ``.env``, which wins over the
default here. Nothing consumes these differently than before -- every other
module still does ``from local_harness.config import MODEL`` etc.; only how
the *value* is computed at import time has changed.
"""

import json
import os
import tempfile
from pathlib import Path

HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HARNESS_DIR)

BENCHMARK_DIR = os.path.join(HARNESS_DIR, "benchmark", "ground_truth")
CLONE_BASE_DIR = os.path.join(HARNESS_DIR, "benchmark_repos")
RESULTS_DIR = os.path.join(HARNESS_DIR, "benchmark_results")
STATE_FILE = os.path.join(RESULTS_DIR, "state.json")
TALLY_FILE = os.path.join(RESULTS_DIR, "tally.json")
TALLY_REPORT = os.path.join(RESULTS_DIR, "BENCHMARK_REPORT.md")


def _load_dotenv() -> None:
    """Load a .env file (harness dir, then cwd) into the environment before
    reading any override below. override=False (python-dotenv's default) so
    an already-exported real env var always wins -- .env only fills gaps.
    $CODESCAN_HARNESS_ENV_FILE, if set, is used verbatim instead (tests pin
    this to a nonexistent path so a real .env on disk never leaks into a
    test run -- see tests/conftest.py)."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return

    explicit = os.environ.get("CODESCAN_HARNESS_ENV_FILE")
    if explicit:
        load_dotenv(Path(explicit).expanduser(), override=False)
        return

    load_dotenv(Path(HARNESS_DIR) / ".env", override=False)
    load_dotenv(Path(".env"), override=False)


_load_dotenv()


def _env_str(name: str, default: str) -> str:
    val = os.environ.get(f"CODESCAN_HARNESS_{name}")
    return val if val is not None and val.strip() else default


def _env_int(name: str, default: int) -> int:
    val = os.environ.get(f"CODESCAN_HARNESS_{name}")
    if val is None or not val.strip():
        return default
    try:
        return int(val)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    val = os.environ.get(f"CODESCAN_HARNESS_{name}")
    if val is None or not val.strip():
        return default
    try:
        return float(val)
    except ValueError:
        return default


# Benchmark output location. Override (CODESCAN_HARNESS_RESULTS_DIR) to keep
# repeated runs side by side -- e.g. results/run1, results/run2, ... -- and
# then compare them with `python -m local_harness.benchmark.stability`.
RESULTS_DIR = os.path.abspath(os.path.expanduser(_env_str("RESULTS_DIR", RESULTS_DIR)))
STATE_FILE = os.path.join(RESULTS_DIR, "state.json")
TALLY_FILE = os.path.join(RESULTS_DIR, "tally.json")
TALLY_REPORT = os.path.join(RESULTS_DIR, "BENCHMARK_REPORT.md")
ARTIFACTS_DIR = os.path.join(RESULTS_DIR, "artifacts")
ADJUDICATIONS_FILE = os.path.join(RESULTS_DIR, "adjudications.json")

MAX_SCAN_WORKERS = _env_int("MAX_SCAN_WORKERS", 5)
# Design note (see ../../docs/ARCHITECTURE.md §3): lowered from the previous
# default of 21600s (6 hours) to 2700s (45 min) -- matching the ceiling now
# used in codescan-agent's scan.overall_timeout_seconds for the same
# underlying /scan skill. 6 hours effectively meant "no ceiling" for
# most repos; 45 min is a sanity kill-timer, not a target -- a large or
# unfamiliar repo can legitimately need longer for a thorough forward-
# tracing pass, so raise CODESCAN_HARNESS_SCAN_TIMEOUT for those rather than
# treating 45 min as a hard wall for every repo in a batch run.
SCAN_TIMEOUT = _env_int("SCAN_TIMEOUT", 2700)
JUDGE_TIMEOUT = _env_int("JUDGE_TIMEOUT", 600)  # 10 minutes (batched judging can be larger)
CLONE_TIMEOUT = _env_int("CLONE_TIMEOUT", 300)  # 5 minutes
MODEL = _env_str("MODEL", "claude-opus-4-8")

# Hosts benchmark ground-truth `source_code` URLs may point at (VULN-006,
# CWE-88). Comma-separated override: CODESCAN_HARNESS_ALLOWED_GIT_HOSTS.
ALLOWED_GIT_HOSTS = frozenset(
    h.strip().lower()
    for h in _env_str("ALLOWED_GIT_HOSTS", "github.com").split(",")
    if h.strip()
)

# --- Retry configuration for 429 rate limiting ---
SCAN_MAX_RETRIES = _env_int("SCAN_MAX_RETRIES", 3)
SCAN_RETRY_INITIAL_BACKOFF = _env_int("SCAN_RETRY_INITIAL_BACKOFF", 60)
SCAN_RETRY_BACKOFF_MULTIPLIER = _env_float("SCAN_RETRY_BACKOFF_MULTIPLIER", 2.0)
SCAN_RETRY_MAX_BACKOFF = _env_int("SCAN_RETRY_MAX_BACKOFF", 300)

JUDGE_MAX_RETRIES = _env_int("JUDGE_MAX_RETRIES", 3)
JUDGE_RETRY_INITIAL_BACKOFF = _env_int("JUDGE_RETRY_INITIAL_BACKOFF", 30)
JUDGE_RETRY_BACKOFF_MULTIPLIER = _env_float("JUDGE_RETRY_BACKOFF_MULTIPLIER", 2.0)
JUDGE_RETRY_MAX_BACKOFF = _env_int("JUDGE_RETRY_MAX_BACKOFF", 180)

SKILLS_DIR = os.path.expanduser("~/.claude/skills/scan")
PHASES_DIR = os.path.join(SKILLS_DIR, "phases")

# --- Batch scanning (ad-hoc URL list) ---
BATCH_CLONE_BASE_DIR = os.path.join(REPO_ROOT, "repos_being_scanned")
BATCH_REPO_LIST_FILE = os.path.join(HARNESS_DIR, "batch", "REPO_LIST.txt")
BATCH_UPLOAD_DIR = os.path.join(REPO_ROOT, "to_upload")
BATCH_LOG_FILENAME = "batch_scan.log"

# --- Finding history ---
HISTORY_FILE = os.path.join(HARNESS_DIR, "finding_history.json")


def atomic_write_json(path, obj, *, indent=2, sort_keys=False):
    """Write JSON to `path` atomically.

    A crash or SIGINT mid-write would otherwise leave a truncated file that
    later reads (state resume, history) can't parse. Writing to a temp file in
    the same directory and os.replace()-ing it in makes the swap atomic on
    POSIX, so readers always see either the old or the complete new content.
    """
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=indent, sort_keys=sort_keys)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
