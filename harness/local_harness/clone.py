"""Clone repositories at specific commit hashes for benchmarking."""

import os
import re
import shutil
import subprocess
from urllib.parse import urlparse

from .config import ALLOWED_GIT_HOSTS, CLONE_BASE_DIR, CLONE_TIMEOUT

# CWE-88 guards (VULN-005 / VULN-006). Benchmark ground-truth JSON is only
# semi-trusted, so every value that reaches a git argv is validated here and
# every git invocation below passes an end-of-options ``--`` separator.
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class InvalidSourceError(ValueError):
    """A benchmark source URL / commit failed validation."""


def validate_commit_hash(commit_hash):
    if not isinstance(commit_hash, str) or not _COMMIT_RE.fullmatch(commit_hash):
        raise InvalidSourceError(
            f"commit hash must be 7-40 lowercase hex chars, got {commit_hash!r}"
        )
    return commit_hash


def validate_repo_url(repo_url):
    """Allow only ``https://<allowed-host>/<owner>/<repo>`` (no userinfo/port)."""
    if not isinstance(repo_url, str) or repo_url.startswith("-"):
        raise InvalidSourceError(f"refusing option-like repo URL: {repo_url!r}")
    parsed = urlparse(repo_url)
    if parsed.scheme != "https":
        raise InvalidSourceError(f"repo URL must be https: {repo_url!r}")
    if parsed.username or parsed.password or parsed.port:
        raise InvalidSourceError(f"repo URL must not carry userinfo/port: {repo_url!r}")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_GIT_HOSTS:
        raise InvalidSourceError(
            f"repo host {host!r} not in allow-list {sorted(ALLOWED_GIT_HOSTS)}"
        )
    segments = [p for p in parsed.path.split("/") if p]
    if len(segments) != 2 or not all(_NAME_RE.fullmatch(p) for p in segments):
        raise InvalidSourceError(f"repo URL must be https://{host}/<owner>/<repo>: {repo_url!r}")
    if parsed.query or parsed.fragment or ".." in segments:
        raise InvalidSourceError(f"unexpected components in repo URL: {repo_url!r}")
    return repo_url


def _reject_option_like(value, what):
    if isinstance(value, str) and value.startswith("-"):
        raise InvalidSourceError(f"refusing {what} that looks like a git option: {value!r}")


def parse_source_url(source_code_url):
    """Parse a benchmark source_code URL into (repo_url, repo_name, commit_hash).

    Format: https://github.com/{org}/{repo}/tree/{commit_hash}

    Raises ``InvalidSourceError`` unless the URL has exactly that shape on an
    allow-listed host with a hex commit (VULN-005 / VULN-006, CWE-88).
    """
    parts = source_code_url.rstrip("/").split("/")
    # parts: ['https:', '', 'github.com', org, repo, 'tree', commit_hash]
    if len(parts) != 7 or parts[5] != "tree":
        raise InvalidSourceError(
            f"source_code must be https://<host>/<org>/<repo>/tree/<commit>: "
            f"{source_code_url!r}"
        )
    repo_url = "/".join(parts[:5])
    commit_hash = validate_commit_hash(parts[-1])
    validate_repo_url(repo_url)
    repo_name = parts[4]
    return repo_url, repo_name, commit_hash


def target_dir_name(repo_name, commit_hash):
    """Generate a unique directory name for a repo at a specific commit."""
    return f"{repo_name}_{commit_hash[:8]}"


def is_at_commit(target_dir, commit_hash):
    """Check if an existing clone is at the expected commit."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
            cwd=target_dir,
        )
        return result.returncode == 0 and result.stdout.strip().startswith(commit_hash[:8])
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def clone_at_commit(repo_url, commit_hash, target_dir):
    """Clone a repo at a specific commit hash.

    Strategy:
    1. Reuse if target exists at correct commit
    2. Fast path: git fetch --depth=1 origin <hash>
    3. Fallback: full clone + checkout

    Returns (target_dir, error_msg|None).
    """
    try:
        validate_commit_hash(commit_hash)
        validate_repo_url(repo_url)
    except InvalidSourceError as e:
        return (target_dir, f"invalid clone input: {e}")

    if os.path.isdir(target_dir):
        if is_at_commit(target_dir, commit_hash):
            print(f"  [clone] Reusing existing clone at correct commit: {target_dir}")
            return (target_dir, None)
        else:
            print(f"  [clone] Removing clone at wrong commit: {target_dir}")
            shutil.rmtree(target_dir)

    os.makedirs(CLONE_BASE_DIR, exist_ok=True)

    # Fast path: fetch single commit at depth=1
    print(f"  [clone] Trying fast fetch of {commit_hash[:8]} from {repo_url} ...")
    try:
        os.makedirs(target_dir, exist_ok=True)
        init = subprocess.run(
            ["git", "init"],
            capture_output=True, text=True, timeout=10, cwd=target_dir,
        )
        remote = subprocess.run(
            ["git", "remote", "add", "--", "origin", repo_url],
            capture_output=True, text=True, timeout=10, cwd=target_dir,
        )
        if init.returncode == 0 and remote.returncode == 0:
            result = subprocess.run(
                ["git", "fetch", "--depth=1", "--", "origin", commit_hash],
                capture_output=True, text=True, timeout=CLONE_TIMEOUT, cwd=target_dir,
            )
            if result.returncode == 0:
                checkout = subprocess.run(
                    ["git", "checkout", "FETCH_HEAD"],
                    capture_output=True, text=True, timeout=30, cwd=target_dir,
                )
                if checkout.returncode == 0:
                    print(f"  [clone] Fast fetch succeeded: {target_dir}")
                    return (target_dir, None)
    except (subprocess.TimeoutExpired, OSError):
        pass

    # Fast path failed — clean up and try full clone
    if os.path.isdir(target_dir):
        shutil.rmtree(target_dir)

    print(f"  [clone] Fast fetch failed, falling back to full clone ...")
    try:
        result = subprocess.run(
            ["git", "clone", "--", repo_url, target_dir],
            capture_output=True, text=True, timeout=CLONE_TIMEOUT,
        )
        if result.returncode != 0:
            error = result.stderr.strip() or f"git clone exited {result.returncode}"
            return (target_dir, error)

        checkout = subprocess.run(
            ["git", "checkout", commit_hash],
            capture_output=True, text=True, timeout=30, cwd=target_dir,
        )
        if checkout.returncode != 0:
            error = checkout.stderr.strip() or f"git checkout exited {checkout.returncode}"
            return (target_dir, error)

        print(f"  [clone] Full clone + checkout succeeded: {target_dir}")
        return (target_dir, None)

    except subprocess.TimeoutExpired:
        return (target_dir, f"clone timed out after {CLONE_TIMEOUT}s")
    except OSError as e:
        return (target_dir, f"git unavailable: {e}")


def shallow_clone(url, target_dir, re_clone=False):
    """Shallow-clone a repo at HEAD (depth=1).

    Returns (target_dir, error_msg|None).
    """
    try:
        _reject_option_like(url, "clone URL")
    except InvalidSourceError as e:
        return (target_dir, f"invalid clone input: {e}")

    if os.path.isdir(target_dir):
        if not re_clone:
            print(f"  [clone] Reusing existing clone: {target_dir}")
            return (target_dir, None)
        print(f"  [clone] Removing existing clone (re-clone): {target_dir}")
        shutil.rmtree(target_dir)

    os.makedirs(os.path.dirname(target_dir), exist_ok=True)

    print(f"  [clone] Cloning {url} ...")
    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--", url, target_dir],
            capture_output=True, text=True, timeout=120,
        )
    except subprocess.TimeoutExpired:
        return (target_dir, "clone timed out after 120s")
    except OSError as e:
        return (target_dir, f"git unavailable: {e}")

    if result.returncode != 0:
        error = result.stderr.strip() or f"git clone exited {result.returncode}"
        return (target_dir, error)

    return (target_dir, None)
