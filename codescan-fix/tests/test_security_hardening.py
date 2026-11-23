"""Regression tests for the v4 security hardening (VULN-008 .. VULN-012).

Each test asserts the attacker's concrete goal is now *blocked*, mirroring the
exploit tests recorded in the v2 self-scan results.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def vv():
    return _load("validate_verification", "validate-verification.py")


@pytest.fixture(scope="module")
def intake():
    return _load("issue_intake", "issue_intake.py")


@pytest.fixture(scope="module")
def parse_results():
    return _load("parse_results", "parse_results.py")


@pytest.fixture(scope="module")
def sweep():
    return _load("sweep_root_causes", "sweep-root-causes.py")


# --------------------------------------------------------------------------
# VULN-008: citation path traversal
# --------------------------------------------------------------------------


class TestCitationContainment:
    def test_in_tree_citation_ok(self, vv, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "a.py").write_text("1\n2\n3\n")
        assert vv._check_citation_exists(tmp_path, "src/a.py", 3) is True

    def test_line_beyond_eof_rejected(self, vv, tmp_path):
        (tmp_path / "a.py").write_text("1\n")
        assert vv._check_citation_exists(tmp_path, "a.py", 99) is False

    @pytest.mark.parametrize(
        "evil", ["../../../../etc/passwd", "../outside.txt", "/etc/passwd", "a/../../x"]
    )
    def test_traversal_and_absolute_rejected(self, vv, tmp_path, evil):
        outside = tmp_path.parent / "outside.txt"
        outside.write_text("secret\n")
        wt = tmp_path / "wt"
        wt.mkdir()
        assert vv._check_citation_exists(wt, evil, 1) is False

    def test_symlink_escape_rejected(self, vv, tmp_path):
        outside = tmp_path / "outside.txt"
        outside.write_text("secret\n")
        wt = tmp_path / "wt"
        wt.mkdir()
        (wt / "link.txt").symlink_to(outside)
        assert vv._check_citation_exists(wt, "link.txt", 1) is False

    def test_zero_line_rejected(self, vv, tmp_path):
        (tmp_path / "a.py").write_text("x\n")
        assert vv._check_citation_exists(tmp_path, "a.py", 0) is False


# --------------------------------------------------------------------------
# VULN-009: results-dir marker traversal
# --------------------------------------------------------------------------

_KEY = "<!-- vulnfix-key: 0123456789abcdef -->"
_ID = "<!-- codescan-finding-id: VULN-001 -->"


def _body(results_dir: str) -> str:
    return f"{_KEY}\n{_ID}\n<!-- codescan-results-dir: {results_dir} -->\n"


class TestResultsDirMarker:
    def test_canonical_basename_accepted(self, intake):
        m = intake.extract_markers(_body("repo_CODESCAN_RESULTS_opus_2026-08-31-190048"))
        assert m.results_dir == "repo_CODESCAN_RESULTS_opus_2026-08-31-190048"

    @pytest.mark.parametrize(
        "evil",
        [
            "../../../etc",
            "/etc/passwd",
            "..",
            "a/../../b_CODESCAN_RESULTS_x",
            "x_CODESCAN_RESULTS_../..",
            "plain-dir-name",
        ],
    )
    def test_traversal_or_noncanonical_rejected(self, intake, evil):
        with pytest.raises(intake.MarkerExtractionError):
            intake.extract_markers(_body(evil))

    def test_dotdot_inside_allowed_charset_rejected(self, intake):
        with pytest.raises(intake.MarkerExtractionError):
            intake.extract_markers(_body("a_CODESCAN_RESULTS_.."))


class TestResultsTreeContainment:
    def test_symlinked_poc_dir_outside_tree_ignored(self, parse_results, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "VULN-001_evil.md").write_text("x")
        res = tmp_path / "res"
        res.mkdir()
        (res / "poc").symlink_to(outside, target_is_directory=True)
        assert parse_results.find_related_files(res, "VULN-001") == {}
        assert parse_results.discover_all_vuln_files(res) == {}

    def test_normal_tree_still_discovered(self, parse_results, tmp_path):
        (tmp_path / "poc").mkdir()
        (tmp_path / "poc" / "VULN-001_a.md").write_text("x")
        (tmp_path / "exploit_tests").mkdir()
        (tmp_path / "exploit_tests" / "test_vuln_001_a.py").write_text("x")
        rel = parse_results.find_related_files(tmp_path, "VULN-001")
        assert set(rel) == {"poc", "exploit_test"}
        assert set(parse_results.discover_all_vuln_files(tmp_path)) == {"VULN-001"}


# --------------------------------------------------------------------------
# VULN-011: self-declared status / routed callers are corroborated
# --------------------------------------------------------------------------


class TestSweepCorroboration:
    def _write(self, d: Path, vuln: str, **over):
        data = {
            "vuln_id": vuln,
            "status": "VERIFIED",
            "files_modified": ["src/fix.py"],
        }
        data.update(over)
        (d / f"{vuln}_result.json").write_text(json.dumps(data))

    def _repo(self, tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "fix.py").write_text("x = 1\n")
        return repo

    def test_corroborated_result_credited(self, sweep, tmp_path):
        repo, res = self._repo(tmp_path), tmp_path / "res"
        res.mkdir()
        self._write(res, "VULN-001")
        assert [f["vuln_id"] for f in sweep._load_results(res, repo)] == ["VULN-001"]

    def test_self_declared_verified_without_files_ignored(self, sweep, tmp_path, capsys):
        repo, res = self._repo(tmp_path), tmp_path / "res"
        res.mkdir()
        self._write(res, "VULN-001", files_modified=[])
        assert sweep._load_results(res, repo) == []
        assert "ignoring self-declared" in capsys.readouterr().err

    def test_identity_must_match_filename(self, sweep, tmp_path):
        repo, res = self._repo(tmp_path), tmp_path / "res"
        res.mkdir()
        self._write(res, "VULN-001", vuln_id="VULN-999")
        assert sweep._load_results(res, repo) == []

    @pytest.mark.parametrize("bad", ["../../etc/passwd", "/etc/passwd", "src/ghost.py"])
    def test_fake_or_escaping_files_modified_ignored(self, sweep, tmp_path, bad):
        repo, res = self._repo(tmp_path), tmp_path / "res"
        res.mkdir()
        self._write(res, "VULN-001", files_modified=[bad])
        assert sweep._load_results(res, repo) == []

    def test_deleted_file_tolerated_if_one_real_file_modified(self, sweep, tmp_path):
        repo, res = self._repo(tmp_path), tmp_path / "res"
        res.mkdir()
        self._write(res, "VULN-001", files_modified=["src/fix.py", "src/removed.py"])
        assert len(sweep._load_results(res, repo)) == 1


class TestColumn7Corroboration:
    def test_routed_pointer_must_exist_and_mention_symbol(self, vv, tmp_path):
        (tmp_path / "a.py").write_text("def handler():\n    safe_query()\n")
        assert vv._corroborate_routed_callers(tmp_path, {"a.py:handler"}) == []
        assert vv._corroborate_routed_callers(tmp_path, {"a.py:ghost_fn"})
        assert vv._corroborate_routed_callers(tmp_path, {"missing.py:handler"})

    def test_pointer_escaping_worktree_rejected(self, vv, tmp_path):
        assert vv._corroborate_routed_callers(tmp_path, {"../../etc/passwd:x"})
        assert vv._corroborate_routed_callers(tmp_path, {"/etc/passwd:x"})

    def test_no_worktree_fails_closed(self, vv):
        assert vv._corroborate_routed_callers(None, {"a.py:f"})

    def test_phantom_routed_caller_fails_gate(self, vv, tmp_path):
        errors: list[str] = []
        sidecar = {"callers_of_sink": ["a.py:handler"], "confidence": "high"}
        result = {"callers_routed_through_fix": ["a.py:handler"]}  # file doesn't exist
        vv._check_column7(
            "yes (a.py:handler)", sidecar, result, errors, "row", tmp_path
        )
        assert any("VULN-011" in e for e in errors)


# --------------------------------------------------------------------------
# VULN-012: committed-test-naming gate fails closed
# --------------------------------------------------------------------------


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


@pytest.fixture()
def detached_repo(tmp_path: Path) -> Path:
    """A repo with NO resolvable base ref (no main/master/origin)."""
    repo = tmp_path / "r"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "feature")
    (repo / "a.txt").write_text("a")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "c1")
    return repo


class TestNamingGateFailsClosed:
    def _run(self, repo: Path, *extra: str):
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "check-committed-test-naming.py"),
             "--repo-root", str(repo), *extra],
            capture_output=True,
            text=True,
        )

    def test_no_base_ref_fails_closed_by_default(self, detached_repo):
        r = self._run(detached_repo)
        assert r.returncode != 0
        assert "fail closed" in r.stderr

    def test_head_only_requires_explicit_opt_in(self, detached_repo):
        r = self._run(detached_repo, "--allow-head-only")
        assert r.returncode == 0
        assert "WARNING" in r.stderr

    def test_option_like_base_refused(self, detached_repo):
        r = self._run(detached_repo, "--base", "--upload-pack=x")
        assert r.returncode == 2


# --------------------------------------------------------------------------
# VULN-010 + collaborators: clone_repo.sh
# --------------------------------------------------------------------------


@pytest.fixture()
def stub_bin(tmp_path: Path):
    """Stub ``gh`` / ``git`` recording argv; never touches the network."""
    b = tmp_path / "bin"
    b.mkdir()
    log = tmp_path / "calls.log"
    for tool in ("gh", "git"):
        p = b / tool
        p.write_text(
            "#!/usr/bin/env bash\n"
            f'printf "%s\\n" "{tool} $*" >> "{log}"\n'
            'if [ "$1" = "api" ] && [ "$2" = "user" ]; then echo me; fi\n'
            "exit 0\n"
        )
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return b, log


def _run_clone(stub_bin, tmp_path, url, *extra, env_extra=None, collab=None):
    b, log = stub_bin
    skill = tmp_path / "skill"
    skill.mkdir(exist_ok=True)
    if collab is not None:
        (skill / "collaborators.json").write_text(json.dumps(collab))
    env = {
        **os.environ,
        "PATH": f"{b}:{os.environ['PATH']}",
        "VULNFIX_SKILL_DIR": str(skill),
    }
    env.update(env_extra or {})
    r = subprocess.run(
        ["bash", str(SCRIPTS / "clone_repo.sh"), url, str(tmp_path / "work"), *extra],
        capture_output=True,
        text=True,
        env=env,
    )
    calls = log.read_text() if log.exists() else ""
    return r, calls


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
class TestCloneRepoSh:
    def test_dash_leading_owner_repo_rejected_before_any_command(self, stub_bin, tmp_path):
        r, calls = _run_clone(stub_bin, tmp_path, "https://github.com/--web/x", "--fork")
        # '--web/x' -> OWNER_REPO starts with '-': must be refused up front.
        assert r.returncode != 0
        assert calls == ""

    def test_fork_org_with_spaces_or_dash_rejected(self, stub_bin, tmp_path):
        for evil in ("--web evil", "-x", "a b"):
            r, calls = _run_clone(
                stub_bin, tmp_path, "https://github.com/o/r", "--fork", "--fork-org", evil
            )
            assert r.returncode != 0, evil
            assert calls == "", evil

    def test_fork_org_passed_as_single_quoted_arg_with_separator(self, stub_bin, tmp_path):
        r, calls = _run_clone(
            stub_bin, tmp_path, "https://github.com/o/r", "--fork", "--fork-org", "acme"
        )
        line = next(c for c in calls.splitlines() if c.startswith("gh repo fork"))
        assert "--org acme" in line
        assert line.rstrip().endswith("-- o/r")

    def test_admin_collaborator_skipped_without_opt_in(self, stub_bin, tmp_path):
        collab = {"collaborators": [{"username": "someone", "role": "admin"}]}
        r, calls = _run_clone(
            stub_bin, tmp_path, "https://github.com/o/r", "--fork", collab=collab
        )
        assert "collaborators/someone" not in calls
        assert "skipping admin role" in r.stdout + r.stderr

    def test_admin_collaborator_allowed_with_explicit_opt_in(self, stub_bin, tmp_path):
        collab = {"collaborators": [{"username": "someone", "role": "admin"}]}
        r, calls = _run_clone(
            stub_bin, tmp_path, "https://github.com/o/r", "--fork",
            collab=collab, env_extra={"VULNFIX_ALLOW_ADMIN_COLLABORATORS": "1"},
        )
        assert "collaborators/someone" in calls

    def test_malicious_collaborator_username_skipped(self, stub_bin, tmp_path):
        collab = {"collaborators": [{"username": "x -f admin", "role": "write"}]}
        r, calls = _run_clone(
            stub_bin, tmp_path, "https://github.com/o/r", "--fork", collab=collab
        )
        assert "collaborators/x" not in calls


# --------------------------------------------------------------------------
# Shipped config must not auto-invite anyone (review finding)
# --------------------------------------------------------------------------


def test_shipped_collaborators_json_has_no_entries():
    data = json.loads((REPO_ROOT / "collaborators.json").read_text())
    assert data == {"collaborators": []}


def test_example_collaborators_uses_placeholder_not_real_user():
    data = json.loads((REPO_ROOT / "collaborators.example.json").read_text())
    users = [c["username"] for c in data["collaborators"]]
    assert users == ["REPLACE_WITH_GITHUB_USERNAME"]
    assert all(c["role"] != "admin" for c in data["collaborators"])
