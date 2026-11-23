"""Tests for local_harness.clone."""

import subprocess
import types

import pytest

import local_harness.clone as clone


def _proc(returncode=0, stdout="", stderr=""):
    return types.SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def test_parse_source_url():
    url = "https://github.com/acme/widget/tree/abcdef1234567890"
    repo_url, repo_name, commit = clone.parse_source_url(url)
    assert repo_url == "https://github.com/acme/widget"
    assert repo_name == "widget"
    assert commit == "abcdef1234567890"


def test_parse_source_url_trailing_slash():
    url = "https://github.com/acme/widget/tree/deadbeef/"
    repo_url, repo_name, commit = clone.parse_source_url(url)
    assert commit == "deadbeef"
    assert repo_name == "widget"


def test_target_dir_name_truncates_commit():
    assert clone.target_dir_name("repo", "0123456789abcdef") == "repo_01234567"


def test_is_at_commit_match(monkeypatch):
    monkeypatch.setattr(clone.subprocess, "run",
                        lambda *a, **k: _proc(0, stdout="0123456789\n"))
    assert clone.is_at_commit("/tmp/x", "01234567abc") is True


def test_is_at_commit_mismatch(monkeypatch):
    monkeypatch.setattr(clone.subprocess, "run",
                        lambda *a, **k: _proc(0, stdout="ffffffff\n"))
    assert clone.is_at_commit("/tmp/x", "01234567") is False


def test_is_at_commit_nonzero(monkeypatch):
    monkeypatch.setattr(clone.subprocess, "run",
                        lambda *a, **k: _proc(1, stdout=""))
    assert clone.is_at_commit("/tmp/x", "01234567") is False


def test_is_at_commit_timeout(monkeypatch):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="git", timeout=10)
    monkeypatch.setattr(clone.subprocess, "run", boom)
    assert clone.is_at_commit("/tmp/x", "01234567") is False


def test_is_at_commit_git_missing(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError()
    monkeypatch.setattr(clone.subprocess, "run", boom)
    assert clone.is_at_commit("/tmp/x", "01234567") is False


def test_clone_at_commit_reuse_existing(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: True)
    monkeypatch.setattr(clone, "is_at_commit", lambda d, c: True)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef1", target)
    assert result_dir == target and err is None


def test_clone_at_commit_fast_fetch_success(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    # First isdir(target) -> False so we proceed to fetch path.
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: False)
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)

    calls = []

    def fake_run(cmd, **k):
        calls.append(cmd)
        if cmd[:2] == ["git", "fetch"]:
            return _proc(0)
        if cmd[:2] == ["git", "checkout"]:
            return _proc(0)
        return _proc(0)

    monkeypatch.setattr(clone.subprocess, "run", fake_run)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert err is None
    assert ["git", "fetch", "--depth=1", "--", "origin", "abcdef12"] in calls


def test_clone_at_commit_fast_fetch_timeout_then_full_clone(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    isdir_seq = iter([False, False])  # initial check, cleanup check after fetch

    monkeypatch.setattr(clone.os.path, "isdir", lambda p: next(isdir_seq, False))
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)

    def fake_run(cmd, **k):
        if cmd[:2] == ["git", "fetch"]:
            raise subprocess.TimeoutExpired(cmd="git fetch", timeout=1)
        if cmd[:2] == ["git", "clone"]:
            return _proc(0)
        if cmd[:2] == ["git", "checkout"]:
            return _proc(0)
        return _proc(0)

    monkeypatch.setattr(clone.subprocess, "run", fake_run)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert err is None


def test_clone_at_commit_full_clone_fails(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    isdir_seq = iter([False, False])
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: next(isdir_seq, False))
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)

    def fake_run(cmd, **k):
        if cmd[:2] == ["git", "fetch"]:
            return _proc(1)  # fetch fails (non-timeout)
        if cmd[:2] == ["git", "clone"]:
            return _proc(128, stderr="fatal: repo not found")
        return _proc(0)

    monkeypatch.setattr(clone.subprocess, "run", fake_run)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert "repo not found" in err


def test_clone_at_commit_checkout_fails(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    isdir_seq = iter([False, False])
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: next(isdir_seq, False))
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)

    def fake_run(cmd, **k):
        if cmd[:2] == ["git", "fetch"]:
            return _proc(1)
        if cmd[:2] == ["git", "clone"]:
            return _proc(0)
        if cmd[:2] == ["git", "checkout"]:
            return _proc(1, stderr="checkout boom")
        return _proc(0)

    monkeypatch.setattr(clone.subprocess, "run", fake_run)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert "checkout boom" in err


def test_clone_at_commit_git_unavailable(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    monkeypatch.setattr(clone, "CLONE_BASE_DIR", str(tmp_path / "base"))

    def boom(*a, **k):
        raise FileNotFoundError("git not on PATH")
    monkeypatch.setattr(clone.subprocess, "run", boom)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert "git unavailable" in err


def test_clone_at_commit_init_nonzero_falls_back(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    monkeypatch.setattr(clone, "CLONE_BASE_DIR", str(tmp_path / "base"))

    def fake_run(cmd, **k):
        if cmd[:2] == ["git", "init"]:
            return _proc(1)  # init fails -> skip fast fetch, go to full clone
        if cmd[:2] == ["git", "clone"]:
            return _proc(0)
        if cmd[:2] == ["git", "checkout"]:
            return _proc(0)
        return _proc(0)

    monkeypatch.setattr(clone.subprocess, "run", fake_run)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert err is None


def test_clone_at_commit_full_clone_timeout(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    isdir_seq = iter([False, False])
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: next(isdir_seq, False))
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)

    def fake_run(cmd, **k):
        if cmd[:2] == ["git", "fetch"]:
            return _proc(1)
        if cmd[:2] == ["git", "clone"]:
            raise subprocess.TimeoutExpired(cmd="git clone", timeout=1)
        return _proc(0)

    monkeypatch.setattr(clone.subprocess, "run", fake_run)
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert "timed out" in err


def test_clone_at_commit_wrong_commit_removed(monkeypatch, tmp_path):
    target = str(tmp_path / "clone")
    # exists at first check, is_at_commit False -> rmtree, then proceed & fail fast
    isdir_seq = iter([True, False])
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: next(isdir_seq, False))
    monkeypatch.setattr(clone, "is_at_commit", lambda d, c: False)
    removed = {}
    monkeypatch.setattr(clone.shutil, "rmtree", lambda p: removed.setdefault("r", p))
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(clone.subprocess, "run",
                        lambda cmd, **k: _proc(0) if cmd[:2] == ["git", "fetch"] else _proc(0))
    result_dir, err = clone.clone_at_commit("https://github.com/acme/widget", "abcdef12", target)
    assert removed["r"] == target


def test_shallow_clone_reuse(monkeypatch, tmp_path):
    target = str(tmp_path / "c")
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: True)
    result_dir, err = clone.shallow_clone("url", target)
    assert err is None and result_dir == target


def test_shallow_clone_reclone(monkeypatch, tmp_path):
    target = str(tmp_path / "c")
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: True)
    removed = []
    monkeypatch.setattr(clone.shutil, "rmtree", lambda p: removed.append(p))
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(clone.subprocess, "run", lambda *a, **k: _proc(0))
    result_dir, err = clone.shallow_clone("url", target, re_clone=True)
    assert err is None and removed == [target]


def test_shallow_clone_success(monkeypatch, tmp_path):
    target = str(tmp_path / "c")
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: False)
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(clone.subprocess, "run", lambda *a, **k: _proc(0))
    result_dir, err = clone.shallow_clone("url", target)
    assert err is None


def test_shallow_clone_fails(monkeypatch, tmp_path):
    target = str(tmp_path / "c")
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: False)
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)
    monkeypatch.setattr(clone.subprocess, "run",
                        lambda *a, **k: _proc(1, stderr="no such repo"))
    result_dir, err = clone.shallow_clone("url", target)
    assert "no such repo" in err


def test_shallow_clone_timeout(monkeypatch, tmp_path):
    target = str(tmp_path / "c")
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: False)
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)

    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="git", timeout=120)
    monkeypatch.setattr(clone.subprocess, "run", boom)
    result_dir, err = clone.shallow_clone("url", target)
    assert "timed out" in err


def test_shallow_clone_git_unavailable(monkeypatch, tmp_path):
    target = str(tmp_path / "c")
    monkeypatch.setattr(clone.os.path, "isdir", lambda p: False)
    monkeypatch.setattr(clone.os, "makedirs", lambda *a, **k: None)

    def boom(*a, **k):
        raise FileNotFoundError("git not on PATH")
    monkeypatch.setattr(clone.subprocess, "run", boom)
    result_dir, err = clone.shallow_clone("url", target)
    assert "git unavailable" in err


# ---------------------------------------------------------------------------
# VULN-005 / VULN-006: git argv injection hardening (CWE-88)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_commit",
    [
        "--upload-pack=touch /tmp/pwn",
        "-c",
        "abc",  # too short
        "ABCDEF12",  # uppercase
        "abcdef12; rm -rf /",
        "",
    ],
)
def test_parse_source_url_rejects_bad_commit(bad_commit):
    with pytest.raises(clone.InvalidSourceError):
        clone.parse_source_url(f"https://github.com/acme/widget/tree/{bad_commit}")


@pytest.mark.parametrize(
    "bad_url",
    [
        "--upload-pack=evil",  # <5 segments -> option-like repo_url (VULN-006)
        "-oProxyCommand=evil/x/y/z/tree/abcdef12",
        "http://github.com/acme/widget/tree/abcdef12",  # not https
        "https://evil.example.com/acme/widget/tree/abcdef12",  # host not allow-listed
        "https://user:pw@github.com/acme/widget/tree/abcdef12",
        "https://github.com/acme/../tree/abcdef12",
        "https://github.com/acme/widget",  # no /tree/<commit>
        "ext::sh -c evil/x/y/tree/abcdef12",
    ],
)
def test_parse_source_url_rejects_bad_url(bad_url):
    with pytest.raises(clone.InvalidSourceError):
        clone.parse_source_url(bad_url)


def test_clone_at_commit_refuses_option_like_inputs_without_running_git(
    monkeypatch, tmp_path
):
    def boom(*a, **k):
        raise AssertionError("git must not be invoked for invalid input")

    monkeypatch.setattr(clone.subprocess, "run", boom)
    target = str(tmp_path / "t")
    _, err = clone.clone_at_commit(
        "https://github.com/acme/widget", "--upload-pack=x", target
    )
    assert err and "invalid clone input" in err
    _, err = clone.clone_at_commit("--upload-pack=x", "abcdef12", target)
    assert err and "invalid clone input" in err


def test_all_git_argv_use_end_of_options_separator(monkeypatch, tmp_path):
    """Every git call that takes an untrusted positional carries a ``--``."""
    monkeypatch.setattr(clone, "CLONE_BASE_DIR", str(tmp_path / "base"))
    calls = []

    def fake_run(cmd, **k):
        calls.append(list(cmd))
        if cmd[:2] == ["git", "fetch"]:
            return _proc(1)  # force the full-clone fallback too
        return _proc(0)

    monkeypatch.setattr(clone.subprocess, "run", fake_run)
    clone.clone_at_commit(
        "https://github.com/acme/widget", "abcdef12", str(tmp_path / "t")
    )
    by = {tuple(c[:2]): c for c in calls}
    assert "--" in by[("git", "remote")]
    assert by[("git", "remote")].index("--") < by[("git", "remote")].index("origin")
    assert "--" in by[("git", "fetch")]
    assert "--" in by[("git", "clone")]


def test_shallow_clone_refuses_option_like_url(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise AssertionError("git must not run")

    monkeypatch.setattr(clone.subprocess, "run", boom)
    _, err = clone.shallow_clone("--upload-pack=x", str(tmp_path / "t"))
    assert err and "invalid clone input" in err


def test_shallow_clone_uses_separator(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(
        clone.subprocess, "run", lambda cmd, **k: (seen.append(cmd), _proc(0))[1]
    )
    clone.shallow_clone("https://github.com/acme/widget", str(tmp_path / "x" / "t"))
    assert seen[0][:5] == ["git", "clone", "--depth", "1", "--"]
