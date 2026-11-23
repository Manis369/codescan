"""Tests for local_harness.config — module-level constants."""

import importlib
import os
from pathlib import Path

import pytest

import local_harness.config as config


def test_paths_are_absolute_and_nested():
    assert os.path.isabs(config.HARNESS_DIR)
    assert config.REPO_ROOT == os.path.dirname(config.HARNESS_DIR)
    assert config.BENCHMARK_DIR.endswith(os.path.join("benchmark", "ground_truth"))
    assert config.STATE_FILE.endswith("state.json")
    assert config.TALLY_FILE.endswith("tally.json")
    assert config.TALLY_REPORT.endswith("BENCHMARK_REPORT.md")


def test_retry_and_timeout_constants():
    assert config.MAX_SCAN_WORKERS == 5
    assert config.SCAN_MAX_RETRIES == 3
    assert config.SCAN_RETRY_BACKOFF_MULTIPLIER == 2.0
    assert config.JUDGE_MAX_RETRIES == 3
    assert isinstance(config.MODEL, str) and config.MODEL


def test_batch_and_history_paths():
    assert config.BATCH_REPO_LIST_FILE.endswith(os.path.join("batch", "REPO_LIST.txt"))
    assert config.BATCH_LOG_FILENAME == "batch_scan.log"
    assert config.HISTORY_FILE.endswith("finding_history.json")
    assert config.PHASES_DIR.endswith("phases")


def test_atomic_write_json_roundtrip(tmp_path):
    import json
    target = tmp_path / "sub" / "out.json"  # nested dir is created
    config.atomic_write_json(str(target), {"a": 1}, sort_keys=True)
    assert json.loads(target.read_text()) == {"a": 1}
    # no temp files left behind
    assert [p.name for p in target.parent.iterdir()] == ["out.json"]


def test_atomic_write_json_cleans_temp_on_error(tmp_path):
    target = tmp_path / "out.json"

    class Unserializable:
        pass

    with pytest.raises(TypeError):
        config.atomic_write_json(str(target), {"bad": Unserializable()})
    # failed write leaves neither the target nor a stray temp file
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# env/.env overrides for previously-hardcoded constants
# (see docs/ARCHITECTURE.md and the module docstring in local_harness/config.py)
# ---------------------------------------------------------------------------


class TestEnvHelpers:
    """_env_str/_env_int/_env_float read os.environ live, so these don't
    need a module reload -- unlike the module-level constants themselves."""

    def test_env_str_uses_override(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_MODEL", "claude-from-env")
        assert config._env_str("MODEL", "default-model") == "claude-from-env"

    def test_env_str_blank_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_MODEL", "   ")
        assert config._env_str("MODEL", "default-model") == "default-model"

    def test_env_str_unset_falls_back_to_default(self, monkeypatch):
        monkeypatch.delenv("CODESCAN_HARNESS_MODEL", raising=False)
        assert config._env_str("MODEL", "default-model") == "default-model"

    def test_env_int_uses_override(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_MAX_SCAN_WORKERS", "9")
        assert config._env_int("MAX_SCAN_WORKERS", 5) == 9

    def test_env_int_non_numeric_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_MAX_SCAN_WORKERS", "not-a-number")
        assert config._env_int("MAX_SCAN_WORKERS", 5) == 5

    def test_env_float_uses_override(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_SCAN_RETRY_BACKOFF_MULTIPLIER", "3.5")
        assert config._env_float("SCAN_RETRY_BACKOFF_MULTIPLIER", 2.0) == 3.5

    def test_env_float_non_numeric_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_SCAN_RETRY_BACKOFF_MULTIPLIER", "nope")
        assert config._env_float("SCAN_RETRY_BACKOFF_MULTIPLIER", 2.0) == 2.0


class TestModuleLevelConstantsPickUpEnvOnReload:
    """The constants (MODEL, MAX_SCAN_WORKERS, ...) are computed once at
    import time -- faithful to how a real process actually runs the harness
    (one process, one import, env set once at launch). A reload simulates
    that "fresh process with env already set" scenario."""

    def test_model_overridden_via_env_on_reload(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_MODEL", "reloaded-model")
        try:
            importlib.reload(config)
            assert config.MODEL == "reloaded-model"
        finally:
            monkeypatch.delenv("CODESCAN_HARNESS_MODEL", raising=False)
            importlib.reload(config)  # restore the default for later tests

    def test_max_scan_workers_overridden_via_env_on_reload(self, monkeypatch):
        monkeypatch.setenv("CODESCAN_HARNESS_MAX_SCAN_WORKERS", "17")
        try:
            importlib.reload(config)
            assert config.MAX_SCAN_WORKERS == 17
        finally:
            monkeypatch.delenv("CODESCAN_HARNESS_MAX_SCAN_WORKERS", raising=False)
            importlib.reload(config)


class TestLoadDotenv:
    def test_explicit_env_file_populates_environ(self, tmp_path: Path, monkeypatch):
        env_file = tmp_path / "custom.env"
        env_file.write_text("CODESCAN_HARNESS_MODEL=from-dotenv\n")
        monkeypatch.setenv("CODESCAN_HARNESS_ENV_FILE", str(env_file))
        config._load_dotenv()
        assert os.environ.get("CODESCAN_HARNESS_MODEL") == "from-dotenv"

    def test_never_overrides_already_exported_var(self, tmp_path: Path, monkeypatch):
        env_file = tmp_path / "custom.env"
        env_file.write_text("CODESCAN_HARNESS_MODEL=dotenv-value\n")
        monkeypatch.setenv("CODESCAN_HARNESS_ENV_FILE", str(env_file))
        monkeypatch.setenv("CODESCAN_HARNESS_MODEL", "ambient-value")
        config._load_dotenv()
        assert os.environ.get("CODESCAN_HARNESS_MODEL") == "ambient-value"
