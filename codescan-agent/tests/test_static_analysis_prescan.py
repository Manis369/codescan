"""Tests for agent.runner._run_static_analysis_prescan (see
../../docs/ARCHITECTURE.md §2).

The real static-scan package is never imported here -- every scenario
monkeypatches the two module-level hooks runner.py binds at import time
(``_static_scan_run_all`` / ``_static_scan_validate_output``), so these tests
pass identically whether or not static-scan happens to be installed
alongside codescan-agent in this environment.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

import pytest

from agent import runner as runner_mod
from agent.config import AgentConfig, StaticAnalysisConfig


def _sample_payload(finding_count: int = 1) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "repo_path": "/repo",
        "tools_run": ["semgrep"],
        "tools_skipped": [{"tool": "bandit", "reason": "not found"}],
        "findings": [
            {
                "id": "a" * 16,
                "source": "static-scan",
                "tool": "semgrep",
                "title": "t",
                "description": "d",
                "severity": "HIGH",
                "confidence": 0.5,
                "file_path": "app.py",
            }
        ]
        * finding_count,
    }


@pytest.fixture
def disabled_config(agent_config: Callable[..., AgentConfig]) -> AgentConfig:
    return agent_config(static_analysis=StaticAnalysisConfig(enabled=False))


@pytest.fixture
def enabled_config(agent_config: Callable[..., AgentConfig]) -> AgentConfig:
    return agent_config(
        static_analysis=StaticAnalysisConfig(
            enabled=True, tools=["semgrep"], timeout_seconds=42
        )
    )


def test_disabled_is_a_pure_noop(
    tmp_path: Path, disabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = []
    monkeypatch.setattr(runner_mod, "_static_scan_run_all", lambda *a, **k: called.append(1))
    runner_mod._run_static_analysis_prescan(tmp_path, tmp_path, disabled_config)
    assert called == []
    assert not (tmp_path / "static_findings.json").exists()


def test_enabled_but_package_missing_logs_and_returns(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    monkeypatch.setattr(runner_mod, "_static_scan_run_all", None)
    monkeypatch.setattr(runner_mod, "_static_scan_validate_output", None)
    with caplog.at_level("WARNING"):
        runner_mod._run_static_analysis_prescan(tmp_path, tmp_path, enabled_config)
    assert not (tmp_path / "static_findings.json").exists()
    assert any("isn't installed" in r.message for r in caplog.records)


def test_enabled_and_available_writes_output_file(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _sample_payload()
    calls: dict[str, Any] = {}

    def fake_run_all(repo_path: str, *, tools: tuple[str, ...], timeout: int) -> dict[str, Any]:
        calls["repo_path"] = repo_path
        calls["tools"] = tools
        calls["timeout"] = timeout
        return payload

    monkeypatch.setattr(runner_mod, "_static_scan_run_all", fake_run_all)
    monkeypatch.setattr(runner_mod, "_static_scan_validate_output", lambda p: None)

    runner_mod._run_static_analysis_prescan(tmp_path, tmp_path, enabled_config)

    out_path = tmp_path / "static_findings.json"
    assert out_path.exists()
    assert json.loads(out_path.read_text()) == payload
    assert calls["tools"] == ("semgrep",)
    assert calls["timeout"] == 42
    assert calls["repo_path"] == str(tmp_path)


def test_scanner_exception_is_swallowed(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    def boom(*a: Any, **k: Any) -> dict[str, Any]:
        raise RuntimeError("subprocess exploded")

    monkeypatch.setattr(runner_mod, "_static_scan_run_all", boom)
    monkeypatch.setattr(runner_mod, "_static_scan_validate_output", lambda p: None)

    with caplog.at_level("WARNING"):
        runner_mod._run_static_analysis_prescan(tmp_path, tmp_path, enabled_config)  # must not raise

    assert not (tmp_path / "static_findings.json").exists()
    assert any("continuing without it" in r.message for r in caplog.records)


def test_schema_validation_failure_is_swallowed_and_nothing_written(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    monkeypatch.setattr(runner_mod, "_static_scan_run_all", lambda *a, **k: _sample_payload())

    def broken_validate(payload: dict[str, Any]) -> None:
        raise ValueError("simulated schema mismatch")

    monkeypatch.setattr(runner_mod, "_static_scan_validate_output", broken_validate)

    with caplog.at_level("WARNING"):
        runner_mod._run_static_analysis_prescan(tmp_path, tmp_path, enabled_config)

    assert not (tmp_path / "static_findings.json").exists()
    assert any("continuing without it" in r.message for r in caplog.records)
