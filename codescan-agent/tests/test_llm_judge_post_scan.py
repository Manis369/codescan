"""Tests for agent.runner.run_llm_judge_post_scan (see
../../docs/ARCHITECTURE.md §3).

The real llm-judge package is never imported here -- every scenario
monkeypatches the two module-level hooks runner.py binds at import time
(``_llm_judge_run_judge_pass`` / ``_llm_judge_validate_output``), so these
tests pass identically whether or not llm-judge happens to be installed
alongside codescan-agent in this environment.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

import pytest

from agent import runner as runner_mod
from agent.config import AgentConfig, LLMJudgeConfig


def _sample_payload(verdict_count: int = 1) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "scan_id": "repo_CODESCAN_RESULTS_claude-opus-4_20260101T000000Z",
        "judged_at": "2026-01-01T00:00:00+00:00",
        "providers_used": ["deepseek", "anthropic"],
        "verdicts": [
            {
                "vuln_id": "VULN-001",
                "verdict": "CONFIRMED",
                "rationale": "r",
                "adjusted_severity": "High",
                "judge_provider": "deepseek",
            }
        ]
        * verdict_count,
    }


def _write_manifest(results_dir: Path, findings: list[dict] | None = None) -> None:
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "scan_manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "1",
                "scan_id": "x",
                "agent_exit_code": 0,
                "cost_usd": 0.0,
                "findings": findings if findings is not None else [],
                "posted": [],
                "skipped": [],
                "failed": [],
            }
        )
    )


@pytest.fixture
def disabled_config(agent_config: Callable[..., AgentConfig]) -> AgentConfig:
    return agent_config(llm_judge=LLMJudgeConfig(enabled=False))


@pytest.fixture
def enabled_config(agent_config: Callable[..., AgentConfig]) -> AgentConfig:
    return agent_config(llm_judge=LLMJudgeConfig(enabled=True))


@pytest.mark.asyncio
async def test_disabled_is_a_pure_noop(
    tmp_path: Path, disabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = []
    monkeypatch.setattr(
        runner_mod, "_llm_judge_run_judge_pass", lambda *a, **k: called.append(1)
    )
    await runner_mod.run_llm_judge_post_scan(tmp_path, disabled_config)
    assert called == []
    assert not (tmp_path / "llm_judge_verdicts.json").exists()


@pytest.mark.asyncio
async def test_enabled_but_package_missing_logs_and_returns(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    _write_manifest(tmp_path)
    monkeypatch.setattr(runner_mod, "_llm_judge_run_judge_pass", None)
    monkeypatch.setattr(runner_mod, "_llm_judge_validate_output", None)
    with caplog.at_level("WARNING"):
        await runner_mod.run_llm_judge_post_scan(tmp_path, enabled_config)
    assert not (tmp_path / "llm_judge_verdicts.json").exists()
    assert any("isn't installed" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_enabled_but_manifest_missing_logs_and_returns(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    called = []

    async def fake_run_judge_pass(results_dir: str) -> dict[str, Any]:
        called.append(results_dir)
        return _sample_payload()

    monkeypatch.setattr(runner_mod, "_llm_judge_run_judge_pass", fake_run_judge_pass)
    monkeypatch.setattr(runner_mod, "_llm_judge_validate_output", lambda p: None)

    with caplog.at_level("WARNING"):
        await runner_mod.run_llm_judge_post_scan(tmp_path, enabled_config)

    assert called == []
    assert not (tmp_path / "llm_judge_verdicts.json").exists()
    assert any("no scan_manifest.json" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_enabled_and_available_writes_output_file(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_manifest(tmp_path, findings=[{"id": "VULN-001"}])
    payload = _sample_payload()
    calls: dict[str, Any] = {}

    async def fake_run_judge_pass(results_dir: str) -> dict[str, Any]:
        calls["results_dir"] = results_dir
        return payload

    monkeypatch.setattr(runner_mod, "_llm_judge_run_judge_pass", fake_run_judge_pass)
    monkeypatch.setattr(runner_mod, "_llm_judge_validate_output", lambda p: None)

    await runner_mod.run_llm_judge_post_scan(tmp_path, enabled_config)

    out_path = tmp_path / "llm_judge_verdicts.json"
    assert out_path.exists()
    assert json.loads(out_path.read_text()) == payload
    assert calls["results_dir"] == str(tmp_path)


@pytest.mark.asyncio
async def test_judge_pass_exception_is_swallowed(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    _write_manifest(tmp_path)

    async def boom(results_dir: str) -> dict[str, Any]:
        raise RuntimeError("no provider configured")

    monkeypatch.setattr(runner_mod, "_llm_judge_run_judge_pass", boom)
    monkeypatch.setattr(runner_mod, "_llm_judge_validate_output", lambda p: None)

    with caplog.at_level("WARNING"):
        await runner_mod.run_llm_judge_post_scan(tmp_path, enabled_config)  # must not raise

    assert not (tmp_path / "llm_judge_verdicts.json").exists()
    assert any("continuing without it" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_schema_validation_failure_is_swallowed_and_nothing_written(
    tmp_path: Path, enabled_config: AgentConfig, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    _write_manifest(tmp_path)

    async def fake_run_judge_pass(results_dir: str) -> dict[str, Any]:
        return _sample_payload()

    def broken_validate(payload: dict[str, Any]) -> None:
        raise ValueError("simulated schema mismatch")

    monkeypatch.setattr(runner_mod, "_llm_judge_run_judge_pass", fake_run_judge_pass)
    monkeypatch.setattr(runner_mod, "_llm_judge_validate_output", broken_validate)

    with caplog.at_level("WARNING"):
        await runner_mod.run_llm_judge_post_scan(tmp_path, enabled_config)

    assert not (tmp_path / "llm_judge_verdicts.json").exists()
    assert any("continuing without it" in r.message for r in caplog.records)
