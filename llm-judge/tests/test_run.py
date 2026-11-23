"""Tests for llm_judge.run -- the CLI and run_judge_pass()."""
from __future__ import annotations

import json

import jsonschema
import pytest

from llm_judge import run as run_mod
from llm_judge.providers import LLMRouter
from llm_judge.settings import JudgeSettings


def _manifest(findings: list[dict] | None = None) -> dict:
    return {
        "schema_version": "1",
        "scan_id": "myrepo_CODESCAN_RESULTS_claude-opus-4-8_20260101T000000Z",
        "agent_exit_code": 0,
        "cost_usd": 1.23,
        "findings": findings if findings is not None else [],
        "posted": [],
        "skipped": [],
        "failed": [],
    }


def _finding(vuln_id="VULN-001") -> dict:
    return {
        "id": vuln_id,
        "title": "SQL injection",
        "cwe": "CWE-89",
        "cwe_name": "SQL Injection",
        "severity": "High",
        "location": "app.py:1",
        "root_cause": "x",
        "data_flow": "x",
        "entry_point": "x",
        "exploit_description": "x",
        "exploit_impact": "x",
        "fix_strategy": "x",
        "severity_rationale": "x",
    }


def _write_manifest(results_dir, findings=None):
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "scan_manifest.json").write_text(json.dumps(_manifest(findings)))


@pytest.mark.asyncio
async def test_run_judge_pass_empty_findings(tmp_path, monkeypatch):
    results_dir = tmp_path / "repo_CODESCAN_RESULTS_x"
    _write_manifest(results_dir, findings=[])

    settings = JudgeSettings(anthropic_api_key="a", deepseek_api_key="d")
    payload = await run_mod.run_judge_pass(str(results_dir), settings)

    assert payload["schema_version"] == "1"
    assert payload["scan_id"] == _manifest()["scan_id"]
    assert payload["verdicts"] == []
    run_mod.validate_output(payload)


@pytest.mark.asyncio
async def test_run_judge_pass_judges_real_findings(tmp_path, monkeypatch):
    results_dir = tmp_path / "repo_CODESCAN_RESULTS_x"
    _write_manifest(results_dir, findings=[_finding("VULN-001"), _finding("VULN-002")])

    async def fake_generate_json(self, system, user, *, max_tokens=800, temperature=0.0):
        from llm_judge.providers import LLMResponse

        return {"verdict": "CONFIRMED", "rationale": "r", "adjusted_severity": "High"}, LLMResponse(
            provider="deepseek", model="m", text="{}"
        )

    settings = JudgeSettings(anthropic_api_key="a", deepseek_api_key="d")
    monkeypatch.setattr(LLMRouter, "generate_json", fake_generate_json)

    payload = await run_mod.run_judge_pass(str(results_dir), settings)
    assert len(payload["verdicts"]) == 2
    assert all(v["verdict"] == "CONFIRMED" for v in payload["verdicts"])
    run_mod.validate_output(payload)


def test_validate_output_rejects_bad_payload():
    with pytest.raises(jsonschema.ValidationError):
        run_mod.validate_output({"schema_version": "1"})


def test_main_missing_manifest_returns_2(tmp_path, capsys):
    rc = run_mod.main(["--results-dir", str(tmp_path / "does-not-exist")])
    assert rc == 2
    assert "no scan_manifest.json" in capsys.readouterr().err


def test_main_no_provider_configured_returns_4(tmp_path, capsys, monkeypatch):
    results_dir = tmp_path / "repo_CODESCAN_RESULTS_x"
    _write_manifest(results_dir, findings=[])
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    rc = run_mod.main(["--results-dir", str(results_dir)])
    assert rc == 4
    assert "no LLM provider configured" in capsys.readouterr().err


def test_main_writes_valid_output_file(tmp_path, monkeypatch):
    results_dir = tmp_path / "repo_CODESCAN_RESULTS_x"
    _write_manifest(results_dir, findings=[_finding("VULN-001")])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-key")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "d-key")

    async def fake_generate_json(self, system, user, *, max_tokens=800, temperature=0.0):
        from llm_judge.providers import LLMResponse

        return {"verdict": "REJECTED", "rationale": "not exploitable", "adjusted_severity": "Low"}, LLMResponse(
            provider="deepseek", model="m", text="{}"
        )

    monkeypatch.setattr(LLMRouter, "generate_json", fake_generate_json)

    out_path = tmp_path / "out" / "verdicts.json"
    rc = run_mod.main(["--results-dir", str(results_dir), "--out", str(out_path)])
    assert rc == 0
    payload = json.loads(out_path.read_text())
    run_mod.validate_output(payload)
    assert payload["verdicts"][0]["verdict"] == "REJECTED"
