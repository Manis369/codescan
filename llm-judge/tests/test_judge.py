"""Tests for llm_judge.judge."""
from __future__ import annotations

import pytest

from llm_judge.judge import judge_findings, judge_one
from llm_judge.providers import LLMAllProvidersFailedError, LLMResponse, LLMRouter


def _finding(vuln_id: str = "VULN-001", severity: str = "High") -> dict:
    return {
        "id": vuln_id,
        "title": "SQL injection via unsanitized query parameter",
        "cwe": "CWE-89",
        "cwe_name": "SQL Injection",
        "severity": severity,
        "location": "src/app.py:42",
        "root_cause": "user input concatenated directly into a SQL query",
        "data_flow": "request.args['id'] -> query string -> cursor.execute",
        "entry_point": "GET /users/<id>",
        "exploit_description": "an attacker can inject arbitrary SQL via the id parameter",
        "exploit_impact": "full database read/write",
        "fix_strategy": "use parameterized queries",
        "severity_rationale": "unauthenticated, direct DB access",
    }


class _StubClient:
    def __init__(self, name: str, *, text: str | None = None, error: Exception | None = None):
        self.name = name
        self.model = f"{name}-model"
        self._text = text
        self._error = error

    async def generate(self, system, user, *, max_tokens, temperature):
        if self._error:
            raise self._error
        return LLMResponse(provider=self.name, model=self.model, text=self._text)


@pytest.mark.asyncio
async def test_judge_one_confirmed():
    router = LLMRouter([_StubClient("deepseek", text='{"verdict": "confirmed", "rationale": "clear sink", "adjusted_severity": "High"}')])
    result = await judge_one(router, _finding(), max_tokens=800, temperature=0.0)
    assert result["vuln_id"] == "VULN-001"
    assert result["verdict"] == "CONFIRMED"
    assert result["adjusted_severity"] == "High"
    assert result["judge_provider"] == "deepseek"


@pytest.mark.asyncio
async def test_judge_one_invalid_verdict_becomes_needs_review():
    router = LLMRouter([_StubClient("deepseek", text='{"verdict": "MAYBE", "rationale": "unsure"}')])
    result = await judge_one(router, _finding(), max_tokens=800, temperature=0.0)
    assert result["verdict"] == "NEEDS_REVIEW"


@pytest.mark.asyncio
async def test_judge_one_invalid_severity_keeps_original():
    router = LLMRouter([_StubClient("deepseek", text='{"verdict": "CONFIRMED", "adjusted_severity": "SEVERE"}')])
    result = await judge_one(router, _finding(severity="Medium"), max_tokens=800, temperature=0.0)
    assert result["adjusted_severity"] == "Medium"


@pytest.mark.asyncio
async def test_judge_one_all_providers_failed_returns_needs_review():
    router = LLMRouter([_StubClient("deepseek", error=RuntimeError("503")), ])
    # force generate_json to actually raise LLMAllProvidersFailedError by
    # using a router with a single always-failing client
    result = await judge_one(router, _finding(), max_tokens=800, temperature=0.0)
    assert result["verdict"] == "NEEDS_REVIEW"
    assert result["judge_provider"] is None
    assert "could not be reached" in result["rationale"]


@pytest.mark.asyncio
async def test_judge_findings_empty_list_returns_empty():
    router = LLMRouter([_StubClient("deepseek", text='{"verdict": "CONFIRMED"}')])
    assert await judge_findings(router, [], concurrency=2) == []


@pytest.mark.asyncio
async def test_judge_findings_judges_every_finding():
    router = LLMRouter([_StubClient("deepseek", text='{"verdict": "CONFIRMED", "adjusted_severity": "High"}')])
    findings = [_finding("VULN-001"), _finding("VULN-002"), _finding("VULN-003")]
    verdicts = await judge_findings(router, findings, concurrency=2)
    assert {v["vuln_id"] for v in verdicts} == {"VULN-001", "VULN-002", "VULN-003"}
    assert all(v["verdict"] == "CONFIRMED" for v in verdicts)


@pytest.mark.asyncio
async def test_judge_findings_results_out_accumulates_incrementally():
    router = LLMRouter([_StubClient("deepseek", text='{"verdict": "REJECTED"}')])
    findings = [_finding("VULN-001"), _finding("VULN-002")]
    results_out: list[dict] = []
    verdicts = await judge_findings(router, findings, concurrency=2, results_out=results_out)
    assert verdicts is results_out
    assert len(results_out) == 2
