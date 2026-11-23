"""Tests for static_scan.run -- the run_all() aggregator and CLI."""
from __future__ import annotations

import json

import jsonschema
import pytest

from static_scan import run as run_mod


def _finding(tool: str, file_path: str = "app.py") -> dict:
    return {
        "id": "a" * 16,
        "source": "static-scan",
        "tool": tool,
        "title": "t",
        "description": "d",
        "severity": "HIGH",
        "confidence": 0.5,
        "file_path": file_path,
    }


# ---------------------------------------------------------------------------
# run_all
# ---------------------------------------------------------------------------


def test_run_all_merges_findings_and_tools_run(monkeypatch, tmp_path):
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: ([_finding("semgrep")], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: ([], {"tool": "bandit", "reason": "missing"}))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: ([], []))

    payload = run_mod.run_all(str(tmp_path))

    assert payload["schema_version"] == "1"
    assert payload["repo_path"] == str(tmp_path.resolve()) or payload["repo_path"].endswith(str(tmp_path))
    assert "semgrep" in payload["tools_run"]
    assert "gitleaks" in payload["tools_run"]
    assert "bandit" not in payload["tools_run"]
    assert {"tool": "bandit", "reason": "missing"} in payload["tools_skipped"]
    assert len(payload["findings"]) == 1


def test_run_all_respects_tools_subset(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: (calls.append("semgrep") or [], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: (calls.append("bandit") or [], None))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: (calls.append("gitleaks") or [], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: (calls.append("dependency-audit") or [], []))

    run_mod.run_all(str(tmp_path), tools=("semgrep", "gitleaks"))

    assert calls == ["semgrep", "gitleaks"]


def test_run_all_dependency_audit_marks_pip_and_npm_run_separately(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("x==1\n")
    (tmp_path / "package-lock.json").write_text("{}")
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: ([], []))

    payload = run_mod.run_all(str(tmp_path))

    assert "pip-audit" in payload["tools_run"]
    assert "npm-audit" in payload["tools_run"]


def test_run_all_output_conforms_to_schema(monkeypatch, tmp_path):
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: ([_finding("semgrep")], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: ([], []))

    payload = run_mod.run_all(str(tmp_path))
    run_mod.validate_output(payload)  # must not raise


# ---------------------------------------------------------------------------
# validate_output
# ---------------------------------------------------------------------------


def test_validate_output_rejects_bad_payload():
    with pytest.raises(jsonschema.ValidationError):
        run_mod.validate_output({"schema_version": "1"})  # missing required fields


def test_validate_output_rejects_wrong_source_literal():
    bad = _finding("semgrep")
    bad["source"] = "codescan-llm"  # must always be "static-scan" per schema
    payload = {"schema_version": "1", "tools_run": [], "tools_skipped": [], "findings": [bad]}
    with pytest.raises(jsonschema.ValidationError):
        run_mod.validate_output(payload)


# ---------------------------------------------------------------------------
# CLI (main)
# ---------------------------------------------------------------------------


def test_main_rejects_missing_repo_path(tmp_path, capsys):
    rc = run_mod.main(["--repo-path", str(tmp_path / "does-not-exist")])
    assert rc == 2
    assert "not a directory" in capsys.readouterr().err


def test_main_rejects_unknown_tool(tmp_path, capsys):
    rc = run_mod.main(["--repo-path", str(tmp_path), "--tools", "nmap"])
    assert rc == 2
    assert "unknown tool" in capsys.readouterr().err


def test_main_writes_valid_output_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: ([_finding("semgrep")], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: ([], []))

    out_path = tmp_path / "out" / "static_findings.json"
    rc = run_mod.main(["--repo-path", str(tmp_path), "--out", str(out_path)])

    assert rc == 0
    payload = json.loads(out_path.read_text())
    run_mod.validate_output(payload)
    assert "1 finding(s)" in capsys.readouterr().out


def test_main_default_output_path(monkeypatch, tmp_path):
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: ([], []))

    rc = run_mod.main(["--repo-path", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / "static_findings.json").exists()


def test_main_returns_3_on_schema_validation_failure(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: ([], []))

    def broken_validate(payload, schema_path=run_mod.SCHEMA_PATH):
        raise jsonschema.ValidationError("simulated failure")

    monkeypatch.setattr(run_mod, "validate_output", broken_validate)
    rc = run_mod.main(["--repo-path", str(tmp_path)])
    assert rc == 3
    assert "fails schema validation" in capsys.readouterr().err


def test_main_skip_validation_flag_bypasses_check(monkeypatch, tmp_path):
    monkeypatch.setattr(run_mod, "run_semgrep", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_bandit", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_gitleaks", lambda repo, timeout: ([], None))
    monkeypatch.setattr(run_mod, "run_dependency_audit", lambda repo, timeout: ([], []))

    def should_not_be_called(*args, **kwargs):
        raise AssertionError("validate_output should not be called with --skip-validation")

    monkeypatch.setattr(run_mod, "validate_output", should_not_be_called)
    rc = run_mod.main(["--repo-path", str(tmp_path), "--skip-validation"])
    assert rc == 0


def test_to_sarif_shape():
    payload = {
        "schema_version": "1",
        "tools_run": ["semgrep", "gitleaks"],
        "tools_skipped": [],
        "findings": [
            {
                "id": "abc123", "source": "static-scan", "tool": "semgrep", "title": "Raw Sql",
                "description": "FromSqlRaw with interpolation", "severity": "HIGH", "confidence": 0.6,
                "cwe": "CWE-89", "owasp_category": None, "file_path": "src/Repo.cs",
                "line_start": 10, "line_end": 12, "evidence": None,
            }
        ],
    }
    sarif = run_mod.to_sarif(payload)
    assert sarif["version"] == "2.1.0"
    tools = {r["tool"]["driver"]["name"] for r in sarif["runs"]}
    assert tools == {"semgrep", "gitleaks"}
    semgrep = next(r for r in sarif["runs"] if r["tool"]["driver"]["name"] == "semgrep")
    res = semgrep["results"][0]
    assert res["level"] == "error" and res["ruleId"] == "CWE-89"
    assert res["locations"][0]["physicalLocation"]["region"] == {"startLine": 10, "endLine": 12}
