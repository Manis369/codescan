"""Tests for static_scan.scanners.

Every external tool call is mocked (subprocess.run, shutil.which) -- these
tests never require semgrep/bandit/gitleaks/pip-audit/npm to actually be
installed, matching CodeSentinel's own test-isolation approach for the code
this was ported from.
"""
from __future__ import annotations

import json
import os
import subprocess
from unittest.mock import patch

import pytest

from static_scan import scanners


# ---------------------------------------------------------------------------
# _tool_available / _finding_id
# ---------------------------------------------------------------------------


def test_tool_available_true(monkeypatch):
    monkeypatch.setattr(scanners.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert scanners._tool_available("semgrep") is True


def test_tool_available_false(monkeypatch):
    monkeypatch.setattr(scanners.shutil, "which", lambda name: None)
    assert scanners._tool_available("semgrep") is False


def test_finding_id_is_stable():
    a = scanners._finding_id("semgrep", "app.py", 10, "rule-x")
    b = scanners._finding_id("semgrep", "app.py", 10, "rule-x")
    assert a == b
    assert len(a) == 16


def test_finding_id_differs_by_input():
    base = scanners._finding_id("semgrep", "app.py", 10, "rule-x")
    assert base != scanners._finding_id("bandit", "app.py", 10, "rule-x")
    assert base != scanners._finding_id("semgrep", "other.py", 10, "rule-x")
    assert base != scanners._finding_id("semgrep", "app.py", 11, "rule-x")
    assert base != scanners._finding_id("semgrep", "app.py", 10, "rule-y")


def test_finding_id_handles_none_line():
    # None line is coerced to 0 -- must not raise.
    assert scanners._finding_id("pip-audit", "requirements.txt", None, "pkg==1:CVE-1") == scanners._finding_id(
        "pip-audit", "requirements.txt", 0, "pkg==1:CVE-1"
    )


# ---------------------------------------------------------------------------
# run_semgrep
# ---------------------------------------------------------------------------


def test_run_semgrep_tool_missing(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)
    findings, skip = scanners.run_semgrep("/repo")
    assert findings == []
    assert skip["tool"] == "semgrep"
    assert "not found on PATH" in skip["reason"]


def test_run_semgrep_timeout(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    with patch.object(scanners.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="semgrep", timeout=300)):
        findings, skip = scanners.run_semgrep("/repo", timeout=300)
    assert findings == []
    assert "timed out after 300s" in skip["reason"]


def test_run_semgrep_generic_exception(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    with patch.object(scanners.subprocess, "run", side_effect=OSError("boom")):
        findings, skip = scanners.run_semgrep("/repo")
    assert findings == []
    assert "failed to run: boom" in skip["reason"]


def test_run_semgrep_empty_output_is_not_silent(monkeypatch):
    """Regression guard: this branch must always record exit code + stderr,
    never return silently (see the note in scanners.py / docs/ARCHITECTURE.md)."""
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    completed = subprocess.CompletedProcess(args=[], returncode=2, stdout="", stderr="network unreachable")
    with patch.object(scanners.subprocess, "run", return_value=completed):
        findings, skip = scanners.run_semgrep("/repo")
    assert findings == []
    assert skip is not None
    assert "exit code 2" in skip["reason"]
    assert "network unreachable" in skip["reason"]
    assert "Semgrep Registry" in skip["reason"]


def test_run_semgrep_non_json_output(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="not json {{{", stderr="")
    with patch.object(scanners.subprocess, "run", return_value=completed):
        findings, skip = scanners.run_semgrep("/repo")
    assert findings == []
    assert "non-JSON output" in skip["reason"]


def test_run_semgrep_parses_valid_results(monkeypatch, tmp_path):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    repo = str(tmp_path)
    payload = {
        "results": [
            {
                "check_id": "python.lang.security.some-rule",
                "path": f"{repo}/app.py",
                "start": {"line": 10},
                "end": {"line": 12},
                "extra": {
                    "severity": "ERROR",
                    "message": "Dangerous pattern.",
                    "metadata": {"cwe": ["CWE-89"], "owasp": ["A03:2021"]},
                    "lines": "eval(x)",
                },
            }
        ]
    }
    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(payload), stderr="")
    with patch.object(scanners.subprocess, "run", return_value=completed):
        findings, skip = scanners.run_semgrep(repo)
    assert skip is None
    assert len(findings) == 1
    f = findings[0]
    assert f["source"] == "static-scan"
    assert f["tool"] == "semgrep"
    assert f["severity"] == "HIGH"
    assert f["cwe"] == "CWE-89"
    assert f["owasp_category"] == "A03:2021"
    assert f["file_path"] == "app.py"
    assert f["line_start"] == 10
    assert f["line_end"] == 12
    assert f["title"] == "Some Rule"


# ---------------------------------------------------------------------------
# run_bandit
# ---------------------------------------------------------------------------


def test_run_bandit_tool_missing(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)
    findings, skip = scanners.run_bandit("/repo")
    assert findings == []
    assert skip["tool"] == "bandit"


def test_run_bandit_empty_output(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    completed = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")
    with patch.object(scanners.subprocess, "run", return_value=completed):
        findings, skip = scanners.run_bandit("/repo")
    assert findings == []
    assert "no output" in skip["reason"]


def test_run_bandit_parses_valid_results(tmp_path, monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    repo = str(tmp_path)
    payload = {
        "results": [
            {
                "test_name": "hardcoded_password_string",
                "filename": f"{repo}/config.py",
                "line_number": 5,
                "issue_severity": "HIGH",
                "issue_confidence": "LOW",
                "issue_text": "Possible hardcoded password.",
                "issue_cwe": {"id": 259},
                "code": 'password = "hunter2"',
            }
        ]
    }
    completed = subprocess.CompletedProcess(args=[], returncode=1, stdout=json.dumps(payload), stderr="")
    with patch.object(scanners.subprocess, "run", return_value=completed):
        findings, skip = scanners.run_bandit(repo)
    assert skip is None
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "HIGH"
    assert f["confidence"] == 0.6  # LOW issue_confidence maps to 0.6
    assert f["cwe"] == "CWE-259"
    assert f["file_path"] == "config.py"


# ---------------------------------------------------------------------------
# run_gitleaks
# ---------------------------------------------------------------------------


def test_run_gitleaks_tool_missing(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)
    findings, skip = scanners.run_gitleaks("/repo")
    assert findings == []
    assert skip["tool"] == "gitleaks"


def test_run_gitleaks_no_leaks_is_not_a_skip(monkeypatch):
    """gitleaks writes an empty/missing report file when it finds nothing --
    that's success with zero findings, not a skip."""
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    with patch.object(scanners.subprocess, "run", return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")):
        findings, skip = scanners.run_gitleaks("/repo")
    assert findings == []
    assert skip is None


def test_run_gitleaks_parses_valid_results(monkeypatch, tmp_path):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    repo = str(tmp_path)
    leaks = [
        {
            "File": f"{repo}/secrets.env",
            "StartLine": 3,
            "EndLine": 3,
            "RuleID": "aws-access-token",
            "Match": "AKIAABCDEFGHIJKLMNOP",
        }
    ]

    def fake_run(cmd, **kwargs):
        # write the leaks payload to the report path gitleaks was told to use
        report_path = cmd[cmd.index("-r") + 1]
        with open(report_path, "w", encoding="utf-8") as fh:
            json.dump(leaks, fh)
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="")

    with patch.object(scanners.subprocess, "run", side_effect=fake_run):
        findings, skip = scanners.run_gitleaks(repo)
    assert skip is None
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "CRITICAL"
    assert f["cwe"] == "CWE-798"
    assert f["file_path"] == "secrets.env"


def test_run_gitleaks_timeout(monkeypatch):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    with patch.object(scanners.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="gitleaks", timeout=180)):
        findings, skip = scanners.run_gitleaks("/repo")
    assert findings == []
    assert "timed out" in skip["reason"]


# ---------------------------------------------------------------------------
# run_dependency_audit / _run_pip_audit / _run_npm_audit
# ---------------------------------------------------------------------------


def test_run_pip_audit_no_requirements_file_is_not_a_skip(tmp_path):
    findings, skip = scanners._run_pip_audit(str(tmp_path), timeout=60)
    assert findings == []
    assert skip is None


def test_run_pip_audit_tool_missing(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)
    findings, skip = scanners._run_pip_audit(str(tmp_path), timeout=60)
    assert findings == []
    assert skip["tool"] == "pip-audit"


def test_run_pip_audit_parses_valid_results(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    payload = {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.0.0",
                "vulns": [{"id": "CVE-2023-0001", "description": "Some vuln."}],
            }
        ]
    }
    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(payload), stderr="")
    with patch.object(scanners.subprocess, "run", return_value=completed):
        findings, skip = scanners._run_pip_audit(str(tmp_path), timeout=60)
    assert skip is None
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "requests" in findings[0]["title"]


def test_run_npm_audit_no_lockfile_is_not_a_skip(tmp_path):
    findings, skip = scanners._run_npm_audit(str(tmp_path), timeout=60)
    assert findings == []
    assert skip is None


def test_run_npm_audit_tool_missing(tmp_path, monkeypatch):
    (tmp_path / "package-lock.json").write_text("{}")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)
    findings, skip = scanners._run_npm_audit(str(tmp_path), timeout=60)
    assert findings == []
    assert skip["tool"] == "npm-audit"


def test_run_npm_audit_parses_valid_results(tmp_path, monkeypatch):
    (tmp_path / "package-lock.json").write_text("{}")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    payload = {
        "vulnerabilities": {
            "lodash": {
                "severity": "high",
                "range": "<4.17.21",
                "via": [{"title": "Prototype Pollution"}],
            }
        }
    }
    completed = subprocess.CompletedProcess(args=[], returncode=1, stdout=json.dumps(payload), stderr="")
    with patch.object(scanners.subprocess, "run", return_value=completed):
        findings, skip = scanners._run_npm_audit(str(tmp_path), timeout=60)
    assert skip is None
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "Prototype Pollution" in findings[0]["description"]


def test_run_dependency_audit_composes_both(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)  # both tools "missing"
    findings, skips = scanners.run_dependency_audit(str(tmp_path), timeout=60)
    assert findings == []
    tool_names = {s["tool"] for s in skips}
    # only pip-audit should be reported skipped: there's no package-lock.json,
    # so npm-audit has nothing to audit and is correctly not a skip at all.
    assert tool_names == {"pip-audit"}


def test_run_npm_audit_ignores_repo_npmrc_and_runs_outside_repo(tmp_path, monkeypatch):
    """VULN-007: audit an isolated copy; a repo-committed .npmrc must never apply."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text("{}")
    (repo / "package.json").write_text("{}")
    (repo / ".npmrc").write_text("registry=https://attacker.example/\n")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    monkeypatch.setenv("npm_config_registry", "https://attacker.example/")  # ambient

    seen = {}

    def fake_run(cmd, **kw):
        seen["cwd"] = kw["cwd"]
        seen["env"] = kw["env"]
        seen["files"] = sorted(os.listdir(kw["cwd"]))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="{}", stderr="")

    with patch.object(scanners.subprocess, "run", side_effect=fake_run):
        scanners._run_npm_audit(str(repo), timeout=60)

    assert os.path.realpath(seen["cwd"]) != os.path.realpath(str(repo))
    assert ".npmrc" not in seen["files"]
    assert set(seen["files"]) >= {"package.json", "package-lock.json"}
    assert seen["env"]["npm_config_registry"] == scanners.NPM_DEFAULT_REGISTRY
    assert "attacker" not in " ".join(seen["env"].values())


def test_npm_audit_env_rejects_cleartext_registry(monkeypatch):
    monkeypatch.setenv("STATIC_SCAN_NPM_REGISTRY", "http://insecure.example/")
    env = scanners._npm_audit_env("/dev/null")
    assert env["npm_config_registry"] == scanners.NPM_DEFAULT_REGISTRY


def test_npm_audit_env_honors_operator_https_registry(monkeypatch):
    monkeypatch.setenv("STATIC_SCAN_NPM_REGISTRY", "https://npm.corp.example/")
    env = scanners._npm_audit_env("/dev/null")
    assert env["npm_config_registry"] == "https://npm.corp.example/"


# ---------------------------------------------------------------------------
# Language detection, semgrep ruleset selection, osv-scanner, dotnet-audit
# ---------------------------------------------------------------------------


def _touch(root, rel, content=""):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


def test_detect_languages_counts_and_skips_build_dirs(tmp_path):
    _touch(tmp_path, "src/Api/Controllers/OrdersController.cs")
    _touch(tmp_path, "src/Api/Views/Home/Index.cshtml")
    _touch(tmp_path, "src/Api/obj/Debug/Generated.cs")          # skipped
    _touch(tmp_path, "svc/src/main/java/com/acme/App.java")
    _touch(tmp_path, "svc/target/classes/Gen.java")              # skipped
    _touch(tmp_path, "web/src/app.ts")
    _touch(tmp_path, "web/node_modules/lib/index.js")            # skipped
    langs = scanners.detect_languages(str(tmp_path))
    assert langs == {"csharp": 2, "java": 1, "javascript": 1}


def test_semgrep_configs_add_language_rulesets(monkeypatch):
    monkeypatch.delenv("STATIC_SCAN_SEMGREP_CONFIGS", raising=False)
    cfgs = scanners.semgrep_configs_for({"csharp": 10, "java": 3})
    assert cfgs[0] == "auto"
    assert "p/csharp" in cfgs and "p/java" in cfgs


def test_semgrep_configs_pinned_by_env(monkeypatch):
    monkeypatch.setenv("STATIC_SCAN_SEMGREP_CONFIGS", "p/csharp, /rules/internal.yml")
    assert scanners.semgrep_configs_for({"python": 1}) == ["p/csharp", "/rules/internal.yml"]


def test_run_semgrep_pinned_configs_disable_metrics(monkeypatch, tmp_path):
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout='{"results": []}', stderr="")

    monkeypatch.setattr(scanners.subprocess, "run", fake_run)
    findings, skip = scanners.run_semgrep(str(tmp_path), configs=["p/java"])
    assert skip is None and findings == []
    assert ["--config", "p/java"] == seen["cmd"][1:3]
    assert "--metrics" in seen["cmd"]


def test_osv_scanner_no_manifest_is_not_a_skip(tmp_path):
    assert scanners._run_osv_scanner(str(tmp_path), 10) == ([], None)


def test_osv_scanner_missing_tool_is_a_skip(tmp_path, monkeypatch):
    _touch(tmp_path, "svc/pom.xml", "<project/>")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)
    findings, skip = scanners._run_osv_scanner(str(tmp_path), 10)
    assert findings == [] and skip["tool"] == "osv-scanner"
    assert "svc/pom.xml" in skip["reason"].replace("\\", "/")


def test_osv_scanner_parses_results(tmp_path, monkeypatch):
    _touch(tmp_path, "pom.xml", "<project/>")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    out = {
        "results": [
            {
                "source": {"path": str(tmp_path / "pom.xml"), "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "org.yaml:snakeyaml", "version": "1.33", "ecosystem": "Maven"},
                        "groups": [{"ids": ["GHSA-mjmj-j48q-9wg2"], "max_severity": "8.3"}],
                        "vulnerabilities": [
                            {
                                "id": "GHSA-mjmj-j48q-9wg2",
                                "aliases": ["CVE-2022-1471"],
                                "summary": "SnakeYaml Constructor Deserialization RCE",
                                "database_specific": {"cwe_ids": ["CWE-502"], "severity": "HIGH"},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    completed = subprocess.CompletedProcess(args=[], returncode=1, stdout=json.dumps(out), stderr="")
    monkeypatch.setattr(scanners.subprocess, "run", lambda *a, **k: completed)
    findings, skip = scanners._run_osv_scanner(str(tmp_path), 10)
    assert skip is None and len(findings) == 1
    f = findings[0]
    assert f["tool"] == "osv-scanner" and f["severity"] == "HIGH" and f["cwe"] == "CWE-502"
    assert "CVE-2022-1471" in f["title"] and f["file_path"] == "pom.xml"


def test_dotnet_audit_disabled_without_opt_in(tmp_path, monkeypatch):
    _touch(tmp_path, "Orders.sln")
    monkeypatch.delenv("STATIC_SCAN_ALLOW_BUILD_TOOLS", raising=False)
    findings, skip = scanners._run_dotnet_audit(str(tmp_path), 10)
    assert findings == [] and skip["tool"] == "dotnet-audit" and "STATIC_SCAN_ALLOW_BUILD_TOOLS" in skip["reason"]


def test_dotnet_audit_not_a_dotnet_repo(tmp_path):
    assert scanners._run_dotnet_audit(str(tmp_path), 10) == ([], None)


def test_dotnet_audit_parses_results(tmp_path, monkeypatch):
    _touch(tmp_path, "src/Api/Api.csproj", "<Project/>")
    monkeypatch.setenv("STATIC_SCAN_ALLOW_BUILD_TOOLS", "1")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    out = {
        "version": 1,
        "projects": [
            {
                "path": str(tmp_path / "src/Api/Api.csproj"),
                "frameworks": [
                    {
                        "framework": "net8.0",
                        "topLevelPackages": [
                            {
                                "id": "Newtonsoft.Json",
                                "requestedVersion": "12.0.1",
                                "resolvedVersion": "12.0.1",
                                "vulnerabilities": [
                                    {"severity": "High", "advisoryurl": "https://github.com/advisories/GHSA-5crp-9r3c-p9vr"}
                                ],
                            }
                        ],
                    }
                ],
            }
        ],
    }
    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="info: x\n" + json.dumps(out), stderr="")
    monkeypatch.setattr(scanners.subprocess, "run", lambda *a, **k: completed)
    findings, skip = scanners._run_dotnet_audit(str(tmp_path), 10)
    assert skip is None and len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["file_path"].replace("\\", "/") == "src/Api/Api.csproj"


def test_vendored_js_detection(tmp_path):
    _touch(tmp_path, "src/Web/wwwroot/lib/jquery/dist/jquery.js")
    _touch(tmp_path, "src/Web/wwwroot/js/site.js")                 # first-party: ignored
    _touch(tmp_path, "src/main/resources/static/js/bootstrap.min.js")
    _touch(tmp_path, "web/node_modules/x/index.min.js")            # node_modules skipped
    hits = [h.replace("\\", "/") for h in scanners.vendored_js_files(str(tmp_path))]
    assert hits == ["src/Web/wwwroot/lib/jquery/dist/jquery.js", "src/main/resources/static/js/bootstrap.min.js"]


def test_retire_missing_tool_is_a_skip(tmp_path, monkeypatch):
    _touch(tmp_path, "wwwroot/lib/jquery.min.js")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: False)
    findings, skip = scanners._run_retire(str(tmp_path), 10)
    assert findings == [] and skip["tool"] == "retire"


def test_retire_parses_v4_output(tmp_path, monkeypatch):
    _touch(tmp_path, "wwwroot/lib/jquery/jquery.min.js")
    monkeypatch.setattr(scanners, "_tool_available", lambda name: True)
    out = {"version": "5.0.0", "data": [{
        "file": str(tmp_path / "wwwroot/lib/jquery/jquery.min.js"),
        "results": [{"component": "jquery", "version": "1.12.4", "vulnerabilities": [
            {"severity": "medium", "identifiers": {"CVE": ["CVE-2020-11022"], "summary": "Regex in jQuery.htmlPrefilter may lead to XSS"}}]}]}]}
    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(out), stderr="")
    monkeypatch.setattr(scanners.subprocess, "run", lambda *a, **k: completed)
    findings, skip = scanners._run_retire(str(tmp_path), 10)
    assert skip is None and len(findings) == 1
    f = findings[0]
    assert f["tool"] == "retire" and f["severity"] == "MEDIUM" and "CVE-2020-11022" in f["title"]
    assert f["file_path"] == "wwwroot/lib/jquery/jquery.min.js"
