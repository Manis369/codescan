"""Tests for benchmark accuracy metrics and run-to-run stability."""

import json

import pytest

from local_harness.benchmark import metrics, stability, tally


def _state():
    return {
        "judgments": {
            "P1": {"detected": True, "type": "SQLi", "language": "csharp"},
            "P2": {"detected": True, "type": "XXE", "language": "java"},
            "P3": {"detected": False, "type": "IDOR", "language": "java"},
            "P4": {"detected": None, "type": "SSRF", "language": "csharp"},
            "D1": {"detected": True, "type": "SQLi", "language": "csharp", "expected": "not_vulnerable"},
            "D2": {"detected": False, "type": "XSS", "language": "java", "expected": "not_vulnerable"},
            "D3": {"detected": False, "type": "Redirect", "language": "java", "expected": "not_vulnerable"},
        },
        "scan_targets": {
            "t1": {
                "scan_total_cost_usd": 10.0,
                "precision": {"status": "ok", "items": [
                    {"scanner_finding_id": "VULN-001", "classification": "TP", "ground_truth_id": "P1"},
                    {"scanner_finding_id": "VULN-002", "classification": "TP", "ground_truth_id": "P2"},
                    {"scanner_finding_id": "VULN-003", "classification": "FP_DECOY", "ground_truth_id": "D1"},
                    {"scanner_finding_id": "VULN-004", "classification": "UNMATCHED", "title": "Weak hash"},
                    {"scanner_finding_id": "VULN-005", "classification": "UNMATCHED", "title": "Open redirect"},
                ]},
            },
            "t2": {"precision": {"status": "error", "reason": "x", "items": []}},
        },
    }


def test_wilson_interval_bounds():
    lo, hi = metrics.wilson_interval(5, 10)
    assert 0.23 < lo < 0.24 and 0.76 < hi < 0.77
    assert metrics.wilson_interval(0, 0) is None
    lo, hi = metrics.wilson_interval(6, 6)
    assert hi == pytest.approx(1.0) and lo < 0.7  # 6/6 is not "certainly 100%"


def test_compute_metrics_confusion_and_rates():
    m = metrics.compute_metrics(_state(), adjudications={"t1::VULN-004": "TP"})
    c = m["confusion"]
    assert (c["tp"], c["fn"], c["fp_decoy"], c["tn"], c["judge_errors"]) == (2, 1, 1, 2, 1)
    assert m["recall"] == pytest.approx(2 / 3, abs=1e-4)
    assert m["fpr"] == pytest.approx(1 / 3, abs=1e-4)
    assert m["youden_j"] == pytest.approx(round(2 / 3, 4) - round(1 / 3, 4), abs=1e-4)
    p = m["precision"]
    assert p["reported"] == 5 and p["tp"] == 2 and p["fp_decoy"] == 1 and p["unmatched"] == 2
    assert p["adjudicated_tp"] == 1 and p["unadjudicated"] == 1
    assert p["precision_strict"] == pytest.approx(3 / 5)      # 2 matched + 1 adjudicated TP
    assert p["precision_lenient"] == pytest.approx(1 - 1 / 5)  # only the decoy hit is a known FP
    assert p["fdr_strict"] == pytest.approx(0.4)
    assert p["targets_with_judge_errors"] == 1
    assert m["cost_per_true_positive_usd"] == 5.0
    assert m["by_language"]["java"]["tp"] == 1 and m["by_language"]["java"]["fn"] == 1


def test_compute_metrics_without_decoys_has_no_fpr():
    m = metrics.compute_metrics({"judgments": {"P1": {"detected": True}}, "scan_targets": {}})
    assert m["fpr"] is None and m["youden_j"] is None and m["recall"] == 1.0


def test_load_adjudications(tmp_path):
    p = tmp_path / "adj.json"
    p.write_text(json.dumps({"t::VULN-1": "tp", "t::VULN-2": "FP", "t::VULN-3": "maybe"}))
    assert metrics.load_adjudications(str(p)) == {"t::VULN-1": "TP", "t::VULN-2": "FP"}
    assert metrics.load_adjudications(str(tmp_path / "missing.json")) == {}


def test_tally_separates_decoys_and_renders_metrics(monkeypatch, tmp_path):
    t = tally.generate_tally(_state(), adjudications={})
    assert t["summary"]["total_findings"] == 4          # decoys excluded from recall summary
    assert len(t["decoys"]) == 3
    out = tmp_path / "r.md"
    monkeypatch.setattr(tally, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(tally, "TALLY_REPORT", str(out))
    tally.write_tally_markdown(t)
    text = out.read_text()
    assert "Accuracy Metrics" in text and "Youden" in text
    assert "Awaiting Adjudication" in text and "False Positives on Decoys" in text


def _results_dir(tmp_path, name, findings):
    d = tmp_path / name
    d.mkdir()
    (d / "findings.json").write_text(json.dumps({"schema_version": "1", "findings": findings}))
    return str(d)


def test_findings_stability(tmp_path):
    a = _results_dir(tmp_path, "a", [
        {"id": "VULN-001", "file": "src/Repo.cs", "line": 10, "cwe": "CWE-89"},
        {"id": "VULN-002", "file": "src/Ctl.cs", "line": 5, "cwe": "CWE-639"},
    ])
    b = _results_dir(tmp_path, "b", [
        {"id": "VULN-001", "file": "./src/Repo.cs", "line": 12, "cwe": "CWE-089"},
    ])
    r = stability.findings_stability([a, b])
    assert r["per_run_counts"] == [2, 1]
    assert r["union"] == 2 and r["core_all_runs"] == 1
    assert r["mean_pairwise_jaccard"] == 0.5


def test_findings_stability_readme_fallback(tmp_path):
    d = tmp_path / "r"
    d.mkdir()
    (d / "README.md").write_text(
        "# Report\n\n### [VULN-001] SQLi\n| Field | Value |\n|---|---|\n"
        "| **CWE** | CWE-89: SQL Injection |\n| **Location** | `src/Repo.java:42` |\n"
    )
    assert stability.load_findings(str(d)) == [{"id": "VULN-001", "file": "src/repo.java", "cwe": "CWE-89"}]


def test_benchmark_stability(tmp_path):
    s1 = {"judgments": {"A": {"detected": True}, "B": {"detected": True}, "D": {"detected": True, "expected": "not_vulnerable"}}}
    s2 = {"judgments": {"A": {"detected": True}, "B": {"detected": False}}}
    p1, p2 = tmp_path / "s1.json", tmp_path / "s2.json"
    p1.write_text(json.dumps(s1))
    p2.write_text(json.dumps(s2))
    r = stability.benchmark_stability([str(p1), str(p2)])
    assert r["recall_per_run"] == [1.0, 0.5]
    assert r["flaky_findings"] == ["B"]
    assert r["pass_at_n"] == 1.0 and r["pass_all_n"] == 0.5


def test_stability_cli_requires_two_inputs(capsys, tmp_path):
    assert stability.main(["findings", str(tmp_path)]) == 2


def test_owasp_benchmark_import(tmp_path):
    from local_harness.benchmark.ground_truth import import_owasp_benchmark as imp
    csv_path = tmp_path / "expected.csv"
    csv_path.write_text(
        "# test name, category, real vulnerability, cwe, Benchmark version: 1.2, 2016-06-1\n"
        "BenchmarkTest00001,pathtraver,true,22\n"
        "BenchmarkTest00002,pathtraver,false,22\n"
        "BenchmarkTest00003,sqli,true,89\n"
        "BenchmarkTest00004,sqli,true,89\n"
    )
    out = tmp_path / "gt.json"
    assert imp.main(["--csv", str(csv_path), "--commit", "abcdef1", "--per-category", "1", "--out", str(out)]) == 0
    gt = json.loads(out.read_text())
    assert {g["expected"] for g in gt} == {"vulnerable", "not_vulnerable"}
    assert sum(1 for g in gt if g["type"] == "SQLInjection") == 1
    assert all(g["source_code"].endswith("/tree/abcdef1") for g in gt)
    with pytest.raises(ValueError):
        imp.to_ground_truth(imp.parse_csv(str(csv_path)), imp.DEFAULT_REPO, "main")


def test_export_sarif(tmp_path):
    from local_harness import export_sarif
    (tmp_path / "findings.json").write_text(json.dumps({
        "run_id": "r1", "findings": [
            {"id": "VULN-001", "title": "SQLi", "cwe": "CWE-89", "severity": "High",
             "file": "src\\Repo.cs", "line": 42, "exploit_test_result": "PASS"}]}))
    assert export_sarif.main([str(tmp_path)]) == 0
    sarif = json.loads((tmp_path / "findings.sarif").read_text())
    res = sarif["runs"][0]["results"][0]
    assert res["level"] == "error" and res["ruleId"] == "CWE-89"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/Repo.cs"
    assert export_sarif.main([str(tmp_path / "missing")]) == 2
