"""Export a /scan results directory (findings.json) as SARIF 2.1.0.

SARIF is the interchange format GitLab/GitHub code-scanning dashboards,
Azure DevOps, DefectDojo and most IDE viewers ingest, so CodeScan findings
can sit next to SAST/SCA results in the same triage workflow.

Usage:
    python -m local_harness.export_sarif <results_dir> [--out <file.sarif>]

Default output: <results_dir>/findings.sarif
"""

from __future__ import annotations

import argparse
import json
import os
import sys

LEVEL = {"high+": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
SECURITY_SEVERITY = {"high+": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "informational": "1.0"}


def to_sarif(data: dict) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in data.get("findings", []) or []:
        cwe = str(f.get("cwe") or "CWE-unknown")
        sev = str(f.get("severity") or "Medium").lower()
        rules.setdefault(cwe, {
            "id": cwe,
            "name": cwe,
            "shortDescription": {"text": cwe},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[-1]}.html" if cwe[4:].isdigit() else None,
            "properties": {"tags": ["security", cwe]},
        })
        loc = {"physicalLocation": {"artifactLocation": {"uri": str(f.get("file") or "").replace("\\", "/")}}}
        if isinstance(f.get("line"), int) and f["line"] > 0:
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append({
            "ruleId": cwe,
            "level": LEVEL.get(sev, "warning"),
            "message": {"text": f"[{f.get('id')}] {f.get('title', '')}. Root cause: {f.get('root_cause', 'n/a')}. "
                                f"Entry point: {f.get('entry_point', 'n/a')}. Exploit test: {f.get('exploit_test_result', 'n/a')}."},
            "locations": [loc],
            "partialFingerprints": {"codescanId": f"{data.get('run_id', '')}:{f.get('id', '')}"},
            "properties": {
                "severity": f.get("severity"),
                "security-severity": SECURITY_SEVERITY.get(sev, "5.5"),
                "status": f.get("status"),
                "poc": f.get("poc"),
                "exploit_test": f.get("exploit_test"),
            },
        })
    for r in rules.values():
        if r["helpUri"] is None:
            del r["helpUri"]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeScan", "rules": list(rules.values()),
                                "properties": {"model": data.get("model"), "language_packs": data.get("language_packs")}}},
            "automationDetails": {"id": str(data.get("run_id", ""))},
            "results": results,
        }],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Export /scan findings.json as SARIF 2.1.0")
    ap.add_argument("results_dir")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    src = os.path.join(a.results_dir, "findings.json")
    if not os.path.isfile(src):
        print(f"error: {src} not found (re-run /scan with the current skill version)", file=sys.stderr)
        return 2
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    out = a.out or os.path.join(a.results_dir, "findings.sarif")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(to_sarif(data), f, indent=2)
        f.write("\n")
    print(f"wrote {len(data.get('findings', []))} result(s) -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
