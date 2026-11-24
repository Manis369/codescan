"""CLI entry point for static-scan (see ../docs/ARCHITECTURE.md).

Runs Semgrep (language rulesets auto-selected: C#, Java, JS/TS, Python, Go,
...), Bandit, Gitleaks, and dependency-CVE audits (pip-audit, npm audit,
osv-scanner for Maven/Gradle/NuGet/Go/..., opt-in dotnet-audit) against a
checkout, assembles the results into the shape defined
by ``static_findings.schema.json``, validates them against that schema, and
writes the result to disk (default: ``<repo-path>/static_findings.json``).

Usage:
    python -m static_scan.run --repo-path /path/to/checkout
    python -m static_scan.run --repo-path /path/to/checkout --out results/static_findings.json
    python -m static_scan.run --repo-path . --tools semgrep,gitleaks   # skip bandit/dependency-audit
    python -m static_scan.run --repo-path . --skip-validation          # for local debugging only
    python -m static_scan.run --repo-path . --sarif out/static.sarif   # also emit SARIF 2.1.0

Exit codes: 0 on success (regardless of whether findings were produced --
finding vulnerabilities is not a failure of the scan itself), 2 on a usage
error (bad --repo-path, bad --tools name), 3 if output schema validation
fails (should not happen in normal operation; indicates a bug in this tool).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any

from static_scan.scanners import (
    detect_languages,
    dotnet_entry_points,
    vendored_js_files,
    osv_manifests,
    run_bandit,
    run_dependency_audit,
    run_gitleaks,
    run_semgrep,
)

ALL_TOOLS = ("semgrep", "bandit", "gitleaks", "dependency-audit")
SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static_findings.schema.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_all(
    repo_path: str,
    tools: tuple[str, ...] = ALL_TOOLS,
    timeout: int = 300,
) -> dict[str, Any]:
    """Runs the requested tools against repo_path and returns a dict matching
    static_findings.schema.json. Does not validate or write -- callers that
    want validation should use main()/the CLI, or call validate_output()
    themselves (e.g. from codescan-agent's pre-scan integration)."""
    started_at = _utc_now_iso()
    languages = detect_languages(repo_path)
    findings: list[dict[str, Any]] = []
    tools_run: list[str] = []
    tools_skipped: list[dict[str, str]] = []

    if "semgrep" in tools:
        f, skip = run_semgrep(repo_path, timeout=timeout)
        findings.extend(f)
        tools_skipped.append(skip) if skip else tools_run.append("semgrep")

    if "bandit" in tools:
        f, skip = run_bandit(repo_path, timeout=timeout)
        findings.extend(f)
        tools_skipped.append(skip) if skip else tools_run.append("bandit")

    if "gitleaks" in tools:
        f, skip = run_gitleaks(repo_path, timeout=timeout)
        findings.extend(f)
        tools_skipped.append(skip) if skip else tools_run.append("gitleaks")

    if "dependency-audit" in tools:
        f, skips = run_dependency_audit(repo_path, timeout=timeout)
        findings.extend(f)
        tools_skipped.extend(skips)
        # pip-audit and npm-audit are each reported individually in tools_run/
        # tools_skipped (they're separate enum values in the schema), so a
        # repo with only a package-lock.json doesn't get a spurious
        # "pip-audit skipped" entry, and vice versa.
        for sub_tool, req_marker, missing_reason_prefix in (
            ("pip-audit", ("requirements.txt", "requirements-dev.txt"), "pip-audit"),
            ("npm-audit", ("package-lock.json",), "npm-audit"),
        ):
            skipped_names = {s["tool"] for s in tools_skipped}
            has_marker = any(os.path.exists(os.path.join(repo_path, m)) for m in req_marker)
            if sub_tool not in skipped_names and has_marker:
                tools_run.append(sub_tool)
        skipped_names = {s["tool"] for s in tools_skipped}
        if "osv-scanner" not in skipped_names and osv_manifests(repo_path):
            tools_run.append("osv-scanner")
        if "dotnet-audit" not in skipped_names and dotnet_entry_points(repo_path):
            tools_run.append("dotnet-audit")
        if "retire" not in skipped_names and vendored_js_files(repo_path):
            tools_run.append("retire")

    return {
        "schema_version": "1",
        "repo_path": os.path.abspath(repo_path),
        "started_at": started_at,
        "finished_at": _utc_now_iso(),
        "languages": languages,
        "tools_run": tools_run,
        "tools_skipped": tools_skipped,
        "findings": findings,
    }


_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def to_sarif(payload: dict[str, Any]) -> dict[str, Any]:
    """Convert a static_findings payload to SARIF 2.1.0 (one run per tool) so
    results can be uploaded to GitLab/GitHub code scanning, DefectDojo,
    Azure DevOps, or any SARIF viewer."""
    runs: dict[str, dict[str, Any]] = {}
    for f in payload.get("findings", []):
        tool = f["tool"]
        run = runs.setdefault(tool, {"tool": {"driver": {"name": tool, "informationUri": "", "rules": []}}, "results": []})
        rule_id = f.get("cwe") or f["title"]
        if rule_id not in {r["id"] for r in run["tool"]["driver"]["rules"]}:
            run["tool"]["driver"]["rules"].append({"id": rule_id, "name": f["title"][:120], "shortDescription": {"text": f["title"][:240]}})
        location: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f["file_path"].replace("\\", "/")}}}
        if f.get("line_start"):
            location["physicalLocation"]["region"] = {"startLine": int(f["line_start"])}
            if f.get("line_end"):
                location["physicalLocation"]["region"]["endLine"] = int(f["line_end"])
        run["results"].append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(str(f.get("severity", "")).upper(), "warning"),
            "message": {"text": f.get("description") or f["title"]},
            "locations": [location],
            "partialFingerprints": {"codescanFindingId": f["id"]},
            "properties": {"severity": f.get("severity"), "confidence": f.get("confidence"), "owasp": f.get("owasp_category")},
        })
    for tool in payload.get("tools_run", []):
        runs.setdefault(tool, {"tool": {"driver": {"name": tool, "informationUri": "", "rules": []}}, "results": []})
    for run in runs.values():
        if not run["tool"]["driver"]["informationUri"]:
            del run["tool"]["driver"]["informationUri"]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": list(runs.values()),
    }


def validate_output(payload: dict[str, Any], schema_path: str = SCHEMA_PATH) -> None:
    """Raises jsonschema.ValidationError if payload doesn't conform."""
    import jsonschema

    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)
    jsonschema.validate(instance=payload, schema=schema)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo-path", required=True, help="Path to the checkout to scan.")
    parser.add_argument(
        "--out",
        default=None,
        help="Output path for the JSON report (default: <repo-path>/static_findings.json).",
    )
    parser.add_argument(
        "--tools",
        default=",".join(ALL_TOOLS),
        help=f"Comma-separated subset of tools to run (default: all -- {','.join(ALL_TOOLS)}).",
    )
    parser.add_argument("--timeout", type=int, default=300, help="Per-tool timeout in seconds (default: 300).")
    parser.add_argument("--sarif", default=None, help="Also write the findings as SARIF 2.1.0 to this path.")
    parser.add_argument(
        "--skip-validation",
        action="store_true",
        help="Skip jsonschema validation of the output before writing (debugging only).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if not os.path.isdir(args.repo_path):
        print(f"error: --repo-path {args.repo_path!r} is not a directory", file=sys.stderr)
        return 2

    requested = tuple(t.strip() for t in args.tools.split(",") if t.strip())
    unknown = [t for t in requested if t not in ALL_TOOLS]
    if unknown:
        print(f"error: unknown tool(s) in --tools: {unknown} (valid: {ALL_TOOLS})", file=sys.stderr)
        return 2

    payload = run_all(args.repo_path, tools=requested, timeout=args.timeout)

    if not args.skip_validation:
        try:
            validate_output(payload)
        except Exception as exc:  # noqa: BLE001
            print(f"error: static-scan produced output that fails schema validation: {exc}", file=sys.stderr)
            return 3

    out_path = args.out or os.path.join(args.repo_path, "static_findings.json")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")

    if args.sarif:
        os.makedirs(os.path.dirname(os.path.abspath(args.sarif)) or ".", exist_ok=True)
        with open(args.sarif, "w", encoding="utf-8") as f:
            json.dump(to_sarif(payload), f, indent=2)
            f.write("\n")

    print(
        f"static-scan: {len(payload['findings'])} finding(s), "
        f"{len(payload['tools_run'])} tool(s) ran, "
        f"{len(payload['tools_skipped'])} tool(s) skipped -> {out_path}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
