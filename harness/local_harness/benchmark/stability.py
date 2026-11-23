"""Run-to-run stability of CodeScan results (quantifying non-determinism).

The ``/scan`` workflow is LLM-driven and therefore non-deterministic: two
scans of the same commit can report different findings. This tool measures
how much, so stability can be reported alongside accuracy.

Two modes:

1. **Findings mode** (no ground truth needed) -- compare the findings of N
   scans of the *same* repository/commit::

       python -m local_harness.benchmark.stability findings RUN1_DIR RUN2_DIR [RUN3_DIR ...]

   Each argument is a ``*_CODESCAN_RESULTS_*`` directory (or a harness
   ``artifacts/<target>`` directory) containing ``findings.json`` (preferred)
   or the report ``README.md``. Findings are fingerprinted as
   ``(normalized file path, CWE)`` -- line numbers and wording are ignored
   because they legitimately drift between runs.

   Reports: per-run counts, union, core (found in every run), mean pairwise
   Jaccard similarity, and how many runs found each fingerprint.

2. **Benchmark mode** -- compare N benchmark ``state.json`` files (one per
   repeated run, e.g. produced with different CODESCAN_HARNESS_RESULTS_DIR)::

       python -m local_harness.benchmark.stability benchmark results/run1/state.json results/run2/state.json ...

   Reports, per ground-truth finding, the detection rate across runs
   (k/N), mean and standard deviation of recall, and the "flaky" findings
   (detected in some runs but not all). ``pass@N`` = found in at least one
   of N runs; ``pass^N`` = found in all N runs.

Add ``--json`` for machine-readable output.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import re
import statistics
import sys
from typing import Any

_SECTION_RE = re.compile(r"^#{2,4}\s*\[?(VULN-[A-Z0-9-]+)\]?\s*(.*)$", re.MULTILINE)
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_LOCATION_RE = re.compile(r"\|\s*\*\*Location\*\*\s*\|\s*`?([^|`]+?)`?\s*\|", re.IGNORECASE)


def _norm_path(path: str) -> str:
    p = (path or "").strip().replace("\\", "/")
    p = re.sub(r":\d+(-\d+)?$", "", p)  # strip :line or :line-line
    p = p.lstrip("./")
    return p.lower()


def _norm_cwe(cwe: Any) -> str:
    m = _CWE_RE.search(str(cwe or ""))
    return f"CWE-{int(m.group(1))}" if m else "CWE-?"


def load_findings(results_dir: str) -> list[dict[str, str]]:
    """[{id, file, cwe}] from findings.json, else parsed from README.md."""
    fj = os.path.join(results_dir, "findings.json")
    if os.path.isfile(fj):
        with open(fj, "r", encoding="utf-8") as f:
            data = json.load(f)
        out = []
        for item in data.get("findings", []) or []:
            out.append({
                "id": str(item.get("id", "")),
                "file": _norm_path(str(item.get("file", ""))),
                "cwe": _norm_cwe(item.get("cwe")),
            })
        return out
    readme = os.path.join(results_dir, "README.md")
    if not os.path.isfile(readme):
        raise FileNotFoundError(f"neither findings.json nor README.md in {results_dir}")
    with open(readme, "r", encoding="utf-8") as f:
        text = f.read()
    matches = list(_SECTION_RE.finditer(text))
    out = []
    for i, m in enumerate(matches):
        body = text[m.end(): matches[i + 1].start() if i + 1 < len(matches) else len(text)]
        loc = _LOCATION_RE.search(body)
        cwe = _CWE_RE.search(body)
        out.append({
            "id": m.group(1),
            "file": _norm_path(loc.group(1) if loc else ""),
            "cwe": _norm_cwe(cwe.group(0) if cwe else None),
        })
    return out


def fingerprints(findings: list[dict[str, str]]) -> set[tuple[str, str]]:
    return {(f["file"], f["cwe"]) for f in findings}


def jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def findings_stability(dirs: list[str]) -> dict[str, Any]:
    runs = [fingerprints(load_findings(d)) for d in dirs]
    union = set().union(*runs) if runs else set()
    core = set.intersection(*runs) if runs else set()
    pairs = [jaccard(a, b) for a, b in itertools.combinations(runs, 2)]
    freq = {fp: sum(fp in r for r in runs) for fp in union}
    n = len(runs)
    return {
        "runs": n,
        "per_run_counts": [len(r) for r in runs],
        "union": len(union),
        "core_all_runs": len(core),
        "majority": sum(1 for c in freq.values() if c * 2 > n),
        "mean_pairwise_jaccard": round(statistics.mean(pairs), 4) if pairs else None,
        "min_pairwise_jaccard": round(min(pairs), 4) if pairs else None,
        "fingerprints": [
            {"file": fp[0], "cwe": fp[1], "found_in": c, "of": n}
            for fp, c in sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
    }


def benchmark_stability(state_files: list[str]) -> dict[str, Any]:
    states = []
    for path in state_files:
        with open(path, "r", encoding="utf-8") as f:
            states.append(json.load(f))
    n = len(states)
    detections: dict[str, list[bool | None]] = {}
    for s in states:
        for fid, j in (s.get("judgments") or {}).items():
            if j.get("expected") == "not_vulnerable":
                continue
            detections.setdefault(fid, [])
    for s in states:
        for fid in detections:
            j = (s.get("judgments") or {}).get(fid)
            detections[fid].append(None if j is None else j.get("detected"))
    recalls = []
    for s in states:
        js = [j for j in (s.get("judgments") or {}).values() if j.get("expected") != "not_vulnerable"]
        judged = [j for j in js if j.get("detected") is not None]
        if judged:
            recalls.append(sum(1 for j in judged if j["detected"]) / len(judged))
    per_finding = []
    flaky = []
    for fid, vals in sorted(detections.items()):
        hits = sum(1 for v in vals if v is True)
        judged = sum(1 for v in vals if v is not None)
        per_finding.append({"finding_id": fid, "detected_in": hits, "judged_in": judged})
        if 0 < hits < judged:
            flaky.append(fid)
    judged_all = [p for p in per_finding if p["judged_in"] == n]
    return {
        "runs": n,
        "recall_per_run": [round(r, 4) for r in recalls],
        "recall_mean": round(statistics.mean(recalls), 4) if recalls else None,
        "recall_stdev": round(statistics.stdev(recalls), 4) if len(recalls) > 1 else None,
        "pass_at_n": round(sum(1 for p in judged_all if p["detected_in"] > 0) / len(judged_all), 4) if judged_all else None,
        "pass_all_n": round(sum(1 for p in judged_all if p["detected_in"] == n) / len(judged_all), 4) if judged_all else None,
        "flaky_findings": flaky,
        "per_finding": per_finding,
    }


def _print_findings(r: dict[str, Any]) -> None:
    print(f"Runs compared:              {r['runs']}")
    print(f"Findings per run:           {r['per_run_counts']}")
    print(f"Union / core (all runs):    {r['union']} / {r['core_all_runs']}  (majority: {r['majority']})")
    print(f"Mean pairwise Jaccard:      {r['mean_pairwise_jaccard']}  (min {r['min_pairwise_jaccard']})")
    print()
    print(f"{'found':>7}  {'CWE':<9} file")
    for fp in r["fingerprints"]:
        print(f"{fp['found_in']:>3}/{fp['of']:<3}  {fp['cwe']:<9} {fp['file']}")


def _print_benchmark(r: dict[str, Any]) -> None:
    print(f"Runs compared:      {r['runs']}")
    print(f"Recall per run:     {r['recall_per_run']}")
    print(f"Recall mean ± sd:   {r['recall_mean']} ± {r['recall_stdev']}")
    print(f"pass@N / pass^N:    {r['pass_at_n']} / {r['pass_all_n']}")
    print(f"Flaky findings:     {', '.join(r['flaky_findings']) or 'none'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure run-to-run stability of CodeScan results.")
    sub = parser.add_subparsers(dest="mode", required=True)
    pf = sub.add_parser("findings", help="compare results dirs from repeated scans of one repo/commit")
    pf.add_argument("dirs", nargs="+")
    pf.add_argument("--json", action="store_true")
    pb = sub.add_parser("benchmark", help="compare benchmark state.json files from repeated runs")
    pb.add_argument("states", nargs="+")
    pb.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.mode == "findings":
        if len(args.dirs) < 2:
            print("error: need at least two results directories", file=sys.stderr)
            return 2
        result = findings_stability(args.dirs)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_findings(result)
    else:
        if len(args.states) < 2:
            print("error: need at least two state.json files", file=sys.stderr)
            return 2
        result = benchmark_stability(args.states)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_benchmark(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
