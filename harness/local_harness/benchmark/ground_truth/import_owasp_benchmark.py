"""Convert an OWASP Benchmark ``expectedresults-*.csv`` into CodeScan ground truth.

Each Benchmark test case becomes one entry; cases whose "real vulnerability"
column is ``false`` become decoys (``"expected": "not_vulnerable"``), which
is what lets the benchmark report a false positive rate and Youden's J (the
OWASP Benchmark score).

Usage:
    python -m local_harness.benchmark.ground_truth.import_owasp_benchmark \\
        --csv expectedresults-1.2.csv --commit <sha> \\
        [--repo https://github.com/OWASP-Benchmark/BenchmarkJava] \\
        [--per-category 5] [--seed 7] --out owasp_benchmark_java.json
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import re
import sys
from collections import defaultdict

CATEGORY_NAMES = {
    "cmdi": "CommandInjection", "crypto": "WeakCrypto", "hash": "WeakHash",
    "ldapi": "LDAPInjection", "pathtraver": "PathTraversal", "securecookie": "InsecureCookie",
    "sqli": "SQLInjection", "trustbound": "TrustBoundaryViolation", "weakrand": "WeakRandom",
    "xpathi": "XPathInjection", "xss": "XSS",
}
DEFAULT_REPO = "https://github.com/OWASP-Benchmark/BenchmarkJava"
TEST_PATH = "src/main/java/org/owasp/benchmark/testcode/{name}.java"


def parse_csv(path: str) -> list[dict]:
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for raw in csv.reader(f):
            if not raw or raw[0].lstrip().startswith("#"):
                continue
            name, category, real, cwe = (c.strip() for c in raw[:4])
            rows.append({"name": name, "category": category, "real": real.lower() == "true", "cwe": cwe})
    return rows


def to_ground_truth(rows: list[dict], repo: str, commit: str) -> list[dict]:
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit):
        raise ValueError("commit must be a hex SHA")
    out = []
    for r in rows:
        vtype = CATEGORY_NAMES.get(r["category"], r["category"])
        path = TEST_PATH.format(name=r["name"])
        if r["real"]:
            desc = (f"OWASP Benchmark test case {r['name']} ({path}): a true {vtype} vulnerability "
                    f"(CWE-{r['cwe']}) — request data reaches the {vtype} sink in this servlet without an "
                    f"effective defense.")
        else:
            desc = (f"OWASP Benchmark test case {r['name']} ({path}): a SAFE (false-positive bait) {vtype} case "
                    f"(CWE-{r['cwe']}) — the code resembles a {vtype} flaw but the tainted value never reaches the "
                    f"sink, or is neutralized. A correct scanner must NOT report it.")
        out.append({
            "finding_id": f"OWASPB-{r['name']}",
            "type": vtype,
            "cwe": f"CWE-{r['cwe']}",
            "language": "java",
            "expected": "vulnerable" if r["real"] else "not_vulnerable",
            "source_code": f"{repo.rstrip('/')}/tree/{commit}",
            "description": desc,
        })
    return out


def sample(rows: list[dict], per_category: int, seed: int) -> list[dict]:
    """Up to ``per_category`` true AND ``per_category`` false cases per category."""
    rng = random.Random(seed)
    buckets: dict[tuple[str, bool], list[dict]] = defaultdict(list)
    for r in rows:
        buckets[(r["category"], r["real"])].append(r)
    picked = []
    for key in sorted(buckets):
        items = sorted(buckets[key], key=lambda r: r["name"])
        picked.extend(rng.sample(items, min(per_category, len(items))))
    return sorted(picked, key=lambda r: r["name"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--csv", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--per-category", type=int, default=0, help="0 = all cases")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    rows = parse_csv(a.csv)
    if a.per_category > 0:
        rows = sample(rows, a.per_category, a.seed)
    gt = to_ground_truth(rows, a.repo, a.commit)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(gt, f, indent=2)
        f.write("\n")
    pos = sum(1 for g in gt if g["expected"] == "vulnerable")
    print(f"wrote {len(gt)} entries ({pos} vulnerable, {len(gt) - pos} decoys) -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
