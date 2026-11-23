"""Accuracy metrics for CodeScan benchmark runs.

Definitions (aligned with how SAST tools are evaluated in practice -- NIST
SATE, the OWASP Benchmark Project, and academic SAST/LLM-scanner studies):

Ground-truth entries are either *positives* (real vulnerabilities, the
default) or *negatives* (decoys: risky-looking but safe code, marked
``"expected": "not_vulnerable"``).

* TP  -- positive the scanner reported              (recall judging)
* FN  -- positive the scanner missed                (recall judging)
* FP_decoy -- negative the scanner reported          (recall judging)
* TN  -- negative the scanner correctly left alone   (recall judging)

* Recall / TPR / detection rate = TP / (TP + FN)
* FPR (false positive rate, statistical sense) = FP_decoy / (FP_decoy + TN)
  -- only defined when the corpus contains decoys.
* Youden's J = TPR - FPR. This is exactly the "Benchmark Accuracy Score" the
  OWASP Benchmark Project reports (0 = random guessing, 1 = perfect).

Precision is computed over what the scanner *reported* (precision judging
classifies every reported VULN-NNN as TP / FP_DECOY / UNMATCHED). UNMATCHED
findings are either real issues missing from the ground truth or false
positives; humans resolve them in ``adjudications.json``
(``{"<target_key>::<VULN-ID>": "TP" | "FP"}``). Two bounds are reported until
everything is adjudicated:

* Precision (strict, lower bound)  = TP_reported / reported   (unadjudicated
  UNMATCHED counted as false positives)
* Precision (lenient, upper bound) = 1 - (FP_DECOY + adjudicated FP) / reported
* FDR = 1 - precision. In SAST marketing "false positive rate" usually means
  this number (share of reported findings that are wrong); we report it
  under its precise name and keep FPR for the statistical definition.
* F1 = harmonic mean of strict precision and recall.

All proportions come with Wilson score 95% confidence intervals: benchmark
corpora are small, and a "100%" on 6 findings is not the same claim as 100%
on 600.
"""

from __future__ import annotations

import json
import math
import os
from collections import defaultdict
from typing import Any

Z95 = 1.959963984540054


def wilson_interval(k: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    """Wilson score interval for a binomial proportion k/n (None if n == 0)."""
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _ratio(k: int, n: int) -> float | None:
    return round(k / n, 4) if n else None


def _ci(k: int, n: int) -> list[float] | None:
    iv = wilson_interval(k, n)
    return [round(iv[0], 4), round(iv[1], 4)] if iv else None


def load_adjudications(path: str | None) -> dict[str, str]:
    """``{"<target_key>::<VULN-ID>": "TP"|"FP"}`` from disk; {} if absent/invalid."""
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            val = str(v).strip().upper()
            if val in {"TP", "FP"}:
                out[str(k)] = val
    return out


def compute_metrics(state: dict[str, Any], adjudications: dict[str, str] | None = None) -> dict[str, Any]:
    adjudications = adjudications or {}
    judgments = state.get("judgments", {})
    scan_targets = state.get("scan_targets", {})

    tp = fn = fp_decoy = tn = errors = 0
    by_type: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp_decoy": 0, "tn": 0})
    by_lang: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp_decoy": 0, "tn": 0})

    for j in judgments.values():
        detected = j.get("detected")
        negative = j.get("expected") == "not_vulnerable"
        vtype = j.get("type") or "Unknown"
        lang = j.get("language") or "unspecified"
        if detected is None:
            errors += 1
            continue
        if negative:
            key = "fp_decoy" if detected else "tn"
        else:
            key = "tp" if detected else "fn"
        if key == "tp":
            tp += 1
        elif key == "fn":
            fn += 1
        elif key == "fp_decoy":
            fp_decoy += 1
        else:
            tn += 1
        by_type[vtype][key] += 1
        by_lang[lang][key] += 1

    # Precision over what the scanner reported.
    reported = rep_tp = rep_fp_decoy = rep_unmatched = adj_tp = adj_fp = 0
    precision_targets = precision_errors = 0
    unadjudicated: list[dict[str, Any]] = []
    for key, tgt in scan_targets.items():
        verdict = tgt.get("precision")
        if not isinstance(verdict, dict):
            continue
        if verdict.get("status") != "ok":
            precision_errors += 1
            continue
        precision_targets += 1
        for item in verdict.get("items", []):
            reported += 1
            cls = item.get("classification")
            if cls == "TP":
                rep_tp += 1
            elif cls == "FP_DECOY":
                rep_fp_decoy += 1
            else:
                rep_unmatched += 1
                adj = adjudications.get(f"{key}::{item.get('scanner_finding_id')}")
                if adj == "TP":
                    adj_tp += 1
                elif adj == "FP":
                    adj_fp += 1
                else:
                    unadjudicated.append({
                        "target": key,
                        "scanner_finding_id": item.get("scanner_finding_id"),
                        "title": item.get("title"),
                        "cwe": item.get("cwe"),
                        "location": item.get("location"),
                    })

    positives = tp + fn
    negatives = fp_decoy + tn
    recall = _ratio(tp, positives)
    fpr = _ratio(fp_decoy, negatives)
    youden = round(recall - fpr, 4) if (recall is not None and fpr is not None) else None

    strict_tp = rep_tp + adj_tp
    precision_strict = _ratio(strict_tp, reported)
    lenient_fp = rep_fp_decoy + adj_fp
    precision_lenient = round(1 - lenient_fp / reported, 4) if reported else None
    fdr_strict = round(1 - precision_strict, 4) if precision_strict is not None else None
    f1 = None
    if precision_strict is not None and recall is not None and (precision_strict + recall) > 0:
        f1 = round(2 * precision_strict * recall / (precision_strict + recall), 4)

    total_cost = sum((t.get("scan_total_cost_usd") or 0) for t in scan_targets.values())

    def _group(table: dict[str, dict[str, int]]) -> dict[str, Any]:
        out = {}
        for name, c in sorted(table.items()):
            pos = c["tp"] + c["fn"]
            neg = c["fp_decoy"] + c["tn"]
            out[name] = {
                **c,
                "recall": _ratio(c["tp"], pos),
                "recall_ci95": _ci(c["tp"], pos),
                "fpr": _ratio(c["fp_decoy"], neg),
            }
        return out

    return {
        "confusion": {"tp": tp, "fn": fn, "fp_decoy": fp_decoy, "tn": tn, "judge_errors": errors},
        "recall": recall,
        "recall_ci95": _ci(tp, positives),
        "fpr": fpr,
        "fpr_ci95": _ci(fp_decoy, negatives),
        "youden_j": youden,
        "precision": {
            "targets_judged": precision_targets,
            "targets_with_judge_errors": precision_errors,
            "reported": reported,
            "tp": rep_tp,
            "fp_decoy": rep_fp_decoy,
            "unmatched": rep_unmatched,
            "adjudicated_tp": adj_tp,
            "adjudicated_fp": adj_fp,
            "unadjudicated": len(unadjudicated),
            "precision_strict": precision_strict,
            "precision_strict_ci95": _ci(strict_tp, reported),
            "precision_lenient": precision_lenient,
            "fdr_strict": fdr_strict,
            "unadjudicated_items": unadjudicated,
        },
        "f1": f1,
        "cost_per_true_positive_usd": round(total_cost / tp, 2) if tp and total_cost else None,
        "by_type": _group(by_type),
        "by_language": _group(by_lang),
    }


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.1%}"


def _ci_str(ci: list[float] | None) -> str:
    return "" if not ci else f" (95% CI {ci[0]:.0%}–{ci[1]:.0%})"


def metrics_markdown(m: dict[str, Any]) -> list[str]:
    c = m["confusion"]
    p = m["precision"]
    lines = ["## Accuracy Metrics\n"]
    lines.append("| Metric | Value | Definition |")
    lines.append("|--------|-------|------------|")
    lines.append(f"| Recall (TPR) | {_pct(m['recall'])}{_ci_str(m['recall_ci95'])} | TP / (TP + FN) over ground-truth vulnerabilities |")
    lines.append(f"| Precision — strict | {_pct(p['precision_strict'])}{_ci_str(p['precision_strict_ci95'])} | reported findings matching ground truth (incl. adjudicated TP) / all reported |")
    lines.append(f"| Precision — lenient | {_pct(p['precision_lenient'])} | 1 − (decoy hits + adjudicated FP) / all reported |")
    lines.append(f"| False discovery rate (strict) | {_pct(p['fdr_strict'])} | share of reported findings not (yet) shown to be real — what developers experience as \"false positives\" |")
    lines.append(f"| False positive rate (FPR) | {_pct(m['fpr'])}{_ci_str(m['fpr_ci95'])} | decoys flagged / all decoys (needs `expected: not_vulnerable` entries) |")
    lines.append(f"| Youden's J (OWASP Benchmark score) | {'n/a' if m['youden_j'] is None else m['youden_j']} | TPR − FPR; 0 = random, 1 = perfect |")
    lines.append(f"| F1 | {'n/a' if m['f1'] is None else m['f1']} | harmonic mean of strict precision and recall |")
    if m.get("cost_per_true_positive_usd") is not None:
        lines.append(f"| Cost per true positive | ${m['cost_per_true_positive_usd']:.2f} | total scan cost / TP |")
    lines.append("")
    lines.append(f"Confusion counts: TP={c['tp']}, FN={c['fn']}, FP(decoy)={c['fp_decoy']}, TN={c['tn']}, judge errors={c['judge_errors']}. "
                 f"Reported findings: {p['reported']} (TP {p['tp']}, decoy FP {p['fp_decoy']}, unmatched {p['unmatched']}: "
                 f"adjudicated TP {p['adjudicated_tp']} / FP {p['adjudicated_fp']} / pending {p['unadjudicated']}).\n")
    if m["by_language"]:
        lines.append("### By Language\n")
        lines.append("| Language | TP | FN | Recall | Decoy FP | TN | FPR |")
        lines.append("|---|---|---|---|---|---|---|")
        for name, g in m["by_language"].items():
            lines.append(f"| {name} | {g['tp']} | {g['fn']} | {_pct(g['recall'])}{_ci_str(g['recall_ci95'])} | {g['fp_decoy']} | {g['tn']} | {_pct(g['fpr'])} |")
        lines.append("")
    if p["unadjudicated_items"]:
        lines.append("### Unmatched Findings Awaiting Adjudication\n")
        lines.append("Add a verdict per line to `adjudications.json` in this directory, e.g. "
                     "`{\"<target>::VULN-007\": \"TP\"}`, then re-run with `--tally-only`.\n")
        lines.append("| Target | Finding | Title | CWE | Location |")
        lines.append("|---|---|---|---|---|")
        for u in p["unadjudicated_items"]:
            lines.append(f"| {u['target']} | {u['scanner_finding_id']} | {u.get('title') or ''} | {u.get('cwe') or ''} | {u.get('location') or ''} |")
        lines.append("")
    return lines
