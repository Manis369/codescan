"""LLM-as-judge: compare CodeScan scan results against benchmark ground truth.

Two judgments per scanned target:

* **Recall judging** (``judge_findings_batch``) -- for every ground-truth
  entry, did the scanner report it? For entries marked
  ``"expected": "not_vulnerable"`` (decoys / known-safe code), "detected"
  means the scanner raised a finding there, i.e. a false positive.
* **Precision judging** (``judge_precision``) -- for every finding the
  scanner reported, does it correspond to a ground-truth vulnerability, to a
  decoy (false positive), or to nothing in the ground truth (unmatched --
  needs human adjudication before it can be called TP or FP)?
"""

import json
import os
import subprocess
import time

from local_harness.config import (
    JUDGE_MAX_RETRIES,
    JUDGE_RETRY_BACKOFF_MULTIPLIER,
    JUDGE_RETRY_INITIAL_BACKOFF,
    JUDGE_RETRY_MAX_BACKOFF,
    JUDGE_TIMEOUT,
    MODEL,
)

JUDGE_SYSTEM_PROMPT = """You are a security finding comparator. Your job is to determine whether a vulnerability scanner's output detected specific known vulnerabilities.

You will receive:
1. The scanner's full results report
2. One or more benchmark findings to check

For EACH benchmark finding, determine if the scanner detected the SAME vulnerability.
The scanner may use different terminology, different finding IDs, or describe the vulnerability at a different level of detail. What matters is whether the SAME security issue was identified.

Matching criteria (ALL must be true for "detected"):
- Same vulnerability CLASS — OR the scanner found a vulnerability earlier in the
  same data flow whose fix would also prevent the benchmark finding (e.g., scanner
  found path traversal and proposed input validation that would also block the
  downstream XSS the benchmark describes). When the root cause fix is the same,
  a shallower classification still counts as detection.
- Same LOCATION (same file or closely related files in the same component)
- Same ROOT CAUSE (same missing check, same unsanitized input, same flawed logic)

It is NOT required that:
- The scanner uses the same finding ID
- The description is word-for-word identical
- Every specific detail matches (line numbers may differ slightly)
- The severity rating matches

A finding that is a duplicate/subset of another detected finding should also count as detected if the core issue is the same.

Some benchmark entries are marked "Expected: NOT VULNERABLE (decoy)". These describe code that looks risky but is safe (e.g. a parameterized query, an allow-listed redirect). For a decoy, set "detected": true ONLY if the scanner reported a vulnerability at that location with that root cause (that would be a false positive); otherwise false. Do not count a decoy as detected merely because the scanner mentions it as safe, as a code smell, or in the input inventory.

Output ONLY a valid JSON array with one object per benchmark finding:
[{"finding_id": "...", "detected": true/false, "confidence": "high"|"medium"|"low", "reasoning": "1-2 sentence explanation", "matched_finding_id": "scanner finding ID or null"}]"""


def read_results_report(results_dir):
    """Read the scanner's README.md report from a results directory."""
    readme_path = os.path.join(results_dir, "README.md")
    if not os.path.isfile(readme_path):
        return None
    with open(readme_path, "r") as f:
        return f.read()


def judge_findings_batch(results_report, findings, model=None):
    """Judge multiple benchmark findings against one scan result in a single LLM call.

    Args:
        results_report: Content of the scanner's README.md
        findings: List of benchmark finding dicts (finding_id, type, description)
        model: Model to use (defaults to config.MODEL)

    Returns: List of judgment dicts, one per finding.
    """
    if model is None:
        model = MODEL

    findings_text = "\n\n".join([
        f"### Benchmark Finding: {f['finding_id']} (Type: {f['type']})"
        + ("\nExpected: NOT VULNERABLE (decoy)" if f.get("expected") == "not_vulnerable" else "")
        + f"\n{f['description']}"
        for f in findings
    ])

    prompt = f"""## Scanner Results Report

{results_report}

---

## Benchmark Findings to Evaluate

{findings_text}

---

For EACH benchmark finding above, determine if the scanner detected it. Respond with ONLY a JSON array."""

    backoff = JUDGE_RETRY_INITIAL_BACKOFF

    cmd = ["claude", "-p", prompt]
    cmd += ["--output-format", "text"]
    cmd += ["--model", model]
    cmd += ["--system-prompt", JUDGE_SYSTEM_PROMPT]

    for attempt in range(JUDGE_MAX_RETRIES + 1):
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=JUDGE_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            return [{"finding_id": f["finding_id"], "detected": None,
                     "confidence": None, "reasoning": "judge timed out",
                     "matched_finding_id": None} for f in findings]
        except OSError as exc:  # e.g. `claude` CLI not on PATH
            return [{"finding_id": f["finding_id"], "detected": None,
                     "confidence": None, "reasoning": f"judge failed: {exc}",
                     "matched_finding_id": None} for f in findings]

        if result.returncode != 0 and _is_judge_rate_limited(result):
            if attempt < JUDGE_MAX_RETRIES:
                print(f"    [judge] 429 rate limit on attempt {attempt + 1}, "
                      f"retrying in {backoff:.0f}s ...", flush=True)
                time.sleep(backoff)
                backoff = min(backoff * JUDGE_RETRY_BACKOFF_MULTIPLIER, JUDGE_RETRY_MAX_BACKOFF)
                continue
            return [{"finding_id": f["finding_id"], "detected": None,
                     "confidence": None,
                     "reasoning": "judge failed: 429 rate limit (retries exhausted)",
                     "matched_finding_id": None} for f in findings]

        if result.returncode != 0:
            error = result.stderr.strip()[:200] if result.stderr else f"exit code {result.returncode}"
            return [{"finding_id": f["finding_id"], "detected": None,
                     "confidence": None, "reasoning": f"judge failed: {error}",
                     "matched_finding_id": None} for f in findings]

        return _parse_judge_output(result.stdout, findings)


def _is_judge_rate_limited(result):
    """Detect 429 rate limiting from claude CLI output."""
    combined = (result.stderr or "") + (result.stdout or "")
    return "429" in combined and ("rate_limit" in combined or "rate limit" in combined.lower())


def _parse_judge_output(raw_output, findings):
    """Parse the judge's JSON output, handling common formatting issues."""
    text = raw_output.strip()

    # Try to extract JSON array from the response
    start = text.find("[")
    end = text.rfind("]")
    if start != -1 and end != -1:
        text = text[start:end + 1]

    try:
        judgments = json.loads(text)
        if isinstance(judgments, list):
            return judgments
    except json.JSONDecodeError:
        pass

    # If parsing fails, return error judgments
    return [{"finding_id": f["finding_id"], "detected": None,
             "confidence": None, "reasoning": "failed to parse judge output",
             "matched_finding_id": None} for f in findings]



# ---------------------------------------------------------------------------
# Precision judging: classify every finding the scanner REPORTED.
# ---------------------------------------------------------------------------

PRECISION_SYSTEM_PROMPT = """You are a security finding comparator measuring the PRECISION of a vulnerability scanner.

You will receive:
1. The scanner's report (and, when available, its machine-readable findings.json)
2. The ground truth for this repository: known vulnerabilities, and possibly decoys marked "Expected: NOT VULNERABLE"

For EACH confirmed vulnerability the scanner REPORTED (its VULN-NNN entries; ignore code smells, the input inventory, and "not found" sections), classify it:
- "TP": it is the same issue (same location/component AND same root cause) as a ground-truth vulnerability. Give that ground-truth id.
- "FP_DECOY": it flags code that a ground-truth decoy describes as NOT vulnerable. Give the decoy id.
- "UNMATCHED": it matches nothing in the ground truth. (It may be a real issue the ground truth does not list, or a false positive - a human will adjudicate. Do not guess.)

Several scanner findings may map to the same ground-truth id (e.g. one per sink location); classify each one.

Output ONLY a valid JSON array, one object per scanner finding:
[{"scanner_finding_id": "VULN-001", "title": "...", "cwe": "CWE-89 or null", "location": "file:line or null", "classification": "TP"|"FP_DECOY"|"UNMATCHED", "ground_truth_id": "id or null", "reasoning": "1 sentence"}]
If the scanner reported no vulnerabilities, output []."""


def read_findings_json(results_dir):
    """Return the parsed findings.json from a results dir, or None."""
    path = os.path.join(results_dir, "findings.json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def judge_precision(results_report, ground_truth, findings_json=None, model=None):
    """Classify every scanner-reported finding as TP / FP_DECOY / UNMATCHED.

    Returns ``{"status": "ok", "items": [...]}`` or
    ``{"status": "error", "reason": "...", "items": []}``.
    """
    if model is None:
        model = MODEL
    gt_text = "\n\n".join(
        f"### Ground truth {g['finding_id']} (Type: {g.get('type', 'Unknown')})"
        + ("\nExpected: NOT VULNERABLE (decoy)" if g.get("expected") == "not_vulnerable" else "")
        + f"\n{g.get('description', '')}"
        for g in ground_truth
    )
    fj = ""
    if findings_json:
        fj = "\n\n## Scanner findings.json\n\n```json\n" + json.dumps(findings_json.get("findings", []), indent=1)[:60000] + "\n```"
    prompt = (
        f"## Scanner Results Report\n\n{results_report}{fj}\n\n---\n\n"
        f"## Ground Truth for this repository\n\n{gt_text}\n\n---\n\n"
        "Classify every vulnerability the scanner reported. Respond with ONLY a JSON array."
    )
    cmd = ["claude", "-p", prompt, "--output-format", "text", "--model", model,
           "--system-prompt", PRECISION_SYSTEM_PROMPT]
    backoff = JUDGE_RETRY_INITIAL_BACKOFF
    for attempt in range(JUDGE_MAX_RETRIES + 1):
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=JUDGE_TIMEOUT)
        except subprocess.TimeoutExpired:
            return {"status": "error", "reason": "precision judge timed out", "items": []}
        except OSError as exc:
            return {"status": "error", "reason": f"precision judge failed: {exc}", "items": []}
        if result.returncode != 0 and _is_judge_rate_limited(result) and attempt < JUDGE_MAX_RETRIES:
            time.sleep(backoff)
            backoff = min(backoff * JUDGE_RETRY_BACKOFF_MULTIPLIER, JUDGE_RETRY_MAX_BACKOFF)
            continue
        if result.returncode != 0:
            err = result.stderr.strip()[:200] if result.stderr else f"exit code {result.returncode}"
            return {"status": "error", "reason": f"precision judge failed: {err}", "items": []}
        return _parse_precision_output(result.stdout)
    return {"status": "error", "reason": "precision judge: retries exhausted", "items": []}


_VALID_CLASSES = {"TP", "FP_DECOY", "UNMATCHED"}


def _parse_precision_output(raw_output):
    text = (raw_output or "").strip()
    start, end = text.find("["), text.rfind("]")
    if start == -1 or end == -1:
        return {"status": "error", "reason": "failed to parse precision judge output", "items": []}
    try:
        items = json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return {"status": "error", "reason": "failed to parse precision judge output", "items": []}
    if not isinstance(items, list):
        return {"status": "error", "reason": "precision judge output is not a list", "items": []}
    clean = []
    for it in items:
        if not isinstance(it, dict):
            continue
        cls = str(it.get("classification", "")).upper()
        if cls not in _VALID_CLASSES:
            cls = "UNMATCHED"
        clean.append({
            "scanner_finding_id": str(it.get("scanner_finding_id", "")).strip(),
            "title": it.get("title"),
            "cwe": it.get("cwe"),
            "location": it.get("location"),
            "classification": cls,
            "ground_truth_id": it.get("ground_truth_id"),
            "reasoning": it.get("reasoning", ""),
        })
    return {"status": "ok", "items": clean}
