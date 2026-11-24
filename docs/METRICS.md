# Measuring CodeScan: accuracy, false positives, stability, cost

This page defines the numbers CodeScan reports and how to produce them, so
the tool's performance can be stated with evidence rather than anecdotes.
The definitions follow how SAST tools are evaluated in practice (NIST SATE,
the OWASP Benchmark Project, and published SAST/LLM-scanner studies).

## 1. The metrics

### Detection quality (needs ground truth)

| Metric | Formula | Answers |
|---|---|---|
| **Recall** (TPR, detection rate) | TP / (TP + FN) | Of the known vulnerabilities, how many did CodeScan find? |
| **Precision** | TP_reported / all reported | Of what CodeScan reported, how much is real? |
| **False discovery rate (FDR)** | 1 − precision | What share of the report is noise? *This is what developers usually mean by "false positive rate".* |
| **False positive rate (FPR)** | FP_decoy / (FP_decoy + TN) | Of the known-safe look-alikes (decoys), how many did CodeScan wrongly flag? Needs decoys in the corpus. |
| **Youden's J** | TPR − FPR | The OWASP Benchmark "accuracy score": 0 = no better than guessing, 1 = perfect. Punishes tools that flag everything. |
| **F1** | 2·P·R / (P + R) | One-number balance of precision and recall. |
| Per-language / per-CWE recall and FPR | same, grouped | Is .NET/Java performance on par with Python? |

Every proportion is reported with a **Wilson 95% confidence interval**:
"6/6 detected" is a 95% CI of roughly 61–100%, not "100%".

**Precision has two bounds** until humans adjudicate. Precision judging
classifies every reported finding as `TP` (matches ground truth), `FP_DECOY`
(flags a known-safe decoy) or `UNMATCHED` (not in the ground truth — could be
a real bug the corpus misses, or a false positive):

- *Strict* (lower bound) counts unadjudicated UNMATCHED as false positives.
- *Lenient* (upper bound) counts only decoy hits and adjudicated FPs as false.

Adjudicate in `benchmark_results/adjudications.json`:

```json
{ "orders-api_1a2b3c4d::VULN-007": "TP", "orders-api_1a2b3c4d::VULN-009": "FP" }
```

then `python -m local_harness.benchmark.run --tally-only`. Once every UNMATCHED
item is adjudicated, strict = lenient = exact precision.

### Stability (no ground truth needed)

| Metric | Answers |
|---|---|
| Mean pairwise **Jaccard** of finding fingerprints `(file, CWE)` across N runs of the same commit | How similar are repeated scans? |
| Core (found in all runs) / majority / union | How many findings are stable vs. occasional? |
| **pass@N** / **pass^N** on a benchmark | Share of known vulnerabilities found in at least one / in all of N runs |
| Recall mean ± standard deviation over N runs | How much does a single-run number move? |

See [DETERMINISM.md](DETERMINISM.md) for why runs differ.

### Operational metrics (production use, no ground truth)

| Metric | How to collect |
|---|---|
| **Triage precision** = findings developers confirm / findings triaged | Label issues filed by `codescan-agent` (`confirmed` / `false-positive`) and count per month |
| **Exploit-test pass ratio** = findings with exploit test `PASS` / all findings | From `findings.json` (`exploit_test_result`) — evidence strength per finding |
| **llm-judge agreement** = CONFIRMED / (CONFIRMED + REJECTED) | From `llm_judge_verdicts.json`; disagreement is a triage priority signal |
| **Fix rate / time-to-fix** | Issue tracker (opened → closed), verified by `/codescan-fix-verify` |
| **Cost per scan / per true positive**, wall-clock time | Harness tally (`cost` section) or `codescan-agent` audit events |
| **Overlap with deterministic tools** | Compare `findings.json` with `static_findings.json` (same file + CWE): what the LLM finds that SAST cannot (logic/authz flaws), and vice versa |

## 2. Producing the numbers

### a. Build a ground-truth corpus

See [`harness/local_harness/benchmark/ground_truth/README.md`](../harness/local_harness/benchmark/ground_truth/README.md).
Minimum credible setup for the .NET + Java + Python claim:

- 3+ repositories per language family you care about, at fixed commits.
- Real, previously confirmed vulnerabilities (pen-test / bug-bounty /
  incident history: scan the parent of the fixing commit).
- **Decoys** (`"expected": "not_vulnerable"`) — safe uses of the same APIs —
  at least one per vulnerability class, or the FPR and Youden's J are
  undefined.
- Optional: a stratified sample of the OWASP Benchmark (Java) via
  `import_owasp_benchmark.py` for a public, labelled reference point.

### b. Run the benchmark

```bash
cd harness
pip install -e ".[dev]"
python -m local_harness.benchmark.run                 # clone → scan → recall judge → precision judge → tally
python -m local_harness.benchmark.run --tally-only    # after editing adjudications.json
```

Output: `benchmark_results/BENCHMARK_REPORT.md` (Accuracy Metrics table,
per-language table, decoy false positives, unmatched findings awaiting
adjudication, cost) and `benchmark_results/tally.json` (`metrics` block).

### c. Measure stability (repeat runs)

```bash
for i in 1 2 3; do
  CODESCAN_HARNESS_RESULTS_DIR=benchmark_results/run$i \
    python -m local_harness.benchmark.run --force-rescan
done
python -m local_harness.benchmark.stability benchmark \
  benchmark_results/run1/state.json benchmark_results/run2/state.json benchmark_results/run3/state.json

# Finding-level stability for one repository (no ground truth needed):
python -m local_harness.benchmark.stability findings \
  benchmark_results/run1/artifacts/<target> benchmark_results/run2/artifacts/<target> benchmark_results/run3/artifacts/<target>
```

(Each run's `findings.json`/`README.md` are archived under
`<results dir>/artifacts/<target>/`, so later runs cannot overwrite them.)

## 3. Reporting template

> On a frozen corpus of **N** known vulnerabilities and **M** decoys across
> C#/.NET (n₁), Java (n₂) and Python (n₃) repositories, CodeScan (model
> `<id>`, skill commit `<sha>`) achieved **recall X% (95% CI a–b)**,
> **precision Y% (strict) – Z% (lenient)**, **FPR W% on decoys**,
> **Youden's J = J**, F1 = F. Over 3 repeated runs recall was X̄ ± s and
> mean pairwise Jaccard was K. Per-language results: … Average cost $C per
> scan, $D per true positive.

Report the lower bound (strict precision) when you have not adjudicated
everything, always give the corpus size, and never compare numbers measured
on different corpora or model versions.

## 4. Improving the scanner without overfitting

Every miss on a benchmark repo is a symptom of a *class* of weakness. Fix the
class, then prove the fix generalizes:

1. **Classify the miss**, never the repo. Examples: "a SAFE verdict trusted a
   helper's name" (→ SAFE evidence standard, Phase 2b §10), "a missing
   control was never looked for" (→ absent-control checks, §11), "a
   vulnerability class was scoped too narrowly" (→ class definition, e.g.
   trusting client-held state), "out of scope for code tracing" (→
   deterministic layer, e.g. retire.js / osv-scanner).
2. **Write the rule in stack-neutral terms** in the phase files, and the
   stack-specific API names in the language packs. No repository, product,
   class or method names from the benchmark target.
3. **Keep a held-out set.** Split the corpus into a *dev* set (repos you look
   at while tuning) and a *holdout* set (repos you never inspect). Report
   holdout numbers; a change that only moves dev numbers is overfitting.
4. **Check precision, not just recall.** New "absent control" and SAFE-audit
   rules raise recall; confirm the FDR/FPR on decoys did not rise with it.
5. **Compare ≥ 3 runs per side** (see Stability) — single runs differ by
   chance.

## 5. Pitfalls

- **Training-data contamination:** public vulnerable apps (WebGoat, Juice
  Shop, OWASP Benchmark) may be memorized; weight internal corpora higher.
- **Judge error:** the benchmark judge is an LLM. Spot-check a sample of
  `detected` / `missed` verdicts each run (they are in the report with
  reasoning).
- **Granularity:** one root cause can be reported as several sink-level
  findings (by design — one VULN per sink). Recall counts the ground-truth
  item once; precision counts every reported finding, so write ground truth
  at the same granularity (one entry per vulnerable sink).
- **Small samples:** quote the confidence interval; a difference between two
  configurations is only meaningful if the intervals do not substantially
  overlap (or use a paired test on the same corpus).
