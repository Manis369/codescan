# CodeScan Harness

Developer tooling for running the CodeScan scanner at workstation scale and
measuring its detection accuracy. This is **dev-only** infrastructure — it is
not part of the shipped product and is not required to run any of the skills.
The importable module is `local_harness` (package name `codescan-harness`).

## Install

```bash
cd harness
python -m pip install -e ".[dev]"
```

Requires Python 3.12+ and an authenticated [Claude Code CLI](https://docs.claude.com/en/docs/claude-code)
on PATH — the harness shells out to `claude -p /scan ...` under the hood.

Set the scanning/judging model once via `CODESCAN_HARNESS_MODEL` (env var,
or in a `.env` file — copy [`.env.example`](.env.example) to `.env`) to
switch models across every workflow, instead of editing
`local_harness/config.py` directly (see
[`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) §1): every constant in
`config.py` — model, worker count, timeouts, retry/backoff, results
directory — is overridable the same way, prefixed
`CODESCAN_HARNESS_<NAME>`. A real exported env var always wins over `.env`,
which wins over the default in `config.py`; run
`env | grep -i CODESCAN_HARNESS` if an override doesn't seem to be taking
effect.

## What's inside

| Path | Purpose |
|------|---------|
| [`local_harness/`](local_harness/README.md) | The package: shared scan engine plus the two workflows below. |
| `local_harness/benchmark/` | Measures detection accuracy against a known-vulnerable corpus (clone → scan → LLM-judge → tally). |
| `local_harness/batch/` | Ad-hoc batch scanning of arbitrary GitHub repos from a URL list. |
| `tests/` | Unit tests for the harness (run with `pytest`). |

## Batch scanning

Manage your target list in `local_harness/batch/REPO_LIST.txt` (one GitHub URL
per line; `#` lines are ignored):

```bash
python -m local_harness.batch.run scan                 # clone + scan every repo
python -m local_harness.batch.run scan --resume        # skip repos already completed
python -m local_harness.batch.run scan --max-workers 3 # override parallelism
python -m local_harness.batch.run status               # check progress
python -m local_harness.batch.run collect              # gather results into to_upload/
```

## Benchmarking

Ground truth lives in `local_harness/benchmark/ground_truth/*.json` — one file
per repo or corpus, each entry pinned to a repository URL at a specific commit
(allowed hosts: `CODESCAN_HARNESS_ALLOWED_GIT_HOSTS`, default `github.com` —
add your internal Git host). Entries may be real vulnerabilities or **decoys**
(`"expected": "not_vulnerable"`), and can carry `cwe` and `language`. The repo
ships only a synthetic `EXAMPLE.json`; **bring your own corpus** — see
[`ground_truth/README.md`](local_harness/benchmark/ground_truth/README.md)
(includes an OWASP Benchmark importer for Java).

```bash
python -m local_harness.benchmark.run                  # clone + scan + recall judge + precision judge + tally
python -m local_harness.benchmark.run --repos "name"   # single repo (substring match)
python -m local_harness.benchmark.run --judge-only --force-rejudge   # re-judge without re-scanning
python -m local_harness.benchmark.run --no-precision   # recall only (skip the per-reported-finding pass)
python -m local_harness.benchmark.run --tally-only     # regenerate the report from saved state

python -m local_harness.benchmark.analyze_misses               # diagnose all missed findings
python -m local_harness.benchmark.analyze_misses --finding ID  # a single finding
```

State is persisted after every operation (`benchmark_results/state.json`, or
`$CODESCAN_HARNESS_RESULTS_DIR/state.json`), so any run is fully resumable.

### Metrics

`benchmark_results/BENCHMARK_REPORT.md` and `tally.json` (`metrics` block)
report, with Wilson 95% confidence intervals:

| Metric | Meaning |
|---|---|
| Recall (TPR) | known vulnerabilities found / all known vulnerabilities |
| Precision (strict / lenient) | reported findings that are real / all reported (bounds until unmatched findings are adjudicated) |
| False discovery rate | 1 − precision — the "false positive" share developers experience |
| False positive rate | decoys flagged / all decoys |
| Youden's J | TPR − FPR (OWASP Benchmark score) |
| F1, per-language and per-type tables, cost per true positive | |

### Adjudication

Reported findings that match nothing in the ground truth are listed under
"Unmatched Findings Awaiting Adjudication". Record a verdict for each in
`benchmark_results/adjudications.json`:

```json
{ "orders-api_1a2b3c4d::VULN-007": "TP", "orders-api_1a2b3c4d::VULN-009": "FP" }
```

and re-run with `--tally-only`.

### Stability (non-determinism)

```bash
# repeat the benchmark into separate result dirs
CODESCAN_HARNESS_RESULTS_DIR=benchmark_results/run1 python -m local_harness.benchmark.run --force-rescan
CODESCAN_HARNESS_RESULTS_DIR=benchmark_results/run2 python -m local_harness.benchmark.run --force-rescan
python -m local_harness.benchmark.stability benchmark benchmark_results/run1/state.json benchmark_results/run2/state.json
# finding-level comparison of any two or more results dirs of the same commit
python -m local_harness.benchmark.stability findings <results_dir_1> <results_dir_2> [...]
```

### SARIF export

```bash
python -m local_harness.export_sarif <results_dir>     # writes <results_dir>/findings.sarif
```

See [`../docs/METRICS.md`](../docs/METRICS.md) for definitions and a reporting
template, and [`../docs/DETERMINISM.md`](../docs/DETERMINISM.md) for why runs differ.

## Tests

```bash
python -m pytest tests/ --cov=local_harness --cov-report=term-missing
```

## License

Part of the CodeScan project; licensed under the Apache License, Version 2.0.
See the repository-root [`LICENSE`](../LICENSE).
