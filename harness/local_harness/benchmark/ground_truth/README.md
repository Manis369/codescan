# Benchmark Ground Truth

This directory holds the benchmark corpus: one JSON file per target repository
(or per corpus), each containing an array of ground-truth entries.

**You supply your own corpus.** This repo ships only `EXAMPLE.json` — a small,
**synthetic** sample that documents the schema (JavaScript, Java and C#
entries, including two decoys). Its commit hashes are **placeholders**: delete
or replace `EXAMPLE.json` before running a real benchmark, otherwise its
targets simply fail to clone.

## Schema

```json
[
  {
    "finding_id": "ORD-001",
    "type": "IDOR",
    "cwe": "CWE-639",
    "language": "csharp",
    "expected": "vulnerable",
    "source_code": "https://github.com/your-org/orders-api/tree/<commit_hash>",
    "description": "File, method and root cause, specific enough for the LLM judge to match."
  }
]
```

| Field | Required | Meaning |
|-------|----------|---------|
| `finding_id` | yes | Unique across the whole corpus (judgments are keyed by it). |
| `type` | yes | Vulnerability class (free-form label used in the per-type scorecard). |
| `source_code` | yes | `https://<allowed-host>/{org}/{repo}/tree/{commit_hash}` — cloned at exactly this commit. Allowed hosts: `CODESCAN_HARNESS_ALLOWED_GIT_HOSTS` (default `github.com`; add your internal GitLab host). |
| `description` | yes | The detail the judge compares the scanner's findings against. Be specific (file, function, root cause). |
| `expected` | no | `vulnerable` (default) or `not_vulnerable`. **Decoys** (`not_vulnerable`) describe risky-looking but safe code; they are how the benchmark measures the **false positive rate**. Aim for at least one decoy per real vulnerability class you track. |
| `cwe` | no | CWE id, for per-CWE reporting. |
| `language` | no | `csharp`, `java`, `javascript`, `python`, `go`, ... — enables the per-language table (e.g. to show .NET and Java performance separately). |

## Building a credible corpus (recommended practice)

1. **Mix languages you care about.** Include .NET and Java services, not only
   the Python repos the tool was first tuned on — the per-language table makes
   the comparison visible.
2. **Use real, previously-confirmed findings** from your own pen tests, bug
   bounty, or incident history (fixed commits → scan the parent commit).
   Public deliberately-vulnerable apps (OWASP WebGoat, Juice Shop, NodeGoat,
   WebGoat.NET) are useful for smoke tests but are likely in model training
   data, so they overstate real-world recall.
3. **Add decoys** (`expected: not_vulnerable`): safe uses of the same APIs
   (parameterized queries, `LocalRedirect`, `th:text`, `SafeConstructor`).
4. **Keep the corpus frozen** between runs you compare; version it in git.
5. **Adjudicate** unmatched findings after each run (see
   [`docs/METRICS.md`](../../../../docs/METRICS.md)) — that turns the strict precision bound into
   an exact number.

## OWASP Benchmark (Java) import

The [OWASP Benchmark Project](https://owasp.org/www-project-benchmark/) ships
~2,700 Java test cases, each labelled truly-vulnerable or safe in
`expectedresults-*.csv` — ideal for measuring both recall and FPR.
`import_owasp_benchmark.py` converts that CSV into ground truth, optionally
sampled per category (full-repository agentic scans of the whole Benchmark
are slow and expensive — sample, and raise the scan timeout):

```bash
python -m local_harness.benchmark.ground_truth.import_owasp_benchmark \
    --csv expectedresults-1.2.csv \
    --commit <BenchmarkJava commit sha> \
    --per-category 5 --seed 7 \
    --out local_harness/benchmark/ground_truth/owasp_benchmark_java.json
```

## Notes

- Multiple entries that share the same `{org}/{repo}/{commit_hash}` are scanned
  together (one scan per unique repo+commit).
- Runtime output (`benchmark_repos/`, `benchmark_results/`, `finding_history.json`)
  is gitignored and never committed.
