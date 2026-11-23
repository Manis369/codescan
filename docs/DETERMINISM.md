# Determinism in CodeScan

**Short answer: yes, the CodeScan workflow is non-deterministic.** Two `/scan`
runs on the same commit, with the same model, can report different findings.
It does **not** need to be "made" non-deterministic — it already is, because
every analytical step is performed by an LLM agent. The engineering goal is
the opposite: keep the non-determinism confined to the reasoning steps,
make everything around it deterministic, and **measure** the residual
variance so it can be reported honestly (see [METRICS.md](METRICS.md)).

## Why it is non-deterministic

1. **Sampling.** The `/scan` skill runs inside Claude Code; the agent's
   sampling settings are not exposed, and even at temperature 0 LLM serving
   is not bit-for-bit reproducible (batching, floating-point reduction order,
   model/infra updates).
2. **Agentic path dependence.** Each tool call (which file to Grep, which
   function to Read next) depends on previous outputs. A small difference
   early (e.g. one more grep hit in recon) changes partitions, which changes
   what every downstream agent sees.
3. **Parallel subagents.** Phase 2 dispatches `3 × partitions + 1` agents in
   waves; completion order, rate-limit retries (HTTP 429) and stall
   timeouts vary run to run.
4. **Truncation.** Grep/Glob results are truncated on large repos; which
   follow-up scoped searches the agent issues is a judgment call.
5. **Moving external inputs.** Semgrep `--config auto` pulls the current
   registry rules; advisory databases (OSV, NuGet, npm, PyPI) change daily;
   `dotnet restore`/`npm install` may resolve different transitive versions
   when there is no lockfile.

## Task-by-task classification

Legend: **D** = deterministic (same inputs → same output), **ND** =
non-deterministic, **D\*** = deterministic code whose *inputs* are produced
by an LLM or a moving external source.

### `/scan` skill (Claude Code)

| Step | What happens | Class | Why |
|---|---|---|---|
| Step 0 model check | Agent checks it runs on Opus | ND (trivially) | LLM-evaluated rule; practically stable |
| Metadata / results-dir naming | `<repo>_CODESCAN_RESULTS_<timestamp>` | D\* | Timestamp-based; deterministic when pre-resolved by `codescan-agent` |
| Step 2 dependency install (Bash mode) | `dotnet restore`, `mvn`, `npm ci`, ... | D\* | Commands are fixed per manifest; resolution is deterministic only with lockfiles |
| Phase 1 Step 0 language detection & pack selection | Glob manifests/extensions, choose `lang_*.md` | mostly D | Rule-based thresholds; the agent applies them (ND at the margin, e.g. a 5% boundary) |
| Phase 1 sink pre-pass, input inventory, indirect dispatch, call graph | Agent chooses grep patterns, reads entry points, enumerates inputs | **ND** | Core reasoning; Grep/Read themselves are D |
| Phase 1 partitioning (union-find over the call graph) | Algorithm is specified | D\* | Algorithm is deterministic, its input (the call graph) is ND |
| Phase 1 threat model (auth enforcement / identity binding / authorization) | Evidence-backed judgments | **ND** | Judgment, constrained by "cite `file:line` or NONE" |
| Phase 2 trace agents (INJ/NAV/LOG × partitions) | Forward taint tracing + hard gates | **ND** | Main source of variance; parallel, path-dependent |
| Phase 2 sink-driven audit agent | Backward audits | **ND** | Same |
| Phase 2 aggregation (dispositions merge, dedup, VULN numbering) | Rule-based procedure | D\* | Rules are fixed; inputs are ND, so IDs can differ between runs |
| Phase 2b adversarial verification | Try to disprove each candidate | **ND** | Reasoning; ~half of candidates are eliminated here |
| Phase 3a PoC writing | PoC / static trace | **ND** | Generated content |
| Phase 3b exploit test authoring | Test code in the target's language | **ND** | Generated content |
| Phase 3b exploit test execution (Bash mode) | `dotnet test`, `mvn test`, `pytest`, ... | D\* | Execution is deterministic for a given test (barring flaky env); in read-only mode tests are not run and the verdict is the agent's reasoning → ND |
| Phase 3c fix strategies | Proposed fixes | **ND** | Generated content |
| Phase 3d sweep | Grep root-cause patterns repo-wide | **ND** | Pattern choice is ND; grep is D |
| Phase 4 report + `findings.json` | Compile artifacts, cross-check counts | ND (format) / D (count rules) | Wording varies; count invariants are enforced |

### Python components

| Component / step | Class | Notes |
|---|---|---|
| `codescan-agent` config loading, clone, prompt construction, timeouts, manifest writing, publishing, audit events | D | Pure code |
| `codescan-agent` report → findings extraction (`issues_extract`) | **ND** | LLM extraction of the README into JSON; schema-validated afterwards. `findings.json` (new) is the deterministic alternative input |
| `codescan-agent` issue dedup by `vulnfix-key` marker | D | Hash of `location|cwe|root_cause` |
| `codescan-agent` semantic dedup against existing issues | **ND** | LLM call |
| `codescan-agent --mode=verify` (drives `/codescan-fix-verify`) | **ND** | LLM skill; verdict JSON is schema-validated (D) and reopen requires server-checkable corroboration (D) |
| `static-scan` (semgrep, bandit, gitleaks, pip-audit, npm audit, osv-scanner, dotnet-audit) | D\* | Deterministic for fixed tool versions + rules + advisory DB snapshot. Pin `STATIC_SCAN_SEMGREP_CONFIGS` and tool versions for reproducibility |
| `llm-judge` (Claude + DeepSeek re-review) | **ND** (low) | Runs at `temperature=0.0`; still not bit-reproducible across providers/infra |
| `harness` clone / batch orchestration / tally / metrics / stability | D | Pure code |
| `harness` benchmark judge (recall + precision passes) | **ND** | LLM-as-judge; mitigated by strict matching criteria, JSON output, and human adjudication of UNMATCHED items |
| `codescan-fix` deterministic gates (`run-gates.py`, validators, `anti-merge-check.py`, `check-*.py`, `cluster_score.py`, `language-detect.py`) | D | Pure code |
| `codescan-fix` plan / implement / verify / deliver phases | **ND** | LLM skill phases, bracketed by the deterministic gates above |
| `codescan-fix-verify` | **ND** | LLM skill (read-only); output schema-validated |

## What CodeScan does to control non-determinism (industry practice)

| Practice | Where |
|---|---|
| **Deterministic scaffolding around the LLM** — fixed phase order, mandatory output files, count invariants, schema-validated JSON contracts | `scan/SKILL.md`, `phase4_report.md`, `*.schema.json` |
| **Evidence requirements** — every claim cites `file:line`; findings need a PoC *and* an exploit test, otherwise downgraded | Phase 1 threat model, Phase 2 gates, Phase 4 validation rule |
| **Adversarial self-verification** (generate → disprove) | Phase 2b |
| **Execution-based confirmation** where possible (Bash mode runs the exploit tests) | Phase 3b |
| **Independent cross-vendor review** at `temperature=0` | `llm-judge/` |
| **Deterministic layer next to the LLM layer** (SAST + secrets + SCA), never merged silently | `static-scan/` |
| **Structured, stable identifiers** — `vulnfix-key` fingerprints, `(file, CWE)` fingerprints for stability | `codescan-agent`, `harness/benchmark/stability.py` |
| **Measure it** — run-to-run Jaccard, pass@N / pass^N, flaky findings, recall mean ± sd | `python -m local_harness.benchmark.stability` |

## Recommendations

1. **Pin what can be pinned:** model ID (`CODESCAN_ANTHROPIC_MODEL`,
   `CODESCAN_HARNESS_MODEL`), Semgrep rules (`STATIC_SCAN_SEMGREP_CONFIGS`),
   tool versions (container image), and commit lockfiles in target repos.
2. **For high-stakes repos, run `/scan` N times (N = 3 is a good default) and
   take the union for triage** — recall rises (pass@N); each extra finding
   still carries its own PoC/exploit test, so precision is preserved by the
   per-finding evidence rather than by voting. Use the majority set
   (found in ≥ ⌈N/2⌉ runs) when you need a conservative list.
3. **Report stability next to accuracy** — e.g. "recall 78% ± 4% over 3 runs,
   mean pairwise Jaccard 0.71". A single-run number overstates certainty.
4. **Do not add randomness on purpose.** Variance is a cost (re-triage,
   flaky CI gates), not a feature. Where diversity helps (finding more bugs),
   get it explicitly through repeated runs + union, not by making individual
   runs less stable.
