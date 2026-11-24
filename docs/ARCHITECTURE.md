# CodeScan architecture and design notes

Section numbers are referenced from code comments (`docs/ARCHITECTURE.md §N`).

```
                ┌───────────────────────── harness/ (batch + benchmark + metrics) ─────────────────────────┐
                │                                                                                            │
 target repo ──►│  codescan-agent/ (headless runtime)                                                        │
                │    ├─ clone (HTTPS-only token handling)                                                    │
                │    ├─ static-scan/  (optional, deterministic: semgrep · bandit · gitleaks · SCA)  ──► static_findings.json
                │    ├─ /scan skill  (Claude Code; LLM, phases 1→4, language packs)                ──► README.md · findings.json · poc/ · exploit_tests/
                │    ├─ llm-judge/   (optional, cross-vendor re-review at T=0)                     ──► llm_judge_verdicts.json
                │    └─ publish report + file/dedup issues                                                   │
                │                                                                                            │
                │  developer: /codescan-fix  (RED→GREEN fix + PR, deterministic gates)                       │
                │  verifier : /codescan-fix-verify  (read-only, per-finding verdict)                         │
                └────────────────────────────────────────────────────────────────────────────────────────────┘
```

## §1 Configuration: TOML + environment + `.env`

`codescan-agent/agent/config.py` uses frozen dataclasses built from a TOML
file overlaid by `CODESCAN_<SECTION>_<KEY>` environment variables (env always
wins), with required-field validation and a fallback to the standard
`ANTHROPIC_API_KEY`. A `.env` file is loaded (via `python-dotenv`) into the
process environment *before* resolution, so precedence is unchanged:
**exported env var > `.env` > TOML > default**. The harness
(`harness/local_harness/config.py`, prefix `CODESCAN_HARNESS_`) and
`llm-judge` follow the same rule.

`.env` never overrides an already-exported variable (python-dotenv's
documented behaviour). If a value seems to ignore your `.env`, check
`env | grep -i CODESCAN` / `env | grep -i ANTHROPIC` for an ambient value
first.

## §2 Deterministic pre-scan: `static-scan/`

The `/scan` skill's detection surface is LLM reasoning — strong on attacker
intent, business logic, multi-hop taint and authorization flaws; weaker and
less consistent on things a deterministic tool does instantly every run:
known-CVE dependency versions, hard-coded secrets matching known patterns,
well-known insecure API usage.

`static-scan/` runs those tools and normalizes their output into one schema
(`static_findings.schema.json`), written to `<results_dir>/static_findings.json`
with `source: "static-scan"` on every finding — **never merged silently into
the LLM report**, so every consumer can tell provenance apart.

| Tool | Languages | Notes |
|---|---|---|
| Semgrep | all | rulesets selected from detected languages (`p/csharp`, `p/java`, `p/javascript`, `p/typescript`, `p/python`, `p/golang`, ...) on top of `auto`; pin with `STATIC_SCAN_SEMGREP_CONFIGS` (offline/internal rules, metrics off) |
| Bandit | Python | |
| Gitleaks | all | secrets |
| pip-audit / npm audit | Python / Node | npm runs on an isolated copy with operator-pinned registry (a repo `.npmrc` cannot redirect it) |
| osv-scanner | Maven, Gradle, NuGet (`packages.lock.json`), Go, Cargo, Composer, Python/Node lockfiles | parses manifests — no build logic executed |
| retire.js | vendored client-side JS (`wwwroot/lib`, `static/vendor`, `*.min.js`) | catches jQuery/Bootstrap/etc. copies no manifest declares |
| dotnet-audit | .NET (`dotnet list package --vulnerable --include-transitive`) | **opt-in** (`STATIC_SCAN_ALLOW_BUILD_TOOLS=1`): requires a restore, which executes the repo's MSBuild logic |

Every tool is optional and fails soft: a missing binary, a timeout, or
unparseable output becomes a `tools_skipped` entry with a reason — never a
crash, and never silent (an empty Semgrep run is always explained).
`--sarif` additionally emits SARIF 2.1.0.

`codescan-agent` runs it as an opt-in stage before `/scan`
(`[static_analysis] enabled = true` or `CODESCAN_STATIC_ANALYSIS_ENABLED=true`;
see `agent/runner.py::_run_static_analysis_prescan`).

## §3 Independent validation (`llm-judge/`) and the scan wall-clock ceiling

**Cross-vendor post-scan validation.** Every `/scan` finding is otherwise
validated only by the model that produced it. `/scan` runs inside the Claude
Code CLI (Claude Agent SDK), which only talks to Claude, so a vendor fallback
*inside* the skill is not possible without replacing the tool-use/subagent
engine the methodology depends on. `llm-judge/` therefore runs *after* the
scan: it reads `scan_manifest.json` and independently re-reviews every
finding with its own LLM call — Claude and DeepSeek by default, through a
multi-vendor router with assistant-prefill for reliable JSON — at
`temperature=0`. Verdicts (`CONFIRMED` / `REJECTED` / `NEEDS_REVIEW`, a
rationale, an adjusted severity) go to `<results_dir>/llm_judge_verdicts.json`,
schema-validated, never merged into the scan's own files. It is installed
separately, manages its own `.env`, and fails soft. Its pass is bounded by
`JUDGE_OVERALL_TIMEOUT_SECONDS` (default 600 s); findings not judged in time
become `NEEDS_REVIEW`, never dropped. Enable with `[llm_judge] enabled = true`
or `CODESCAN_LLM_JUDGE_ENABLED=true`.

**Scan wall-clock ceiling.** `scan.overall_timeout_seconds` (default 2700 s;
`CODESCAN_SCAN_OVERALL_TIMEOUT_SECONDS`) wraps the whole `/scan` session in
`asyncio.wait_for`, in addition to the stall timeout that only fires on *no*
progress. It is a sanity ceiling, not a target: large or unfamiliar
repositories (big .NET solutions, multi-module Maven builds) can legitimately
need more — raise it rather than treating 45 minutes as a goal. The harness
uses the same default (`CODESCAN_HARNESS_SCAN_TIMEOUT`).

## §4 Language generalization: language packs

The skill's methodology (forward taint tracing from an input inventory,
hard gates, adversarial disproval, exploit tests, sweep) is language-neutral.
Everything stack-specific lives in **language packs** —
`scan/phases/lang/lang_{dotnet,java,javascript,python,go}.md` — each with the
same nine sections:

1. Detection & scope · 2. Exclusions · 3. Entry points & inputs ·
4. Authentication/authorization evidence · 5. Sinks per class group
(INJ/NAV/LOG) · 6. Framework defaults & false-positive traps · 7. Grep
starters · 8. Exploit-test recipe · 9. Dependency install

Flow: Phase 1 Step 0 detects languages (manifests + file counts) and selects
packs → recorded in the Recon Output and per partition → Phase 2 trace
agents, the sink-driven agent, Phase 2b, Phase 3 and the sweep read the
packs that apply to their files. Languages without a pack fall back to the
generic instructions. Adding a language = one new pack file + one row in the
Phase 1 Step 0 table (+ optionally `codescan-fix/references/repo-type-adapters.md`
and `language-detect.py` for the fixer).

Section 6 ("framework defaults") is the main false-positive control for new
stacks: e.g. Razor/Thymeleaf auto-encoding, EF Core `FromSql` interpolation
being parameterized, Spring Security CSRF on by default. Phase 2b may only
credit a default after confirming in the target that it is not disabled or
bypassed.

## §5 Outputs and contracts

| File | Producer | Consumer |
|---|---|---|
| `README.md` | `/scan` Phase 4 | humans; `codescan-agent` issue extraction; `/codescan-fix` |
| `findings.json` | `/scan` Phase 4 | metrics/stability tooling, SARIF export, future deterministic extraction |
| `poc/VULN-NNN_*.md`, `exploit_tests/test_vuln_NNN_*.<ext>` (+ `exploit_tests/_harness/<lang>/`) | Phase 3 | issues, fixer, verifier (top-level file names are the contract) |
| `static_findings.json` (+ optional SARIF) | `static-scan` | triage, dashboards |
| `llm_judge_verdicts.json` | `llm-judge` | triage |
| `scan_manifest.json` | `codescan-agent` | `llm-judge`, publishing |

## §6 Determinism and metrics

See [DETERMINISM.md](DETERMINISM.md) (which steps are non-deterministic and
how variance is controlled) and [METRICS.md](METRICS.md) (recall, precision,
FDR, FPR, Youden's J, F1, stability, operational metrics).
