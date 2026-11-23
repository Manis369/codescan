# CodeScan

> **Agentic, attacker-first security review for source code — with evidence.**

CodeScan is an agentic AI security tool that runs inside
[Claude Code](https://docs.claude.com/en/docs/claude-code). Instead of
flagging suspicious patterns (the main source of SAST false positives), it
enumerates every attacker-reachable input, traces each one **forward** to
dangerous sinks, tries to **disprove** every candidate, and reports only
findings it can back with a data-flow trace, a proof-of-concept and an
**executable exploit test** — plus a proposed fix.

Supported stacks: **C# / .NET** (ASP.NET Core, legacy ASP.NET MVC / Web API /
WebForms / WCF, Blazor, Azure Functions, workers), **Java / Kotlin / JVM**
(Spring, Jakarta EE / JAX-RS / Servlets, Struts, Micronaut, Quarkus),
**JavaScript / TypeScript**, **Python**, **Go** — each via a *language pack* —
and a generic methodology for anything else.

> [!WARNING]
> **Dual-use.** CodeScan performs vulnerability discovery and writes exploit
> tests. Only scan code you are authorized to analyze. Real-time cyber
> safeguards on Anthropic's platforms may block such requests on accounts that
> are not enrolled in Anthropic's
> [Cyber Verification Program](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude);
> see [`SECURITY.md`](SECURITY.md) for what is sent to AI providers.

> [!IMPORTANT]
> Built for **Claude Opus-class models in Claude Code**. The low-false-positive
> discipline depends on deep multi-step reasoning. You supply your own model
> access (Anthropic API, or Amazon Bedrock via `codescan-agent`).

---

## How it works

| Skill | Command | Role |
|---|---|---|
| Scanner | **`/scan`** | Recon (language packs, input inventory, partitions, threat model) → parallel Hunt (injection / authz / logic-crypto agents + sink-driven agent) → adversarial Verify → Reproduce (PoC + exploit test) → Fix strategy → repo-wide Sweep → Report (`README.md` + `findings.json`). Never modifies the target. |
| Fixer | **`/codescan-fix`** | Developer-led, test-driven remediation: failing security test (RED) → fix (GREEN) → regression check → reviewable PR, bracketed by deterministic gates. |
| Verifier | **`/codescan-fix-verify`** | Independent, read-only agent that decides per finding whether a fix really remediated it. |

Around the skills:

| Path | What it is |
|---|---|
| `scan/` | The `/scan` skill: `SKILL.md`, `phases/`, and `phases/lang/` language packs. |
| `codescan-fix/`, `codescan-fix-verify/` | The fixer and verifier skills. |
| `codescan-agent/` | Headless runtime: clone → (static-scan) → `/scan` → (llm-judge) → publish report → file/dedup issues; verify mode. |
| `static-scan/` | Deterministic layer: Semgrep (language rulesets auto-selected), Bandit, Gitleaks, pip-audit, npm audit, osv-scanner (Maven/Gradle/NuGet/Go/...), opt-in dotnet-audit; JSON + SARIF output. |
| `llm-judge/` | Independent cross-vendor (Claude + DeepSeek) re-review of every finding at temperature 0. |
| `harness/` | Batch scanning, benchmark (recall, precision, FPR, Youden's J, F1 with 95% CIs), run-to-run stability, SARIF export. |
| `docs/` | [`ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`DETERMINISM.md`](docs/DETERMINISM.md), [`METRICS.md`](docs/METRICS.md). |

---

## Execution steps

### 0. Prerequisites

- [Claude Code CLI](https://docs.claude.com/en/docs/claude-code), logged in, with access to an Opus model.
- Git. Python 3.12+ (only for `codescan-agent`, `harness`, `static-scan`, `llm-judge`; 3.11+ for `codescan-fix`).
- For **Bash-enabled** scans (which run exploit tests), the target's toolchain:
  .NET SDK 8+ for C#, JDK 17+ with Maven/Gradle for Java, Node for JS/TS, Python for Python, Go for Go.
- Optional deterministic tools: `semgrep`, `gitleaks`, `osv-scanner`, `pip-audit`, `bandit`.

### 1. Install the skills

```bat
:: Windows (cmd or PowerShell), from the repository root
.\install.cmd
```

```bash
# macOS / Linux / Git Bash
./install.sh
```

This copies `scan`, `codescan-fix-verify` and `codescan-fix` into
`~/.claude/skills/` (`%USERPROFILE%\.claude\skills\`), removes any skills left
over from the project's previous names, and builds the fixer's bundled venv.
Re-run after every `git pull`. `uninstall.cmd` / `uninstall.sh` remove them.

### 2. Scan a repository interactively

```bash
cd C:\path\to\target-repo         # or any checkout: .NET solution, Maven/Gradle project, Node, Python, Go
claude --model opus --add-dir ~/.claude/skills/scan --add-dir ~/.claude/skills/scan/phases
```

Inside Claude Code:

```
/scan                 # asks: Read-only (static) or Bash-enabled (installs deps, runs exploit tests)
/scan read-only       # safest; exploit tests are written but not executed
/scan bash            # trusted code only: dotnet restore / mvn / npm ci ... then runs the exploit tests
```

Results land in `<repo>_CODESCAN_RESULTS_<timestamp>/`:
`README.md` (report), `findings.json` (machine-readable), `poc/`,
`exploit_tests/` (one `test_vuln_NNN_*.<ext>` per finding — `.cs` / `.java` /
`.py` / `.ts` …, with build scaffolding under `exploit_tests/_harness/`), and
`phase*_output.md` working files.

Optional — export to SARIF for GitLab/GitHub code scanning, DefectDojo or Azure DevOps:

```bash
cd harness && pip install -e . && python -m local_harness.export_sarif <results_dir>
```

### 3. Add the deterministic layer (recommended)

```bash
cd static-scan && pip install -e .
python -m static_scan.run --repo-path C:\path\to\target-repo --out <results_dir>\static_findings.json --sarif <results_dir>\static.sarif
# trusted .NET code only, enables `dotnet list package --vulnerable`:
set STATIC_SCAN_ALLOW_BUILD_TOOLS=1
```

### 4. Fix and verify

```bash
claude --model opus --add-dir ~/.claude/skills/codescan-fix
/codescan-fix                                      # in the target repo's working tree

claude --model opus --add-dir ~/.claude/skills/codescan-fix-verify --add-dir ~/.claude/skills/codescan-fix-verify/phases
/codescan-fix-verify repo=<abs_path> report=<abs_results_dir> fixed=VULN-001,VULN-002 out=<abs_out_dir>
```

The fixer needs `git`, the GitHub CLI (`gh`) for PR delivery, and its helpers
(`pip install -e ".[dev]"` in `codescan-fix/`). See
[`codescan-fix/README.md`](codescan-fix/README.md).

### 5. Run unattended (CI / scheduled)

```bash
cd codescan-agent && pip install -e ".[dev]"
copy .env.example .env            # set ANTHROPIC_API_KEY (or Bedrock settings), model, toggles
python -m agent https://<git-host>/<group>/<repo> --no-publish --no-issues
# CODESCAN_STATIC_ANALYSIS_ENABLED=true and CODESCAN_LLM_JUDGE_ENABLED=true add the
# deterministic pre-scan and the cross-vendor judge.
```

Report publishing and issue filing use the GitHub API; on other hosts use
`--no-publish --no-issues` and consume the results directory (or SARIF).

### 6. Measure performance (accuracy, false positives, stability)

```bash
cd harness && pip install -e ".[dev]"
# 1) put ground truth (incl. decoys) in local_harness/benchmark/ground_truth/*.json
# 2) run
python -m local_harness.benchmark.run
# 3) adjudicate unmatched findings in benchmark_results/adjudications.json, then
python -m local_harness.benchmark.run --tally-only
# 4) repeat runs for stability
python -m local_harness.benchmark.stability benchmark run1/state.json run2/state.json run3/state.json
```

`benchmark_results/BENCHMARK_REPORT.md` reports recall, strict/lenient
precision, false discovery rate, false positive rate on decoys, Youden's J
(the OWASP Benchmark score), F1, per-language results and cost per true
positive — all with 95% confidence intervals. See [`docs/METRICS.md`](docs/METRICS.md).

### 7. Run the test suites

```bash
cd harness        && pip install -e ".[dev]" && python -m pytest -q
cd codescan-agent && pip install -e ".[dev]" && python -m pytest -q
cd codescan-fix   && pip install -e ".[dev]" && python -m pytest -q
cd static-scan    && pip install -e ".[dev]" && python -m pytest -q
cd llm-judge      && pip install -e ".[dev]" && python -m pytest -q
```

CI definitions: `.gitlab-ci.yml` and `.github/workflows/tests.yml`.

---

## Determinism

The workflow is **non-deterministic by nature** (LLM agents, parallel
subagents, path-dependent tool use). CodeScan confines the variance to the
reasoning steps, keeps everything around them deterministic (phase contracts,
count invariants, schema-validated JSON, executable exploit tests,
deterministic SAST/SCA alongside), and measures what remains. Step-by-step
classification and recommendations: [`docs/DETERMINISM.md`](docs/DETERMINISM.md).

## Migrating from the previous names

| Before | Now |
|---|---|
| `/vulnhunt` | `/scan` (skill directory `scan/`) |
| `/vulnhunter-fix` | `/codescan-fix` |
| `/vulnhunt-fix-verify` | `/codescan-fix-verify` |
| `vulnhunter-agent/` (`python -m agent`) | `codescan-agent/` (same entry point) |
| `VULNHUNT_*` environment variables | `CODESCAN_*` (e.g. `CODESCAN_ANTHROPIC_MODEL`, `CODESCAN_HARNESS_MODEL`) |
| `*_VULNHUNT_RESULTS_*` directories, `vulnhunt-*` issue markers | `*_CODESCAN_RESULTS_*`, `codescan-*` markers |

Re-run the installer (it removes the old skill names), rename variables in
your `.env` files, and note that issues filed under the old markers are not
picked up by `--mode=verify`.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
Security policy: [`SECURITY.md`](SECURITY.md). Contributing:
[`CONTRIBUTING.md`](CONTRIBUTING.md).
