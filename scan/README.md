# `/scan` — the CodeScan scanner skill

The core CodeScan scanner skill for [Claude Code](https://docs.claude.com/en/docs/claude-code).
It maps every user-controllable input in a codebase, traces each one *forward*
to dangerous sinks, runs an adversarial pipeline to disprove weak candidates,
and emits only findings it can back with an executable proof-of-concept and a
proposed fix. This is a **prompt-only** skill — `SKILL.md` plus the phase files
under `phases/`; there is no Python package to install.

Supported stacks: **C#/.NET** (ASP.NET Core, legacy ASP.NET/WebForms/WCF,
Blazor, Azure Functions, workers), **Java/Kotlin/JVM** (Spring, Jakarta EE,
JAX-RS, Struts, Micronaut/Quarkus), **JavaScript/TypeScript**, **Python**,
**Go** — each with a language pack under `phases/lang/` — plus a generic
methodology for any other language.

## Install

From the CodeScan repository root, run the shared installer to copy all skills
into `~/.claude/skills/` (Windows: `%USERPROFILE%\.claude\skills\`):

```bash
./install.sh      # installs scan, codescan-fix-verify, and codescan-fix
./uninstall.sh    # removes them
```

```bat
.\install.cmd
.\uninstall.cmd
```

The installer copies files directly (rather than symlinking) — symlinks break
`find`/`glob` inside subagents. Re-run it after editing any skill file to
refresh the installed copy.

> **Run on Opus.** The falsification discipline that keeps false positives low
> depends on frontier Opus-class reasoning. You supply your own model access.

## Usage

```bash
cd /path/to/target-repo
claude --model opus \
       --add-dir ~/.claude/skills/scan \
       --add-dir ~/.claude/skills/scan/phases

# then inside the Claude Code session:
/scan                      # asks Read-only vs Bash-enabled
/scan read-only            # static analysis only; exploit tests written, not run
/scan bash                 # installs deps (dotnet restore / mvn / npm ...) and runs exploit tests — trusted code only
/scan path/to/subproject   # scan a sub-directory of the current workspace
```

The scan writes its artifacts to a `<repo>_CODESCAN_RESULTS_<timestamp>/`
directory: report `README.md`, machine-readable `findings.json`, PoCs under
`poc/`, exploit tests under `exploit_tests/` (one top-level
`test_vuln_NNN_*.<ext>` per finding, in the target's language where
practical). CodeScan **never modifies the target codebase** — fix strategies
are documented, not applied.

For unattended or batch operation, the [`codescan-agent/`](../codescan-agent/README.md)
runtime wraps this skill headlessly and the [`harness/`](../harness/README.md)
drives it across many repositories and measures accuracy.

## Design: dispatcher + phase subagents + language packs

`SKILL.md` is an **orchestrator** — it never performs security analysis itself.
It creates the results directory, dispatches a subagent per phase, verifies each
subagent's output files exist, and compiles the final report. Keeping findings
out of the orchestrator's context is deliberate: it forces the systematic
methodology instead of improvised analysis.

| Phase | File | Responsibility |
|-------|------|----------------|
| 1 · Recon | `phases/phase1_recon.md` | Detect languages and select **language packs**; build the input inventory, partition the codebase, annotate production reachability. |
| 2 · Hunt | `phases/phase2_hunt.md` + `phase2_class_{inj,nav,log}.md` + `lang/*.md` | Parallel class agents (injection / navigation-&-access / logic-&-crypto) trace inputs to sinks per partition using the partition's language packs, plus one sink-driven audit agent. |
| 2b · Verify | `phases/phase2b_verify.md` | Adversarial pass that tries to *disprove* each candidate (incl. framework-default protections from the packs). |
| 3 · Reproduce | `phases/phase3_reproduce_test.md` + `phase3c_fixes.md` | Write PoCs, executable exploit tests (xUnit/JUnit/pytest/Vitest/go test per pack §8), and fix strategies. |
| 3d · Sweep | `phases/phase3d_sweep.md` | Grep every confirmed root-cause pattern across the whole codebase and every language in it. |
| 4 · Report | `phases/phase4_report.md` | Orchestrator compiles `README.md` and `findings.json`. |

### Language packs (`phases/lang/`)

| Pack | Covers |
|---|---|
| `lang_dotnet.md` | C#, VB.NET, ASP.NET Core (MVC, Minimal APIs, Razor Pages, Blazor, SignalR, gRPC), legacy ASP.NET MVC/Web API/WebForms/WCF, Azure Functions, workers |
| `lang_java.md` | Java, Kotlin, Groovy; Spring MVC/WebFlux/Security, Jakarta EE/JAX-RS/Servlets, Struts, JSF, Micronaut, Quarkus, messaging listeners |
| `lang_javascript.md` | Node.js servers (Express, Koa, Fastify, NestJS, Next.js, Remix), SPAs (React, Angular, Vue, Svelte), serverless |
| `lang_python.md` | Django/DRF, Flask, FastAPI/Starlette, Celery, CLIs, Lambda |
| `lang_go.md` | net/http, Gin, Echo, Fiber, chi, gRPC |

Every pack has the same sections — detection & scope, exclusions, entry
points & inputs, authentication/authorization evidence, sinks per class
group, framework defaults & false-positive traps, grep starters, exploit-test
recipe, dependency install — so adding a language means adding one file with
those nine sections and a row in the Phase 1 Step 0 table.

## Requirements

- The [Claude Code CLI](https://docs.claude.com/en/docs/claude-code),
  authenticated, running on an Opus model.
- No Python, no network — the skill is read-only over the target checkout by
  default. Bash-enabled mode needs the target's toolchain (`dotnet` SDK,
  JDK + Maven/Gradle, Node, Python, Go) to restore dependencies and run the
  exploit tests.

## License

Part of the CodeScan project; licensed under the Apache License, Version 2.0.
See the repository-root [`LICENSE`](../LICENSE) and [`NOTICE`](../NOTICE).
