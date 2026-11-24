# static-scan

Deterministic static-analysis pre-scan for CodeScan (see
[`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) §2). Ported from CodeSentinel's
`scanners/static_scanners.py`, adapted to emit plain-dict findings validated
against [`static_findings.schema.json`](static_findings.schema.json) instead
of Pydantic models, to match the `jsonschema`-based JSON-contract convention
already used elsewhere in this project (`scan_manifest.schema.json`,
`verify_disposition.schema.json`).

## Why this exists

CodeScan's own detection surface is LLM reasoning only (the `/scan`
skill). That's genuinely strong at the things an LLM is good at — attacker
intent, business-logic flaws, multi-hop taint tracing — but it is
comparatively weak at, or simply doesn't attempt, the things a deterministic
tool is faster and more consistent at every single run:

- Known-CVE dependency versions (`pip-audit`, `npm audit`, `osv-scanner` for
  Maven/Gradle/NuGet/Go/..., opt-in `dotnet list package --vulnerable`)
- Hardcoded secrets matching known patterns (`gitleaks`)
- Common insecure code patterns (`semgrep` with rulesets chosen from the
  detected languages — C#, Java/Kotlin, JS/TS, Python, Go, ...; `bandit` for
  Python specifically)

This component runs those tools, normalizes their output into one
schema, and writes it as a clearly separate artifact
(`source: "static-scan"` on every finding) — never silently merged into
`/scan`'s own LLM-derived report. See the design note in
`static_findings.schema.json`'s `description` field for why that separation
is a hard requirement, not a style preference.

Every tool is optional and fails soft: a missing binary, a timeout, or
unparseable output is recorded in `tools_skipped` with a reason. It never
crashes the pipeline, and a failure is never silent — this was a real bug we
hit and fixed earlier (Semgrep's "no output" branch used to return
`[]` with zero logging, making a real failure indistinguishable from "ran
fine, found nothing"); that fix is carried over here proactively rather than
reintroduced.

## Install

```bash
cd static-scan
python -m pip install -e ".[dev]"
```

Requires Python 3.12+. The scanners themselves shell out to external
binaries that are **not** Python dependencies of this package and must be
installed separately if you want that tool to run (each is independently
optional — a missing binary just produces a `tools_skipped` entry, not an
error):

| Tool | Install | Skipped without it |
|------|---------|---------------------|
| [Semgrep](https://semgrep.dev/) | `pip install semgrep` | Code-pattern findings (needs network access to the Semgrep Registry for `--config auto`) |
| [Bandit](https://bandit.readthedocs.io/) | `pip install bandit` | Python-specific security lint findings |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | see gitleaks install docs | Hardcoded-secret findings |
| [pip-audit](https://pypi.org/project/pip-audit/) | `pip install pip-audit` | CVE findings for `requirements*.txt`, only attempted if that file exists |
| `npm` (for `npm audit`) | usually already present with Node.js | CVE findings for `package-lock.json`, only attempted if that file exists |
| [osv-scanner](https://google.github.io/osv-scanner/) | see osv-scanner install docs (single binary) | CVE findings for `pom.xml`, Gradle lockfiles, NuGet `packages.lock.json`/`packages.config`, `go.mod`, `Cargo.lock`, `composer.lock`, Poetry/Pipenv/pnpm/yarn lockfiles — parses files, executes nothing |
| [retire.js](https://retirejs.github.io/retire.js/) | `npm install -g retire` | Known-vulnerable client-side libraries copied into the repo (`wwwroot/lib`, `static/vendor`, webjars, `*.min.js`) that no manifest declares |
| `dotnet` SDK 7.0.200+ (for `dotnet-audit`) | .NET SDK | NuGet advisories incl. transitive packages. **Opt-in** with `STATIC_SCAN_ALLOW_BUILD_TOOLS=1`, because it restores the project (runs its MSBuild logic) — trusted code only |

Semgrep rulesets: by default `auto` plus `p/csharp`, `p/java`,
`p/javascript`, `p/typescript`, `p/python`, `p/golang`, ... for each language
detected in the checkout. For offline or reproducible runs, pin them:
`STATIC_SCAN_SEMGREP_CONFIGS=p/csharp,p/java,/rules/internal.yml` (metrics are
then turned off). The output's `languages` field shows what was detected.

Add `--sarif <path>` to also write SARIF 2.1.0 for code-scanning dashboards.

## Usage

```bash
python -m static_scan.run --repo-path /path/to/checkout
# -> writes /path/to/checkout/static_findings.json

python -m static_scan.run --repo-path . --out results/static_findings.json
python -m static_scan.run --repo-path . --tools semgrep,gitleaks   # subset
python -m static_scan.run --repo-path . --timeout 600              # per-tool timeout, seconds
```

Output conforms to [`static_findings.schema.json`](static_findings.schema.json)
and is validated against it before being written (`--skip-validation` bypasses
this for local debugging only — a validation failure normally indicates a bug
in this tool, not in the scanned repository). Exit codes: `0` success
(regardless of whether findings were found), `2` usage error, `3` schema
validation failure.

## Integration with `codescan-agent`

`codescan-agent` can run this as an optional pre-scan stage, gated by
`CODESCAN_STATIC_ANALYSIS_ENABLED` (see `../codescan-agent/.env.example`
and `docs/ARCHITECTURE.md` §2). When enabled, its output lands in the same
`*_CODESCAN_RESULTS_*` directory as `/scan`'s own report, as a
distinctly named, distinctly labeled file — never merged into or mistaken
for the LLM-derived findings.

This package has no dependency on `codescan-agent` or `harness` and can be
installed and run entirely on its own.

## Tests

```bash
python -m pytest tests/ --cov=static_scan --cov-report=term-missing
```

## License

Part of the CodeScan project; licensed under the Apache
License, Version 2.0. See the repository-root [`LICENSE`](../LICENSE).
