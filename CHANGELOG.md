# Changelog

## v5.2 — consistency, calibration, component-aware SAFE verdicts

- **Third-party defenses need component evidence**: a SAFE verdict that relies
  on a library (encoder, sanitizer, parser, deserializer, template engine,
  auth/crypto) must cite name@version and SCA status; an advisory reopens it,
  missing SCA data makes it `SAFE-CONDITIONAL` (reported in a new
  "Conditional SAFE verdicts" section and `conditional_safe` in
  `findings.json`). Phase 1 Step 5 flags security-critical components and
  end-of-life runtimes; language packs list the common libraries per stack.
- **Phase 2b §12 final calibration pass**: severity floors applied literally
  after all eliminations/reopenings; explicit VULN-vs-Code-Quality rule
  (attacker-triggerable error/exception disclosure in production is a VULN).
- **Phase 4 consistency check**: severity breakdown and VULN ID sets in the
  README must match `findings.json` (script included); the scan must not
  finish with a mismatch.

## v5.1 — false-negative controls (generalized from benchmark misses)

- **SAFE evidence standard** (`phase2_shared.md`): a SAFE verdict must cite
  the implementation of the defense (helper bodies are read, not trusted by
  name), cover every output/consumer path, and match the attack class.
- **Phase 2b §10 SAFE-verdict audit**: every SAFE disposition on injection,
  XSS, XML/deserialization, auth and path/URL sinks is re-verified
  independently; weak ones are reopened as candidates.
- **Phase 2b §11 absent-control checks** and sink-driven audits #7/#8:
  brute-force/credential-stuffing resistance on every credential-verifying
  endpoint (CWE-307); client-held state trusted without integrity
  protection (CWE-642/565/502), including "type-locked" deserializers whose
  values are trusted.
- **Severity floors**: unauthenticated → admin is High+; client-controlled
  authorization and credential/card exposure are at least High.
- **Phase 1 Step 5 component inventory** (incl. vendored client libraries) and
  report sections: third-party components, security logging & monitoring,
  OWASP Top 10 (2021) coverage matrix (`owasp_2021_coverage`, `components`
  in `findings.json`).
- **Toolchain boundary**: `/scan` restores project dependencies only with
  toolchains already installed; it never installs SDKs/JDKs or edits shell
  profiles — it asks the user instead.
- Language packs: "absent controls & client-held state" guidance for .NET,
  Java, JS/TS, Python, Go.
- `static-scan`: **retire.js** for vendored client-side libraries.
- `docs/METRICS.md`: tuning protocol to avoid overfitting (dev/holdout split).

## v5 — CodeScan: rename, multi-language generalization, metrics

### Renamed
- Project renamed to **CodeScan**. Slash commands: `/vulnhunt` → **`/scan`**,
  `/vulnhunter-fix` → `/codescan-fix`, `/vulnhunt-fix-verify` → `/codescan-fix-verify`.
  Directories: `vulnhunt/` → `scan/`, `vulnhunter-agent/` → `codescan-agent/`
  (package `vulnhunter` → `codescan`), `vulnhunter-fix/` → `codescan-fix/`
  (`vulnhunter_fix` → `codescan_fix`), `vulnhunt-fix-verify/` → `codescan-fix-verify/`.
  Environment variables `VULNHUNT_*` → `CODESCAN_*`; results directories
  `*_VULNHUNT_RESULTS_*` → `*_CODESCAN_RESULTS_*`; issue markers `vulnhunt-*` → `codescan-*`.
- Installers remove the legacy skill names; fork/upstream provenance files
  (`FORK_CHANGES.md`, `.oss-sync.json`) removed — design notes moved to
  `docs/ARCHITECTURE.md`. License and attribution kept (`LICENSE`, new `NOTICE`).

### .NET and Java support (and generalization)
- **Language packs** (`scan/phases/lang/lang_{dotnet,java,javascript,python,go}.md`):
  entry points, input APIs, auth evidence, sinks per class group,
  framework-default protections / false-positive traps, grep starters,
  exploit-test recipes (xUnit + WebApplicationFactory, JUnit 5 + MockMvc),
  dependency install. Phase 1 detects languages and selects packs; all
  downstream agents read the packs for their partition.
- Phase prompts generalized: C#/VB/Razor/ASPX/JSP/Kotlin/Groovy file
  discovery, .NET/JVM exclusions (bin/obj/target, `*.Tests`, generated code),
  DI/mediator dispatch tracing, environment gates (`IsDevelopment()`,
  `@Profile`), stack-neutral examples (removed organization-specific
  identifiers), exploit tests in the target's language with a stable
  top-level file contract (`exploit_tests/test_vuln_NNN_*.<ext>`).
- `codescan-fix`: C#/.NET repo-type adapter and detection
  (`*.sln`/`*.csproj`/`global.json`), organization-neutral adapters, Azure Key
  Vault / AWS SDK (Java, .NET) approved key sources, git-host-neutral version check.
- `static-scan` 0.2.0: language detection, Semgrep rulesets per language
  (`p/csharp`, `p/java`, ...; pinnable via `STATIC_SCAN_SEMGREP_CONFIGS`),
  **osv-scanner** (Maven/Gradle/NuGet/Go/...), opt-in **dotnet-audit**,
  SARIF 2.1.0 output.

### Evidence and metrics
- `/scan` now also writes machine-readable `findings.json`.
- Harness benchmark: decoys (`expected: not_vulnerable`), `cwe`/`language`
  fields, a precision judging pass (TP / FP_DECOY / UNMATCHED), human
  adjudication file, and metrics with Wilson 95% CIs: recall, strict/lenient
  precision, FDR, FPR, Youden's J, F1, per-language tables, cost per TP.
- `local_harness.benchmark.stability` (run-to-run Jaccard, pass@N, flaky
  findings), `local_harness.export_sarif`, OWASP Benchmark importer,
  `CODESCAN_HARNESS_RESULTS_DIR`.
- Docs: `docs/DETERMINISM.md`, `docs/METRICS.md`, `docs/ARCHITECTURE.md`.
- CI: static-scan and llm-judge added to the test matrix; `.gitlab-ci.yml` added.

## v4 (agent 0.4.0) — security hardening iteration

v4 addresses (1) the team's security review of v2 and (2) the 13 findings CodeScan
reported when it scanned its own repository
(`Codescan_CODESCAN_RESULTS_2026-08-31-190048`). Every fix has a regression test
that fails on the v2 code and passes on v4.

### Team review

| Review item | Resolution |
|---|---|
| HTTPS not enforced; GitHub token could be sent in cleartext Basic auth | `agent/_url.py`: token injection/auth is HTTPS-only. `http://` on the configured host now raises `InsecureTransportError` instead of attaching the token. `BrokerTokenAuth` additionally refuses non-HTTPS requests and any host other than the configured API host. |
| Fork mode auto-invites a hardcoded GitHub user as admin on every fork | Removed the entry: `codescan-fix/collaborators.json` now ships empty; `collaborators.example.json` documents the format with a placeholder. `clone_repo.sh` additionally validates entries and skips the `admin` role unless `VULNFIX_ALLOW_ADMIN_COLLABORATORS=1`. |
| Tool sends analysis content to its AI provider (Anthropic/Bedrock) | Not a defect — documented. New "Data handling and third-party AI providers" section in `SECURITY.md` (also covers the optional DeepSeek judge). |

### Self-scan findings (v2 → v4)

| ID | Sev | Fix |
|---|---|---|
| VULN-001 | Med | `Finding.id` / `vulnfix_key` / results-dir name validated at extraction (`^VULN-\d{1,4}$`, `^[0-9a-f]{16}$`, `^[\w.-]+$`) and re-validated in `render_body` before being interpolated into HTML-comment markers. |
| VULN-002 | Med | `vulnfix-key` markers only trusted from issues authored by OWNER/MEMBER/COLLABORATOR (or `issues.trusted_marker_logins`); everyone else's markers are ignored and the finding falls through to semantic dedup. New `[issues]` options `trusted_marker_associations`, `trusted_marker_logins`. |
| VULN-003 | Low | `stage_report` binds the downloaded report to the issue: every expected `VULN-NNN` must head a section of the report README, else the report is rejected. |
| VULN-004 | Low | Issue reopen requires server-checkable corroboration: at least one failing gate **and** a cited `path:line` that resolves inside the target checkout. Otherwise the comment is posted but state is not changed. |
| VULN-005/006 | Med | Harness: strict validation of benchmark `source_code` (https, allow-listed host, `owner/repo`, hex commit) and `--` end-of-options separators on every git call. |
| VULN-007 | Low | `npm audit` runs on an isolated copy containing only `package.json`/`package-lock.json`, with operator-pinned HTTPS registry and empty user/global npm config — a repo `.npmrc` can no longer redirect it. |
| VULN-008 | Med | Citation check resolves paths and requires containment in the worktree (no `..`, absolute paths, or symlink escapes). |
| VULN-009 | Low | `codescan-results-dir` marker constrained to the canonical basename shape with forbidden-token check; `parse_results.py` refuses `poc/`/`exploit_tests/` that resolve outside the results tree. |
| VULN-010 | Low | `clone_repo.sh` validates `OWNER_REPO`, host, `--fork-org`, `--fork-prefix`; builds flags as a quoted array; passes `--` before positionals. |
| VULN-011 | Low | Self-declared `status`/`callers_routed_through_fix` are corroborated against the real worktree/results tree; uncorroborated claims fail closed. |
| VULN-012 | Low | Committed-test-naming gate fails closed when no base ref resolves (`--allow-head-only` is an explicit opt-in); option-like `--base` refused. |
| VULN-013 | Info | Token no longer appears in any git argv or remote URL: delivered via `GIT_CONFIG_*` env (`http.<origin>/.extraHeader`) at **all five** sites (`clone.py` x2, `publish.py`, `issues_remote_report.py` x2). The post-clone `.git/config` scrub is no longer needed and was removed. |

Defense-in-depth items from the report's "Code Quality" section: `BrokerTokenAuth`
host/scheme pinning (C15) and an explicit `NODE_TLS_REJECT_UNAUTHORIZED=1` (was `""`).
The scan-mode token-attach allow-list (C2) is unchanged: the target is the operator's
own CLI argument and is now HTTPS-only.

### Compatibility notes

- Requires **git >= 2.31** for authenticated clones/pushes (environment-based config).
  Older git simply does not authenticate (fails closed; the token is never exposed).
- Existing open issues authored by non-collaborators no longer dedup by `vulnfix-key`;
  add the posting bot's login to `issues.trusted_marker_logins` if it is a GitHub App.
- `agent --mode=verify` posts a verdict comment as before but only reopens issues when
  the disposition is corroborated (see VULN-004).
- `check-committed-test-naming.py` now exits non-zero when it cannot resolve a base ref;
  pass `--base <default-branch>` (fetch it first in shallow CI clones).
- `render_body` raises `ValueError` for malformed finding ids instead of rendering them.
