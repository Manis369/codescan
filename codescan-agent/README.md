# CodeScan Agent

A config-driven runtime that automates the `/scan`
scanner (see the repository-root [`README.md`](../README.md)) **headlessly** — no interactive Claude Code session required. Point it at a
repository and it will clone the target, run the scanner, publish the results, and file
each confirmed finding as a GitHub issue. It also has a `verify` mode that drives the
read-only fix-verification flow.

It is the automation layer around the skills: the skills define *how* to hunt and fix;
this agent makes a scan runnable unattended (CI, a scheduled job, a fleet worker, or a
container) and wires the results into GitHub.

## Purpose

- **Scan** — clone a target repo and run `/scan` against it via the
  [Claude Agent SDK](https://docs.claude.com/en/docs/claude-code), producing the standard
  `*_CODESCAN_RESULTS_*` output directory.
- **Publish** *(optional)* — copy that results directory into a separate git repository
  and push a commit, so reports live outside the scanned repo.
- **Issues** *(optional)* — post one deduplicated GitHub issue per confirmed finding on
  the target repo, linking back to the published report; emit a "clean scan" receipt when
  there are no findings.
- **Verify** *(`--mode=verify`)* — orchestrate the `/codescan-fix-verify` skill over a
  checkout and post a per-finding verdict.

The agent hardcodes nothing sensitive: every host, credential, and path comes from a
TOML config file and/or `CODESCAN_*` environment variables, so the same image runs across
environments without rebuilding.

## Requirements

- Python 3.12+.
- The [Claude Agent SDK](https://docs.claude.com/en/docs/claude-code) (installed as a
  dependency) and the bundled Claude Code CLI it drives.
- `git` and, for the publish/issues stages, the GitHub CLI or a GitHub token.
- Access to Claude — by default a direct **Anthropic API key**.

```bash
cd codescan-agent
python -m pip install -e ".[dev]"
cp agent/config.example.toml agent/config.toml   # then edit, or use env vars
```

## Quick start

```bash
# Direct Anthropic API (default): export your key, then scan.
export ANTHROPIC_API_KEY=sk-...
python -m agent https://github.com/your-org/your-service

# Scan only, no publish/issues:
python -m agent https://github.com/your-org/your-service --no-publish --no-issues
```

## Configuration

Settings load from a TOML file (`--config`, then `$CODESCAN_AGENT_CONFIG`, then
`agent/config.toml`) and are overlaid by environment variables named
`CODESCAN_<SECTION>_<KEY>` (env wins). See
[`agent/config.example.toml`](agent/config.example.toml) for every option.

**`.env` file support:** copy [`.env.example`](.env.example) to
`.env` (in this directory, or wherever you run `python -m agent` from) and set
values there instead of exporting them or writing a `config.toml`. This is
purely additive — precedence stays exactly "real env var > TOML > default";
`.env` just seeds `os.environ` with anything not already set, via
`agent.config._load_dotenv`. Because a real exported variable always wins, a
value in `.env` is silently ignored if that same variable is already set
elsewhere (a parent shell, a container image, CI secret injection) — if a
setting doesn't seem to take effect, check `env | grep -i CODESCAN` before
assuming `.env` is broken. See [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) for the
full rationale and a real incident this exact behavior caused elsewhere.

### Authenticating to Claude — `[anthropic] auth_mode`

| `auth_mode` | How it authenticates | What to set |
|-------------|----------------------|-------------|
| `api_key` *(default)* | Direct Anthropic API | `[anthropic].api_key` or the standard `ANTHROPIC_API_KEY` env var |
| `bedrock_oauth` | Routes through an AWS Bedrock proxy fronted by an OAuth2 client-credentials token endpoint | `[anthropic].bedrock_base_url` + the `[oauth]` block (`token_endpoint`, `client_id`, `client_secret`) |
| `bedrock_sigv4` | Calls Amazon Bedrock directly with SigV4 request signing via the standard AWS credential chain — no proxy, no bearer token | `[anthropic].aws_region`; optionally `aws_profile` (named profile) and `bedrock_base_url` (VPC/custom endpoint). No `[oauth]` block. |

`bedrock_oauth` exists for environments that front Claude with a Bedrock proxy and mint
short-lived bearer tokens. `bedrock_sigv4` is for AWS-native setups that call Bedrock
directly (use a cross-region inference-profile model ID, e.g. `us.anthropic.claude-...`);
credentials resolve from the usual AWS chain — env vars, shared config/credentials file,
SSO, or an instance/task role. Most users want the default `api_key` mode.

### Other sections (abridged)

- `[github]` — `scan_token` (clone + issues) and `reports_token` (publish), injected into
  URLs only when the parsed host matches `host`. Set `broker_token_dir` to read tokens
  from `{dir}/{role}.json` written by an external broker instead (see below).
- `[publish]` — `destination_repo` + `branch` for pushing results.
- `[issues]` — labels, dedup, clean-scan receipts, extraction/dedup models.
- `[sandbox]` — OS-level filesystem/network sandbox for the CLI's tools.
- `[telemetry]` — optional OTLP export; `otel_exporter_otlp_endpoint` +
  `resource_attributes` (neutral default; set your own owner/org tags).
- `[scan]` — cloned-repo dir, allowed tools (`Bash` is stripped unless `--enable-bash`),
  `no_proxy`, autocompact threshold, stall timeout, and `overall_timeout_seconds`
  (see [`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) §3) — a wall-clock
  ceiling on the whole `/scan` session (default 2700s/45min), distinct from the
  stall timeout which only catches *no forward progress*. This is a sanity ceiling, not
  a target: `/scan`'s multi-phase forward-tracing methodology is deliberately deep,
  so raise it for large repos rather than treating the default as a goal every scan
  should hit.
- `[verify]` — scratch dir and a `repo_aliases` table for cross-repo hint resolution.
- `[static_analysis]` — (see [`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md)
  §2): optional deterministic pre-scan (Semgrep/Bandit/Gitleaks/pip-audit/npm-audit) run
  via the standalone [`../static-scan`](../static-scan/README.md) package before
  `/scan`. Off by default (`enabled = false`); `tools` and `timeout_seconds` tune
  which scanners run and their per-tool timeout. Requires
  `pip install -e ../static-scan` from the repo root — if enabled without that package
  installed, the agent logs a skip and the real `/scan` scan proceeds unaffected.
  Output lands at `<results_dir>/static_findings.json`, a separate file from `/scan`'s
  own report so `source: "static-scan"` findings are never mistaken for LLM-derived ones.
- `[llm_judge]` — (see [`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) §3):
  optional cross-vendor (Claude + DeepSeek by default) post-scan validation run via the
  standalone [`../llm-judge`](../llm-judge/README.md) package after `/scan` writes
  `scan_manifest.json`. `/scan` itself only ever talks to Claude (it runs inside the
  Claude Code CLI, which has no vendor-fallback mechanism), so this is the honest place
  to add a genuinely independent second opinion — it re-reviews each finding with its own
  LLM call rather than touching the skill's own reasoning. Off by default
  (`enabled = false`); this is the *only* llm-judge setting that lives here — provider
  selection, model names, and API keys are all configured via llm-judge's own `.env` (see
  [`../llm-judge/.env.example`](../llm-judge/.env.example)). Requires
  `pip install -e ../llm-judge` from the repo root — if enabled without that package
  installed, the agent logs a skip and the real `/scan` scan proceeds unaffected.
  Output lands at `<results_dir>/llm_judge_verdicts.json`, a separate file from both
  `/scan`'s own report and `static_findings.json`.

### GitHub credentials & dedup trust (v4)

- Tokens are sent only over **HTTPS** and are passed to `git` through its environment
  (`GIT_CONFIG_*`, requires **git >= 2.31**) — never in a URL or argv. `http://` URLs on
  the configured host are refused.
- `[issues] trusted_marker_associations` (default `OWNER`/`MEMBER`/`COLLABORATOR`) and
  `trusted_marker_logins` control whose `<!-- vulnfix-key: ... -->` markers are honored
  for dedup. If findings are posted by a GitHub App/bot, add its login (e.g.
  `my-app[bot]`) to `trusted_marker_logins`.
- `--mode=verify` only reopens an issue when the verdict is corroborated by a failing
  gate plus evidence located in the target checkout.

## Architecture

```
CLI (python -m agent)
  └─ config.load_config()            TOML + CODESCAN_* env  → AgentConfig
  └─ make_token_manager(config)      api_key → ApiKeyTokenManager
                                     bedrock_oauth → OAuthTokenManager
                                     bedrock_sigv4 → SigV4TokenManager
  └─ runner.run_codescan()
        └─ static-scan pre-scan      optional, writes static_findings.json
        └─ build_claude_settings()   env (auth + proxy + telemetry) + sandbox JSON
        └─ Claude Agent SDK          runs /scan, streams events, retries on 429
                                     bounded by scan.overall_timeout_seconds
  └─ manifest.write_manifest()       scan_manifest.json (validated against schema)
  └─ runner.run_llm_judge_post_scan()  optional, reads scan_manifest.json,
                                       writes llm_judge_verdicts.json (Claude + DeepSeek)
  └─ publish.publish_results()       optional: push results to destination_repo
  └─ issues stage                    optional: extract → dedup → render → post issues
  └─ audit                           optional JSONL lifecycle + finding events
```

- **Auth is a single chokepoint.** `build_claude_settings` renders the Claude Code
  settings JSON (environment + sandbox) and is the only place that knows whether to set
  `ANTHROPIC_API_KEY` (api_key mode), the Bedrock env + `ANTHROPIC_AUTH_TOKEN`
  (bedrock_oauth mode), or the Bedrock env *without* any token (bedrock_sigv4 mode —
  omitting `CLAUDE_CODE_SKIP_BEDROCK_AUTH` / `ANTHROPIC_AUTH_TOKEN` is what makes the
  bundled CLI sign requests itself). Both the scan loop and the issues-LLM calls go
  through it.
- **Token providers share one interface.** `ApiKeyTokenManager`, `OAuthTokenManager`,
  and `SigV4TokenManager` all expose `get_valid_token()`; `make_token_manager(config)`
  returns the right one, so the rest of the code is auth-mode agnostic.
- **Contracts are schema-validated.** `scan_manifest.schema.json` (agent → scan-worker)
  and `verify_disposition.schema.json` (verify output) are validated before write.
- **The `codescan` package** is the thin CLI entry point around the `agent` package.

## Customizing via a base-agent / container pattern

The agent is designed to be used as a **base** that you extend for your own environment,
rather than forked. Because all environment-specific inputs are config/env-driven, you can
build a derived agent without touching the code:

1. **Publish (or use) a base image** that installs this package and sets a neutral default
   entrypoint (`python -m agent`).
2. **Derive your own image `FROM` that base** and layer in only your environment:
   - a baked or mounted `config.toml` (or the corresponding `CODESCAN_*` env vars);
   - `auth_mode` + credentials for how *you* reach Claude;
   - `[github]` tokens, or a `broker_token_dir` if a sidecar/parent process mints and
     refreshes tokens onto disk (the agent is then a pure token *consumer*);
   - a custom CA bundle via `[tls].ssl_cert_path`;
   - telemetry endpoint + `[telemetry].resource_attributes` tagged for your org.
3. **Wrap, don't fork.** Put org-specific orchestration (job discovery, queueing,
   result routing) in a thin parent process that shells out to `python -m agent ...` and
   reads its exit code + `scan_manifest.json`. The manifest is the stable integration
   contract; build your automation against it instead of the agent's internals.

This keeps your customizations (credentials, hosts, policy, telemetry identity) entirely
in your derived layer, so you can track upstream releases of the base agent cleanly.

## Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

## License

Part of the CodeScan project; licensed under the Apache License, Version 2.0. See the
repository-root `LICENSE`.
