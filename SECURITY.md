# Security Policy

This policy covers vulnerabilities in the CodeScan tooling itself (the skills and
the harness), not vulnerabilities in code you scan with it.

## Reporting a vulnerability

Please **do not open a public issue** for security reports.

Instead, report it privately to the CodeScan maintainers listed in
[`CODEOWNERS`](CODEOWNERS) (or through your organization's internal
security-reporting channel), and mark the repository issue — if you create
one — as **confidential**.

When reporting, please include:

- A description of the issue and its impact.
- Steps to reproduce (a minimal proof of concept if possible).
- The version or commit you tested against.
- Any suggested remediation.

We will acknowledge your report, keep you updated on remediation progress, and
coordinate disclosure timing with you.

## Scope

In scope — the CodeScan tooling itself:

- The `/scan` (scanner), `/codescan-fix-verify` (verifier), and
  `/codescan-fix` (remediation) skill prompts and their orchestration.
- The `codescan-agent/` headless runtime and the `harness/` (`local_harness`)
  developer tooling.

Out of scope:

- Findings the scanner produces about third-party code you point it at.
- Issues that require running the tool against code or model access you are not
  authorized to use.

## Data handling and third-party AI providers

CodeScan is an LLM-driven tool, and **sending analysis content to an AI provider
is part of its normal operation, not a leak or a backdoor.** Before pointing it at
code you are not free to share with these providers, understand where data goes:

| Component | What is sent | To where |
|-----------|--------------|----------|
| `/scan`, `/codescan-fix-verify`, `/codescan-fix` (run via `codescan-agent/`) | Source files and excerpts from the scanned repository, scan intermediates, the generated report, and (verify mode) GitHub issue / comment text | The configured Claude endpoint: the Anthropic API (`api_key`), or Amazon Bedrock (`bedrock_oauth` / `bedrock_sigv4`) |
| `codescan-agent` extraction + dedup stages | Finding text from the report and titles/bodies of existing GitHub issues | Same Claude endpoint |
| `llm-judge/` (optional) | Findings and supporting code excerpts | Anthropic **and/or DeepSeek / an OpenAI-compatible endpoint**, if you configure one |
| `static-scan/` (optional) | Nothing is sent to an AI provider. `npm audit` / `pip-audit` contact their package registries with dependency manifests (the registry is pinned by the operator, never read from the scanned repo) | npm / PyPI |

Guidance: use a provider account and region approved for your code classification
(for regulated code prefer Bedrock in your own AWS account with VPC endpoints),
review the provider's retention terms, and do not scan repositories containing
secrets or data you may not share. The agent redacts known credential formats from
its own logs, but it cannot redact secrets embedded in source code that is
legitimately sent for analysis.

## Credential handling

- GitHub tokens are only ever sent over **HTTPS** to the configured GitHub host. A
  token-bearing `http://` URL is refused rather than downgraded.
- Tokens are delivered to `git` through its environment (`GIT_CONFIG_*`, git >= 2.31),
  never embedded in a URL, so they do not appear in process listings or in
  `.git/config`. On older git versions authenticated clones fail closed (unauthenticated)
  instead of leaking the token.
- `codescan-fix/collaborators.json` ships empty; nobody is auto-invited to forks.
