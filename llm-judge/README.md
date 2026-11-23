# llm-judge

Independent, multi-vendor LLM-as-judge validation for CodeScan findings
(see [`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md) §3).
Ported from CodeSentinel's `agents/judge_agent.py` / `agents/llm_providers.py`,
adapted to CodeScan's `scan_manifest.json` finding shape.

## Why this exists

`/scan` already includes its own adversarial "Disprove" phase as part of
its falsification pipeline — that stays exactly as-is (see
`docs/ARCHITECTURE.md` §3). What that
phase *can't* do is cross-vendor review: it's a Claude Code skill, running
inside the Claude Code CLI, which only ever talks to Claude. Every finding
`/scan` produces was judged by the same model family that produced it.

llm-judge is a separate, optional, external step: after a scan finishes, it
reads the scan's `scan_manifest.json`, and re-reviews each finding with an
independent LLM call — by default preferring **DeepSeek**, specifically
*because* it's a different vendor than whatever produced the finding
(Claude). If DeepSeek isn't configured or its call fails, it automatically
falls back to Claude rather than leaving the finding unjudged.

This is the same idea as CodeSentinel's judge pass, applied after the fact
to CodeScan's output instead of being built into CodeScan's own scanning
loop — that loop is Claude-only by construction (see `docs/ARCHITECTURE.md`), so
this is the closest genuinely-cross-vendor validation that's actually
possible without replacing `/scan`'s execution engine.

One fix baked in from the start (learned the hard way while building
CodeSentinel): Claude's plain-text
completion is not guaranteed valid JSON the way OpenAI/DeepSeek's native
`response_format={"type": "json_object"}` mode is. `AnthropicClient` in
`llm_judge/providers.py` forces every completion to start with `{`
(assistant-prefill), which is Anthropic's own documented technique for
reliable structured JSON output — without it, a prose-wrapped Claude
response fails JSON parsing silently and the router falls back to the next
provider even though nothing was wrong with Claude's actual judgement.

## Install

```bash
cd llm-judge
python -m pip install -e ".[dev]"     # or: pip install -r requirements.txt
cp .env.example .env
# edit .env: set ANTHROPIC_API_KEY and/or DEEPSEEK_API_KEY
```

Requires Python 3.12+. No external CLI tools needed — this component talks
to the Anthropic and DeepSeek/OpenAI HTTP APIs directly, not through the
Claude Code CLI.

## Usage

```bash
python -m llm_judge.run --results-dir /path/to/repo_CODESCAN_RESULTS_.../
# -> writes /path/to/repo_CODESCAN_RESULTS_.../llm_judge_verdicts.json

python -m llm_judge.run -d <results-dir> --out somewhere/verdicts.json
```

Output conforms to
[`llm_judge_verdicts.schema.json`](llm_judge_verdicts.schema.json) and is
validated against it before being written. It is **always a separate file**
from `scan_manifest.json` — never merged — so a consumer can tell "what
`/scan` originally found" apart from "what the independent judge thinks
of it." Exit codes: `0` success, `2` missing/unreadable
`scan_manifest.json`, `3` schema validation failure (a bug in this tool,
not your scan), `4` no LLM provider configured.

## Configuration

All via environment variables / `.env` — see
[`.env.example`](.env.example) for the full list with explanations. Key
ones: `ANTHROPIC_API_KEY` / `DEEPSEEK_API_KEY` (secrets — real values go
only in your local `.env`, never in `.env.example` or git),
`ENABLE_ANTHROPIC_PROVIDER` / `ENABLE_DEEPSEEK_PROVIDER` (kill switches,
mirroring CodeSentinel's pattern for forcing a provider off regardless of
an ambient env var), and `JUDGE_PRIMARY_PROVIDER` (which vendor's
judgement is preferred — defaults to `deepseek` for the reason explained
above).

## Integration with `codescan-agent`

`codescan-agent` can run this as an optional post-scan stage, gated by
`CODESCAN_LLM_JUDGE_ENABLED` (see `../codescan-agent/.env.example` and
`docs/ARCHITECTURE.md` §3). When enabled, it runs after `/scan` produces
`scan_manifest.json`, and writes `llm_judge_verdicts.json` into the same
results directory. Best-effort: a missing install, a missing API key, or
any failure is logged and skipped — it never blocks or fails the underlying
scan.

This package has no dependency on `codescan-agent`, `harness`, or
`static-scan`, and can be installed and run entirely on its own against any
`scan_manifest.json`.

## Tests

```bash
python -m pytest tests/ --cov=llm_judge --cov-report=term-missing
```

## License

Part of the CodeScan project; licensed under the Apache
License, Version 2.0. See the repository-root [`LICENSE`](../LICENSE).
