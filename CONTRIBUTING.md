# Contributing to CodeScan

## Ground rules

- Only scan code you are authorized to scan.
- Never commit real, unpublished vulnerability data for third-party systems to
  the benchmark corpus — use internal repositories you own, synthetic entries,
  or public deliberately-vulnerable apps (see
  `harness/local_harness/benchmark/ground_truth/README.md`).
- Keep secrets out of the repo (`.env` and `config.toml` are git-ignored).

## Development setup

Each Python component is a self-contained subtree with its own
`pyproject.toml`; there is no root package. Install and test whichever
component you change:

```bash
cd harness        && python -m pip install -e ".[dev]" && python -m pytest -q
cd codescan-agent && python -m pip install -e ".[dev]" && python -m pytest -q
cd codescan-fix   && python -m pip install -e ".[dev]" && python -m pytest -q
cd static-scan    && python -m pip install -e ".[dev]" && python -m pytest -q
cd llm-judge      && python -m pip install -e ".[dev]" && python -m pytest -q
```

The `scan/`, `codescan-fix-verify/` and `codescan-fix/` skills are prompt-only
(Markdown). Install them with `./install.sh` (Windows: `install.cmd`) from the
repository root and try changes with the `claude` CLI.

## Changing the scanner prompts

Prompt changes alter detection behaviour, so treat them like model changes:

1. Run the benchmark before and after on the same frozen corpus
   (`python -m local_harness.benchmark.run`) and compare recall, precision,
   FPR and Youden's J — see [`docs/METRICS.md`](docs/METRICS.md).
2. Because runs are non-deterministic ([`docs/DETERMINISM.md`](docs/DETERMINISM.md)),
   compare at least 3 runs per side or the confidence intervals.
3. Stack-specific knowledge belongs in a language pack
   (`scan/phases/lang/lang_*.md`), not in the generic phase files.
   Keep examples in generic files neutral (no organization-, product- or
   repository-specific names).

## Merge requests

1. Create a topic branch.
2. Make your change with a commit message that explains the "why".
3. Keep all test suites green and coverage steady.
4. Describe how you validated the change (tests, benchmark deltas).

## Reporting bugs

Open an issue for functional bugs. For security issues in the tool itself,
follow [SECURITY.md](SECURITY.md) instead.
