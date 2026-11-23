"""Shared test fixtures for llm-judge.

Mirrors the env-isolation pattern used in codescan-agent/harness/
static-scan's own test suites: tests must never be affected by whatever
real API keys or ENABLE_*/JUDGE_* env vars happen to be exported in the
environment they run in.
"""
from __future__ import annotations

import os

import pytest

_ENV_PREFIXES = ("ANTHROPIC_", "DEEPSEEK_", "OPENAI_", "ENABLE_", "JUDGE_")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    for key in list(os.environ):
        if key.startswith(_ENV_PREFIXES):
            monkeypatch.delenv(key, raising=False)
    # Point python-dotenv's implicit load_dotenv() (settings.py imports it
    # at module level) at a file that's guaranteed not to exist, so a real
    # .env in the current working directory can never leak into a test run.
    monkeypatch.chdir(tmp_path)
