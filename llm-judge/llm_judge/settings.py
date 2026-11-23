"""Configuration for llm-judge, loaded from environment variables / a local
``.env`` file via ``python-dotenv`` (see ../docs/ARCHITECTURE.md §3).

Deliberately independent of codescan-agent's ``agent/config.py`` TOML+env
system: llm-judge is a standalone component (like static-scan/) that can be
installed and run entirely on its own, so it gets its own small env-only
settings object rather than depending on codescan-agent's config module.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from dotenv import load_dotenv

load_dotenv()  # loads .env from the current working directory if present


def _get_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _get_int(name: str, default: int) -> int:
    val = os.getenv(name)
    try:
        return int(val) if val is not None else default
    except ValueError:
        return default


def _get_float(name: str, default: float) -> float:
    val = os.getenv(name)
    try:
        return float(val) if val is not None else default
    except ValueError:
        return default


@dataclass
class JudgeSettings:
    anthropic_api_key: str | None = field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY") or None)
    deepseek_api_key: str | None = field(default_factory=lambda: os.getenv("DEEPSEEK_API_KEY") or None)
    openai_api_key: str | None = field(default_factory=lambda: os.getenv("OPENAI_API_KEY") or None)

    # Explicit kill switches, mirroring CodeSentinel's ENABLE_*_PROVIDER
    # pattern -- these always win even if a key resolves to a value, so a
    # provider can be forced off regardless of ambient/pre-baked env vars.
    # DeepSeek is on by default (this component's whole purpose is being
    # the cross-vendor check on Claude's own findings); OpenAI defaults off
    # since most deployments won't have a third vendor configured.
    enable_anthropic_provider: bool = field(default_factory=lambda: _get_bool("ENABLE_ANTHROPIC_PROVIDER", True))
    enable_deepseek_provider: bool = field(default_factory=lambda: _get_bool("ENABLE_DEEPSEEK_PROVIDER", True))
    enable_openai_provider: bool = field(default_factory=lambda: _get_bool("ENABLE_OPENAI_PROVIDER", False))

    anthropic_model: str = field(default_factory=lambda: os.getenv("JUDGE_ANTHROPIC_MODEL", "claude-opus-4-8"))
    deepseek_model: str = field(default_factory=lambda: os.getenv("JUDGE_DEEPSEEK_MODEL", "deepseek-chat"))
    openai_model: str = field(default_factory=lambda: os.getenv("JUDGE_OPENAI_MODEL", "gpt-4o"))

    anthropic_base_url: str | None = field(default_factory=lambda: os.getenv("ANTHROPIC_BASE_URL") or None)
    deepseek_base_url: str = field(default_factory=lambda: os.getenv("DEEPSEEK_BASE_URL") or "https://api.deepseek.com")
    openai_base_url: str | None = field(default_factory=lambda: os.getenv("OPENAI_BASE_URL") or None)

    # The provider whose *judgement* is preferred when more than one is
    # available. Defaults to deepseek -- not anthropic -- because every
    # finding this component judges was itself produced by /scan
    # running on Claude; judging it with Claude again would not be
    # cross-vendor validation, just the same model grading its own work.
    # Falls back to anthropic automatically if DeepSeek isn't configured
    # or fails (see LLMRouter.generate_json's fallback behavior).
    primary_provider: str = field(default_factory=lambda: os.getenv("JUDGE_PRIMARY_PROVIDER", "deepseek").lower())

    llm_max_retries: int = field(default_factory=lambda: _get_int("JUDGE_LLM_MAX_RETRIES", 3))
    llm_request_timeout_seconds: float = field(default_factory=lambda: _get_float("JUDGE_LLM_REQUEST_TIMEOUT_SECONDS", 90.0))
    llm_max_tokens: int = field(default_factory=lambda: _get_int("JUDGE_LLM_MAX_TOKENS", 800))
    llm_temperature: float = field(default_factory=lambda: _get_float("JUDGE_LLM_TEMPERATURE", 0.0))
    concurrency: int = field(default_factory=lambda: _get_int("JUDGE_CONCURRENCY", 5))
    # Ceiling on the whole judge pass, mirroring codescan-agent's
    # scan.overall_timeout_seconds / CodeSentinel's JUDGE_TIMEOUT_SECONDS --
    # a slow provider or a huge findings list shouldn't be able to hang
    # the judge pass indefinitely.
    overall_timeout_seconds: int = field(default_factory=lambda: _get_int("JUDGE_OVERALL_TIMEOUT_SECONDS", 600))

    def configured_providers(self) -> list[str]:
        keys = {
            "anthropic": self.anthropic_api_key if self.enable_anthropic_provider else None,
            "deepseek": self.deepseek_api_key if self.enable_deepseek_provider else None,
            "openai": self.openai_api_key if self.enable_openai_provider else None,
        }
        order = [self.primary_provider] + [p for p in ("anthropic", "deepseek", "openai") if p != self.primary_provider]
        return [p for p in order if keys.get(p)]

    def validate(self) -> list[str]:
        problems = []
        configured = self.configured_providers()
        if not configured:
            problems.append(
                "No LLM API keys configured for llm-judge. Set ANTHROPIC_API_KEY and/or "
                "DEEPSEEK_API_KEY in your .env file."
            )
        elif len(configured) == 1:
            problems.append(
                f"Only one LLM provider is configured for llm-judge ({configured[0]}). It will "
                "still run, but without cross-vendor validation -- the judge would be reviewing "
                "findings using the same vendor (or the same model) that produced them. Configure "
                "a second provider (typically DEEPSEEK_API_KEY, since ANTHROPIC_API_KEY is what "
                "/scan itself uses) for genuine independent review."
            )
        return problems


def load_settings() -> JudgeSettings:
    return JudgeSettings()
