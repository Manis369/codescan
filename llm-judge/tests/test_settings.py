"""Tests for llm_judge.settings."""
from __future__ import annotations

from llm_judge.settings import JudgeSettings, load_settings


def test_defaults_with_no_env(monkeypatch):
    settings = JudgeSettings()
    assert settings.anthropic_api_key is None
    assert settings.deepseek_api_key is None
    assert settings.enable_anthropic_provider is True
    assert settings.enable_deepseek_provider is True
    assert settings.enable_openai_provider is False
    assert settings.primary_provider == "deepseek"
    assert settings.overall_timeout_seconds == 600


def test_env_vars_populate_settings(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-key")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "d-key")
    monkeypatch.setenv("JUDGE_PRIMARY_PROVIDER", "anthropic")
    monkeypatch.setenv("JUDGE_CONCURRENCY", "8")

    settings = load_settings()
    assert settings.anthropic_api_key == "a-key"
    assert settings.deepseek_api_key == "d-key"
    assert settings.primary_provider == "anthropic"
    assert settings.concurrency == 8


def test_enable_flag_forces_provider_off_even_with_key_set(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "d-key")
    monkeypatch.setenv("ENABLE_DEEPSEEK_PROVIDER", "false")

    settings = load_settings()
    assert settings.deepseek_api_key == "d-key"  # key itself still resolves
    assert settings.enable_deepseek_provider is False
    assert "deepseek" not in settings.configured_providers()


def test_configured_providers_orders_primary_first():
    settings = JudgeSettings(
        anthropic_api_key="a",
        deepseek_api_key="d",
        primary_provider="anthropic",
    )
    assert settings.configured_providers() == ["anthropic", "deepseek"]


def test_configured_providers_empty_when_no_keys():
    settings = JudgeSettings(anthropic_api_key=None, deepseek_api_key=None, openai_api_key=None)
    assert settings.configured_providers() == []


def test_validate_flags_no_providers():
    settings = JudgeSettings(anthropic_api_key=None, deepseek_api_key=None, openai_api_key=None)
    problems = settings.validate()
    assert len(problems) == 1
    assert "No LLM API keys configured" in problems[0]


def test_validate_flags_single_provider():
    settings = JudgeSettings(anthropic_api_key="a", deepseek_api_key=None, openai_api_key=None)
    problems = settings.validate()
    assert len(problems) == 1
    assert "Only one LLM provider" in problems[0]


def test_validate_clean_with_two_providers():
    settings = JudgeSettings(anthropic_api_key="a", deepseek_api_key="d")
    assert settings.validate() == []


def test_int_and_float_env_helpers_fall_back_on_bad_values(monkeypatch):
    monkeypatch.setenv("JUDGE_CONCURRENCY", "not-a-number")
    monkeypatch.setenv("JUDGE_LLM_TEMPERATURE", "not-a-float")

    settings = load_settings()
    assert settings.concurrency == 5  # default
    assert settings.llm_temperature == 0.0  # default
