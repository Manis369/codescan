"""Tests for llm_judge.providers."""
from __future__ import annotations

import pytest

from llm_judge.providers import (
    AnthropicClient,
    LLMAllProvidersFailedError,
    LLMError,
    LLMResponse,
    LLMRouter,
    _extract_json,
)
from llm_judge.settings import JudgeSettings


# ---------------------------------------------------------------------------
# _extract_json
# ---------------------------------------------------------------------------


def test_extract_json_plain_object():
    assert _extract_json('{"a": 1}') == {"a": 1}


def test_extract_json_fenced_block():
    text = 'Here you go:\n```json\n{"a": 1}\n```\nHope that helps.'
    assert _extract_json(text) == {"a": 1}


def test_extract_json_prose_wrapped():
    text = 'Sure, the answer is {"a": 1} as requested.'
    assert _extract_json(text) == {"a": 1}


def test_extract_json_empty_returns_none():
    assert _extract_json("") is None


def test_extract_json_unparseable_returns_none():
    assert _extract_json("not json at all") is None


# ---------------------------------------------------------------------------
# AnthropicClient: assistant-prefill JSON reliability fix
# ---------------------------------------------------------------------------


class _FakeTextBlock:
    def __init__(self, text: str):
        self.type = "text"
        self.text = text


class _FakeAnthropicResponse:
    def __init__(self, text: str):
        self.content = [_FakeTextBlock(text)]


class _FakeMessagesResource:
    """Records the request and returns a *continuation-only* response, the
    way the real API behaves with assistant-prefill: the returned content
    is what comes after the prefill, not the full text including it."""

    def __init__(self, continuation: str):
        self.continuation = continuation
        self.calls: list[dict] = []

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        return _FakeAnthropicResponse(self.continuation)


@pytest.mark.asyncio
async def test_anthropic_client_sends_assistant_prefill():
    client = AnthropicClient(api_key="k", model="claude-opus-4-8")
    fake_messages = _FakeMessagesResource('"verdict": "CONFIRMED"}')
    client._client.messages = fake_messages

    text = await client._raw_generate("system", "user", max_tokens=100, temperature=0.0)

    assert fake_messages.calls[0]["messages"][-1] == {"role": "assistant", "content": "{"}
    # The "{" prefill is glued back onto the continuation-only response.
    assert text == '{"verdict": "CONFIRMED"}'


@pytest.mark.asyncio
async def test_anthropic_client_reconstructed_text_parses_as_json():
    import json

    client = AnthropicClient(api_key="k", model="claude-opus-4-8")
    client._client.messages = _FakeMessagesResource('"verdict": "REJECTED", "rationale": "not exploitable"}')

    text = await client._raw_generate("system", "user", max_tokens=100, temperature=0.0)
    parsed = json.loads(text)
    assert parsed == {"verdict": "REJECTED", "rationale": "not exploitable"}


# ---------------------------------------------------------------------------
# LLMRouter
# ---------------------------------------------------------------------------


class _StubClient:
    def __init__(self, name: str, *, text: str | None = None, error: Exception | None = None):
        self.name = name
        self.model = f"{name}-model"
        self._text = text
        self._error = error

    async def generate(self, system, user, *, max_tokens, temperature):
        if self._error:
            raise self._error
        return LLMResponse(provider=self.name, model=self.model, text=self._text)


@pytest.mark.asyncio
async def test_router_uses_first_client_when_it_succeeds():
    router = LLMRouter([_StubClient("deepseek", text='{"ok": true}'), _StubClient("anthropic", text='{"ok": true}')])
    parsed, resp = await router.generate_json("sys", "user")
    assert resp.provider == "deepseek"
    assert router.fallback_events == 0


@pytest.mark.asyncio
async def test_router_falls_back_on_exception():
    router = LLMRouter(
        [
            _StubClient("deepseek", error=RuntimeError("503")),
            _StubClient("anthropic", text='{"ok": true}'),
        ]
    )
    parsed, resp = await router.generate_json("sys", "user")
    assert resp.provider == "anthropic"
    assert router.fallback_events == 1


@pytest.mark.asyncio
async def test_router_falls_back_on_invalid_json():
    """A provider that responds but not with valid JSON must also trigger
    fallback -- this is the exact CodeSentinel regression this router is
    designed not to repeat: a first-choice provider succeeding at the HTTP
    level but failing to produce parseable JSON must count as a fallback,
    not be silently swallowed."""
    router = LLMRouter(
        [
            _StubClient("deepseek", text="not json"),
            _StubClient("anthropic", text='{"ok": true}'),
        ]
    )
    parsed, resp = await router.generate_json("sys", "user")
    assert resp.provider == "anthropic"
    assert router.fallback_events == 1


@pytest.mark.asyncio
async def test_router_raises_when_all_providers_fail():
    router = LLMRouter([_StubClient("deepseek", error=RuntimeError("boom"))])
    with pytest.raises(LLMAllProvidersFailedError):
        await router.generate_json("sys", "user")


def test_router_requires_at_least_one_client():
    with pytest.raises(ValueError):
        LLMRouter([])


def test_other_than_returns_different_client():
    router = LLMRouter([_StubClient("anthropic"), _StubClient("deepseek")])
    assert router.other_than("anthropic").name == "deepseek"


def test_other_than_falls_back_to_only_client():
    router = LLMRouter([_StubClient("anthropic")])
    assert router.other_than("anthropic").name == "anthropic"


# ---------------------------------------------------------------------------
# build_router
# ---------------------------------------------------------------------------


def test_build_router_raises_without_any_provider():
    settings = JudgeSettings(
        anthropic_api_key=None,
        deepseek_api_key=None,
        openai_api_key=None,
    )
    from llm_judge.providers import build_router

    with pytest.raises(LLMError):
        build_router(settings)


def test_build_router_orders_deepseek_first_by_default():
    from llm_judge.providers import build_router

    settings = JudgeSettings(anthropic_api_key="a-key", deepseek_api_key="d-key")
    router = build_router(settings)
    assert router.client_names() == ["deepseek", "anthropic"]


def test_build_router_respects_disabled_provider_flag():
    from llm_judge.providers import build_router

    settings = JudgeSettings(
        anthropic_api_key="a-key",
        deepseek_api_key="d-key",
        enable_deepseek_provider=False,
    )
    router = build_router(settings)
    assert router.client_names() == ["anthropic"]
