"""
Unified async LLM client layer with automatic provider fallback, ported
from CodeSentinel's ``agents/llm_providers.py`` (see ../docs/ARCHITECTURE.md §3)
and trimmed to what llm-judge actually needs.

Design goals (same as the CodeSentinel original):
  * A single call site (``LLMRouter.generate_json``) -- callers never talk
    to the Anthropic/DeepSeek/OpenAI SDKs directly.
  * Per-call retries (transient errors, rate limits) via ``tenacity``.
  * If the primary provider fails after retries, the router automatically
    falls back to the next configured provider before giving up.
  * Structured (JSON) output with defensive parsing.

One fix applied here from the start rather than discovered later on
CodeSentinel: Claude's plain-text completion is not guaranteed to be valid
JSON on its own the way OpenAI/DeepSeek's native
``response_format={"type": "json_object"}`` mode is -- a model that prefaces
its answer with a sentence, wraps it in a markdown fence, or adds trailing
commentary produces a response that fails ``_extract_json`` silently, and
the router moves on to the next provider even though nothing was actually
wrong with Claude's *judgement*, only its formatting. ``AnthropicClient``
forces every completion to start with ``{`` (assistant-prefill -- Anthropic's
own documented technique for reliable structured JSON output) to rule this
out at the source.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Optional

from tenacity import (
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential_jitter,
)

logger = logging.getLogger("llm_judge.providers")


def _is_retryable(exc: BaseException) -> bool:
    """Only retry genuinely transient failures (rate limits, 5xx,
    connection/timeout issues). Auth errors and bad requests fail fast so
    the router can move on to the fallback provider instead of burning
    through retries on something that will never succeed."""
    status = getattr(exc, "status_code", None)
    if status is not None:
        return status == 429 or status >= 500
    name = type(exc).__name__
    return any(keyword in name for keyword in ("Timeout", "Connection", "RateLimit", "InternalServer"))


class LLMError(Exception):
    """Raised when the router itself can't be built (no providers configured)."""


class LLMAllProvidersFailedError(Exception):
    """Raised when every configured provider failed for a given request."""


@dataclass
class LLMResponse:
    provider: str
    model: str
    text: str


def _extract_json(text: str) -> Optional[Any]:
    """Best-effort extraction of a JSON value (object or array) from an LLM
    response, even if wrapped in markdown fences or stray prose."""
    text = text.strip()
    if not text:
        return None

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    fence_match = re.search(r"```(?:json)?\s*([\[{].*?[\]}])\s*```", text, re.DOTALL)
    if fence_match:
        try:
            return json.loads(fence_match.group(1))
        except json.JSONDecodeError:
            pass

    # Fall back to the first opening bracket/brace .. matching last closer.
    for open_ch, close_ch in (("{", "}"), ("[", "]")):
        start, end = text.find(open_ch), text.rfind(close_ch)
        if start != -1 and end != -1 and end > start:
            candidate = text[start : end + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                continue

    return None


class BaseLLMClient:
    name: str = "base"
    model: str = ""

    async def _raw_generate(self, system: str, user: str, *, max_tokens: int, temperature: float) -> str:
        raise NotImplementedError

    async def generate(self, system: str, user: str, *, max_tokens: int = 1500, temperature: float = 0.0) -> LLMResponse:
        text = await self._raw_generate(system, user, max_tokens=max_tokens, temperature=temperature)
        return LLMResponse(provider=self.name, model=self.model, text=text)


class AnthropicClient(BaseLLMClient):
    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str,
        max_retries: int = 3,
        base_url: str | None = None,
        request_timeout: float | None = None,
    ):
        from anthropic import AsyncAnthropic  # imported lazily so the package is optional

        kwargs: dict = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        if request_timeout:
            kwargs["timeout"] = request_timeout
        self._client = AsyncAnthropic(**kwargs)
        self.model = model
        self._max_retries = max_retries

    async def _raw_generate(self, system: str, user: str, *, max_tokens: int, temperature: float) -> str:
        @retry(
            reraise=True,
            stop=stop_after_attempt(self._max_retries),
            wait=wait_exponential_jitter(initial=1, max=20),
            retry=retry_if_exception(_is_retryable),
        )
        async def _call():
            resp = await self._client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                temperature=temperature,
                messages=[
                    {"role": "user", "content": user},
                    # Assistant-prefill: see module docstring. Forces the
                    # completion to start with "{" so it can't be prefaced
                    # with prose or wrapped in a markdown fence.
                    {"role": "assistant", "content": "{"},
                ],
            )
            continuation = "".join(block.text for block in resp.content if getattr(block, "type", None) == "text")
            return "{" + continuation

        return await _call()


class DeepSeekClient(BaseLLMClient):
    name = "deepseek"

    def __init__(
        self,
        api_key: str,
        model: str,
        max_retries: int = 3,
        base_url: str = "https://api.deepseek.com",
        request_timeout: float | None = None,
    ):
        from openai import AsyncOpenAI  # DeepSeek's API is OpenAI-compatible; imported lazily so it's optional

        kwargs: dict = {"api_key": api_key, "base_url": base_url}
        if request_timeout:
            kwargs["timeout"] = request_timeout
        self._client = AsyncOpenAI(**kwargs)
        self.model = model
        self._max_retries = max_retries

    async def _raw_generate(self, system: str, user: str, *, max_tokens: int, temperature: float) -> str:
        @retry(
            reraise=True,
            stop=stop_after_attempt(self._max_retries),
            wait=wait_exponential_jitter(initial=1, max=20),
            retry=retry_if_exception(_is_retryable),
        )
        async def _call():
            resp = await self._client.chat.completions.create(
                model=self.model,
                max_tokens=max_tokens,
                temperature=temperature,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            return resp.choices[0].message.content or ""

        return await _call()


class OpenAIClient(BaseLLMClient):
    name = "openai"

    def __init__(
        self,
        api_key: str,
        model: str,
        max_retries: int = 3,
        base_url: str | None = None,
        request_timeout: float | None = None,
    ):
        from openai import AsyncOpenAI  # imported lazily so the package is optional

        kwargs: dict = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        if request_timeout:
            kwargs["timeout"] = request_timeout
        self._client = AsyncOpenAI(**kwargs)
        self.model = model
        self._max_retries = max_retries

    async def _raw_generate(self, system: str, user: str, *, max_tokens: int, temperature: float) -> str:
        @retry(
            reraise=True,
            stop=stop_after_attempt(self._max_retries),
            wait=wait_exponential_jitter(initial=1, max=20),
            retry=retry_if_exception(_is_retryable),
        )
        async def _call():
            resp = await self._client.chat.completions.create(
                model=self.model,
                max_tokens=max_tokens,
                temperature=temperature,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            return resp.choices[0].message.content or ""

        return await _call()


class LLMRouter:
    """Holds every configured provider (in priority order) and drives the
    generate -> parse -> [fallback on failure] flow."""

    def __init__(self, clients: list[BaseLLMClient]):
        if not clients:
            raise ValueError("LLMRouter requires at least one configured LLM client.")
        self.clients = clients
        self.fallback_events = 0

    def has_multiple_providers(self) -> bool:
        return len(self.clients) > 1

    def client_names(self) -> list[str]:
        return [c.name for c in self.clients]

    def other_than(self, provider_name: Optional[str]) -> BaseLLMClient:
        """Return a client different from `provider_name`. Falls back to
        the same/only client if just one provider is configured."""
        others = [c for c in self.clients if c.name != provider_name]
        return others[0] if others else self.clients[0]

    async def generate_json(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 1500,
        temperature: float = 0.0,
        preferred_provider: Optional[str] = None,
    ) -> tuple[Any, LLMResponse]:
        """Try providers in order (preferred first if given) until one
        returns parseable JSON. Raises LLMAllProvidersFailedError only if
        every provider fails."""
        ordered = self.clients
        if preferred_provider:
            ordered = sorted(self.clients, key=lambda c: 0 if c.name == preferred_provider else 1)

        errors: list[str] = []
        for i, client in enumerate(ordered):
            try:
                resp = await client.generate(system, user, max_tokens=max_tokens, temperature=temperature)
            except Exception as exc:  # noqa: BLE001 - move on to fallback provider
                errors.append(f"{client.name}: {exc}")
                continue

            parsed = _extract_json(resp.text)
            if parsed is not None:
                if i > 0:
                    self.fallback_events += 1
                    logger.info("Fell back to provider '%s' after prior provider(s) failed.", client.name)
                return parsed, resp

            errors.append(f"{client.name}: response was not valid JSON")

        raise LLMAllProvidersFailedError("; ".join(errors) or "no providers configured")


def build_router(settings) -> LLMRouter:
    """Build an LLMRouter from a JudgeSettings instance, ordering clients so
    the configured primary provider is tried first, then every other
    configured provider as an automatic fallback."""
    clients: dict[str, BaseLLMClient] = {}

    if settings.enable_anthropic_provider and settings.anthropic_api_key:
        clients["anthropic"] = AnthropicClient(
            api_key=settings.anthropic_api_key,
            model=settings.anthropic_model,
            max_retries=settings.llm_max_retries,
            base_url=settings.anthropic_base_url,
            request_timeout=settings.llm_request_timeout_seconds,
        )
    if settings.enable_deepseek_provider and settings.deepseek_api_key:
        clients["deepseek"] = DeepSeekClient(
            api_key=settings.deepseek_api_key,
            model=settings.deepseek_model,
            max_retries=settings.llm_max_retries,
            base_url=settings.deepseek_base_url,
            request_timeout=settings.llm_request_timeout_seconds,
        )
    if settings.enable_openai_provider and settings.openai_api_key:
        clients["openai"] = OpenAIClient(
            api_key=settings.openai_api_key,
            model=settings.openai_model,
            max_retries=settings.llm_max_retries,
            base_url=settings.openai_base_url,
            request_timeout=settings.llm_request_timeout_seconds,
        )

    if not clients:
        raise LLMError(
            "No LLM provider configured for llm-judge. Set ANTHROPIC_API_KEY and/or "
            "DEEPSEEK_API_KEY in your .env file."
        )

    order = [settings.primary_provider] + [p for p in ("anthropic", "deepseek", "openai") if p != settings.primary_provider]
    ordered_clients = [clients[n] for n in order if n in clients]
    return LLMRouter(ordered_clients)
