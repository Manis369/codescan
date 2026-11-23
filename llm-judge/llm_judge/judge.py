"""Core LLM-as-judge logic: independently re-review each CodeScan finding.

Ported from CodeSentinel's ``agents/judge_agent.py``, adapted to CodeScan's
``scan_manifest.json`` finding shape and to always prefer the non-Claude
provider (see JudgeSettings.primary_provider) since /scan's own findings
are always Claude-produced -- judging with Claude again would not be
cross-vendor validation.
"""
from __future__ import annotations

import asyncio
import logging

from llm_judge.prompts import JUDGE_SYSTEM_PROMPT, JUDGE_USER_TEMPLATE
from llm_judge.providers import LLMAllProvidersFailedError, LLMRouter

logger = logging.getLogger("llm_judge.judge")

VALID_VERDICTS = {"CONFIRMED", "REJECTED", "NEEDS_REVIEW"}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}


async def judge_one(router: LLMRouter, finding: dict, *, max_tokens: int, temperature: float) -> dict:
    """Judge a single finding (a dict matching scan_manifest.schema.json's
    ``$defs.finding``). Returns a verdict dict; never raises -- an
    all-providers-failed error becomes a NEEDS_REVIEW verdict with a
    rationale explaining why, exactly like CodeSentinel's judge does."""
    user_prompt = JUDGE_USER_TEMPLATE.format(
        vuln_id=finding.get("id", "?"),
        title=finding.get("title", ""),
        cwe=finding.get("cwe") or "n/a",
        cwe_name=finding.get("cwe_name") or "n/a",
        severity=finding.get("severity") or "n/a",
        location=finding.get("location") or "n/a",
        entry_point=finding.get("entry_point") or "n/a",
        root_cause=finding.get("root_cause", ""),
        data_flow=finding.get("data_flow", ""),
        exploit_description=finding.get("exploit_description", ""),
        exploit_impact=finding.get("exploit_impact", ""),
        fix_strategy=finding.get("fix_strategy", ""),
        severity_rationale=finding.get("severity_rationale", ""),
    )

    try:
        # No preferred_provider override here: router.clients is already
        # ordered with JudgeSettings.primary_provider first (deepseek by
        # default -- see settings.py), so this naturally tries the
        # cross-vendor check first and falls back to Claude only if
        # DeepSeek isn't configured or fails.
        parsed, resp = await router.generate_json(
            JUDGE_SYSTEM_PROMPT,
            user_prompt,
            max_tokens=max_tokens,
            temperature=temperature,
        )
    except LLMAllProvidersFailedError as exc:
        logger.error("Judge failed for finding %s: %s", finding.get("id", "?"), exc)
        return {
            "vuln_id": finding.get("id", "?"),
            "verdict": "NEEDS_REVIEW",
            "rationale": "Automated judge could not be reached; flagged for manual review.",
            "adjusted_severity": finding.get("severity") or "Medium",
            "judge_provider": None,
        }

    verdict = str(parsed.get("verdict", "NEEDS_REVIEW")).upper()
    if verdict not in VALID_VERDICTS:
        verdict = "NEEDS_REVIEW"

    adjusted_sev = str(parsed.get("adjusted_severity", finding.get("severity") or "Medium"))
    if adjusted_sev not in VALID_SEVERITIES:
        adjusted_sev = finding.get("severity") or "Medium"

    return {
        "vuln_id": finding.get("id", "?"),
        "verdict": verdict,
        "rationale": str(parsed.get("rationale", ""))[:1000],
        "adjusted_severity": adjusted_sev,
        "judge_provider": resp.provider,
    }


async def judge_findings(
    router: LLMRouter,
    findings: list[dict],
    *,
    concurrency: int,
    max_tokens: int = 800,
    temperature: float = 0.0,
    results_out: list[dict] | None = None,
) -> list[dict]:
    """Judge every finding with bounded concurrency.

    ``results_out``, if given, is appended to as each finding finishes
    (rather than only being populated when the whole batch completes) and
    is also what's returned -- lets a caller that wraps this in
    ``asyncio.wait_for(...)`` (see run.py's overall_timeout_seconds) still
    see whichever verdicts were produced before a timeout, instead of
    losing all of them when the coroutine is cancelled mid-flight.
    """
    if not findings:
        return []

    semaphore = asyncio.Semaphore(max(1, concurrency))
    verdicts: list[dict] = results_out if results_out is not None else []
    lock = asyncio.Lock()

    async def worker(finding: dict) -> None:
        async with semaphore:
            result = await judge_one(router, finding, max_tokens=max_tokens, temperature=temperature)
        async with lock:
            verdicts.append(result)

    await asyncio.gather(*(worker(f) for f in findings))

    confirmed = sum(1 for v in verdicts if v["verdict"] == "CONFIRMED")
    rejected = sum(1 for v in verdicts if v["verdict"] == "REJECTED")
    review = sum(1 for v in verdicts if v["verdict"] == "NEEDS_REVIEW")
    logger.info("Judge pass complete: %d confirmed, %d rejected, %d needs review", confirmed, rejected, review)

    return verdicts
