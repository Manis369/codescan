"""CLI entry point for llm-judge (see ../docs/ARCHITECTURE.md §3).

Reads a /scan results directory's scan_manifest.json, independently
re-reviews every finding in it with a (by default cross-vendor) LLM call,
and writes the verdicts to <results_dir>/llm_judge_verdicts.json --
schema-validated, and always a separate file from scan_manifest.json.

Usage:
    python -m llm_judge.run --results-dir /path/to/repo_CODESCAN_RESULTS_.../
    python -m llm_judge.run --results-dir <dir> --out verdicts.json
    python -m llm_judge.run --results-dir <dir> --skip-validation   # debugging only

Exit codes: 0 success (including "no findings to judge"), 2 usage error
(missing/unreadable scan_manifest.json), 3 schema validation failure
(indicates a bug in this tool), 4 no LLM provider configured.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any

from llm_judge.judge import judge_findings
from llm_judge.providers import LLMError, build_router
from llm_judge.settings import load_settings

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "llm_judge_verdicts.schema.json")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_manifest(results_dir: str) -> dict[str, Any]:
    manifest_path = os.path.join(results_dir, "scan_manifest.json")
    with open(manifest_path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate_output(payload: dict[str, Any], schema_path: str = SCHEMA_PATH) -> None:
    import jsonschema

    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)
    jsonschema.validate(instance=payload, schema=schema)


async def run_judge_pass(results_dir: str, settings=None) -> dict[str, Any]:
    """Runs the full judge pass and returns a dict matching
    llm_judge_verdicts.schema.json. Does not validate or write -- callers
    that want that (the CLI below, or codescan-agent's post-scan
    integration) do it themselves."""
    settings = settings or load_settings()
    manifest = _load_manifest(results_dir)
    findings = manifest.get("findings", [])

    router = build_router(settings)

    partial: list[dict] = []
    try:
        verdicts = await asyncio.wait_for(
            judge_findings(
                router,
                findings,
                concurrency=settings.concurrency,
                max_tokens=settings.llm_max_tokens,
                temperature=settings.llm_temperature,
                results_out=partial,
            ),
            timeout=settings.overall_timeout_seconds,
        )
    except asyncio.TimeoutError:
        judged_ids = {v["vuln_id"] for v in partial}
        for f in findings:
            if f.get("id") not in judged_ids:
                partial.append(
                    {
                        "vuln_id": f.get("id", "?"),
                        "verdict": "NEEDS_REVIEW",
                        "rationale": (
                            "Judge pass exceeded JUDGE_OVERALL_TIMEOUT_SECONDS "
                            f"({settings.overall_timeout_seconds}s) before reaching this finding."
                        ),
                        "adjusted_severity": f.get("severity") or "Medium",
                        "judge_provider": None,
                    }
                )
        verdicts = partial

    return {
        "schema_version": "1",
        "scan_id": manifest.get("scan_id", ""),
        "judged_at": _utc_now_iso(),
        "providers_used": router.client_names(),
        "verdicts": verdicts,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--results-dir", "-d", required=True, help="Path to a /scan *_CODESCAN_RESULTS_* directory.")
    parser.add_argument("--out", default=None, help="Output path (default: <results-dir>/llm_judge_verdicts.json).")
    parser.add_argument("--skip-validation", action="store_true", help="Skip schema validation before writing (debugging only).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    manifest_path = os.path.join(args.results_dir, "scan_manifest.json")
    if not os.path.isfile(manifest_path):
        print(f"error: no scan_manifest.json found at {manifest_path!r}", file=sys.stderr)
        return 2

    settings = load_settings()
    for problem in settings.validate():
        print(f"warning: {problem}", file=sys.stderr)
    if not settings.configured_providers():
        print("error: no LLM provider configured for llm-judge (see --help / README.md)", file=sys.stderr)
        return 4

    try:
        payload = asyncio.run(run_judge_pass(args.results_dir, settings))
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4

    if not args.skip_validation:
        try:
            validate_output(payload)
        except Exception as exc:  # noqa: BLE001
            print(f"error: llm-judge produced output that fails schema validation: {exc}", file=sys.stderr)
            return 3

    out_path = args.out or os.path.join(args.results_dir, "llm_judge_verdicts.json")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")

    confirmed = sum(1 for v in payload["verdicts"] if v["verdict"] == "CONFIRMED")
    rejected = sum(1 for v in payload["verdicts"] if v["verdict"] == "REJECTED")
    review = sum(1 for v in payload["verdicts"] if v["verdict"] == "NEEDS_REVIEW")
    print(
        f"llm-judge: {confirmed} confirmed, {rejected} rejected, {review} needs review "
        f"(providers: {', '.join(payload['providers_used'])}) -> {out_path}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
