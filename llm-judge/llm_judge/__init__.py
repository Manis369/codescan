"""llm-judge: independent, multi-vendor LLM-as-judge validation for CodeScan
findings (see ../docs/ARCHITECTURE.md §3).

Reads a scan's ``scan_manifest.json`` (written by codescan-agent) and
re-reviews each finding with a second model call, optionally on a different
vendor than the one that produced the finding, before writing its verdicts
to a separate ``llm_judge_verdicts.json`` file in the same results
directory. Modeled on CodeSentinel's judge_agent.py / llm_providers.py, with
one lesson learned there applied from day one instead of discovered later:
Claude's plain-text completion isn't guaranteed valid JSON on its own the
way OpenAI/DeepSeek's ``response_format={"type": "json_object"}`` is, so
this router forces every Claude call to start with ``{`` (assistant-prefill)
rather than relying on prompt instructions alone.
"""

__version__ = "0.1.0"
