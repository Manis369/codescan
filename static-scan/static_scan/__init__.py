"""static-scan: deterministic static-analysis pre-scan for CodeScan.

See ../docs/ARCHITECTURE.md §2 for design rationale. This package is
intentionally independent of ``codescan-agent`` and ``harness`` -- it can be
installed and run on its own (``python -m static_scan.run --repo-path .``),
and is wired into ``codescan-agent`` as an optional pre-scan stage gated by
``CODESCAN_STATIC_ANALYSIS_ENABLED`` (see agent/config.py and agent/runner.py).
"""

__version__ = "0.2.0"
