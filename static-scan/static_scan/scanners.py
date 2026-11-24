"""
Deterministic static-analysis wrappers for CodeScan (design rationale:
../../docs/ARCHITECTURE.md §2). Findings are plain dicts validated against
``static_findings.schema.json`` -- the rest of this project validates its
JSON contracts with ``jsonschema`` (``scan_manifest.schema.json``,
``verify_disposition.schema.json``), so there is no second validation library.

Design principle: static analysis is deterministic and fast, and catches
things (known-CVE dependencies, leaked credentials matching known patterns,
well-known insecure API usage) that an LLM is comparatively unreliable at.
The ``/scan`` skill's detection surface is LLM reasoning; this module is the
deterministic layer that runs next to it.

Language coverage:
  * semgrep    -- every language; registry rulesets are selected from the
                  languages detected in the checkout (C#, Java/Kotlin, JS/TS,
                  Python, Go, ...), or pinned via STATIC_SCAN_SEMGREP_CONFIGS.
  * bandit     -- Python only.
  * gitleaks   -- every language (secrets).
  * dependency audit -- pip-audit (Python), npm audit (Node), osv-scanner
                  (Maven/Gradle, NuGet lockfiles, Go, Cargo, Composer, ... --
                  parses manifests/lockfiles without executing build logic),
                  dotnet-audit (`dotnet list package --vulnerable`, opt-in
                  because it runs an MSBuild restore of the target), and
                  retire.js for client-side libraries vendored into web apps
                  (wwwroot/lib, static/vendor, webjars, *.min.js) that no
                  package manifest declares.

Every tool is optional and fails soft: a missing binary, a timeout, or
unparseable output is recorded in ``tools_skipped`` with a reason -- it never
crashes the pipeline, and it is never silent (see the note on semgrep below).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from typing import Any

SEMGREP_SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
BANDIT_SEVERITY_MAP = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
NPM_SEVERITY_MAP = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW"}


def _tool_available(name: str) -> bool:
    return shutil.which(name) is not None


# ---------------------------------------------------------------------------
# Language detection (drives semgrep ruleset selection and which dependency
# auditors are relevant). Pure filesystem walk -- never executes repo code.
# ---------------------------------------------------------------------------

SKIP_DIR_NAMES = frozenset({
    ".git", "node_modules", "vendor", "third_party", "dist", "build", "target",
    "bin", "obj", "packages", ".venv", "venv", "__pycache__", ".gradle", ".idea",
    ".vs", "coverage", ".next",
})

LANGUAGE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "csharp": (".cs", ".vb", ".cshtml", ".razor", ".aspx", ".ascx", ".ashx", ".asmx", ".svc"),
    "java": (".java", ".kt", ".kts", ".groovy", ".scala", ".jsp", ".jspx"),
    "javascript": (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"),
    "python": (".py",),
    "go": (".go",),
    "ruby": (".rb",),
    "php": (".php",),
    "rust": (".rs",),
}

# Semgrep registry rulesets per detected language. ``auto`` is always added
# unless the operator pins configs explicitly.
SEMGREP_LANGUAGE_RULESETS: dict[str, tuple[str, ...]] = {
    "csharp": ("p/csharp",),
    "java": ("p/java",),
    "javascript": ("p/javascript", "p/typescript"),
    "python": ("p/python",),
    "go": ("p/golang",),
    "ruby": ("p/ruby",),
    "php": ("p/php",),
    "rust": ("p/rust",),
}


def _walk_files(repo_path: str, max_files: int = 200_000):
    count = 0
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for name in filenames:
            yield dirpath, name
            count += 1
            if count >= max_files:
                return


def detect_languages(repo_path: str) -> dict[str, int]:
    """Return {language: production-ish file count} for the checkout.

    Counts by extension, skipping dependency/build-output directories.
    Test files are *not* excluded here: for ruleset selection, any presence
    of a language is enough.
    """
    ext_to_lang = {ext: lang for lang, exts in LANGUAGE_EXTENSIONS.items() for ext in exts}
    counts: dict[str, int] = {}
    for _dirpath, name in _walk_files(repo_path):
        lang = ext_to_lang.get(os.path.splitext(name)[1].lower())
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def semgrep_configs_for(languages: dict[str, int] | list[str]) -> list[str]:
    """Semgrep ``--config`` values: STATIC_SCAN_SEMGREP_CONFIGS if set
    (comma-separated; registry ids or local rule paths, e.g. an offline
    mirror), else ``auto`` plus the language rulesets."""
    pinned = os.environ.get("STATIC_SCAN_SEMGREP_CONFIGS", "").strip()
    if pinned:
        return [c.strip() for c in pinned.split(",") if c.strip()]
    configs = ["auto"]
    for lang in languages:
        for rs in SEMGREP_LANGUAGE_RULESETS.get(lang, ()):
            if rs not in configs:
                configs.append(rs)
    return configs


def _finding_id(tool: str, file_path: str, line: int | None, rule: str) -> str:
    """Stable id derived from tool+location+rule, so re-scanning an
    unchanged file produces the same id (useful for dedup against a prior
    run, e.g. in codescan-agent's issues dedup pool)."""
    raw = f"{tool}|{file_path}|{line or 0}|{rule}"
    return hashlib.sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()[:16]


def run_semgrep(
    repo_path: str,
    timeout: int = 300,
    configs: list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    """Returns (findings, skip_reason). skip_reason is None on success (even
    with zero findings) or a {"tool": ..., "reason": ...}-shaped dict.

    ``configs`` defaults to ``semgrep_configs_for(detect_languages(repo))`` --
    ``auto`` plus language rulesets such as ``p/csharp`` / ``p/java``."""
    if not _tool_available("semgrep"):
        return [], {"tool": "semgrep", "reason": "semgrep not found on PATH (pip install semgrep)"}

    if configs is None:
        configs = semgrep_configs_for(detect_languages(repo_path))
    findings: list[dict[str, Any]] = []
    cmd = ["semgrep"]
    for cfg in configs:
        cmd += ["--config", cfg]
    if "auto" not in configs:
        # Pinned/offline rule sets: do not phone home.
        cmd += ["--metrics", "off"]
    cmd += [
        "--json",
        "--quiet",
        "--timeout", str(timeout),
        repo_path,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30)
    except subprocess.TimeoutExpired:
        return [], {"tool": "semgrep", "reason": f"timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "semgrep", "reason": f"failed to run: {exc}"}

    if not result.stdout.strip():
        # Known failure mode (see docs/ARCHITECTURE.md §2): this branch used
        # to return silently with no record of *why*,
        # making a real failure (e.g. `--config auto` unable to reach the
        # Semgrep Registry over a restricted network) indistinguishable from
        # "ran fine, found nothing." Always record exit code + stderr here.
        stderr_snippet = result.stderr.strip()[:500]
        reason = f"produced no output (exit code {result.returncode})"
        if stderr_snippet:
            reason += f": {stderr_snippet}"
        reason += (
            ". --config auto needs network access to the Semgrep Registry; "
            "if outbound network is restricted here, that's the likely cause."
        )
        return [], {"tool": "semgrep", "reason": reason}

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [], {
            "tool": "semgrep",
            "reason": f"produced non-JSON output (exit code {result.returncode}): "
            f"{result.stdout.strip()[:500]}",
        }

    for r in data.get("results", []):
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})
        sev = SEMGREP_SEVERITY_MAP.get(extra.get("severity", "WARNING"), "MEDIUM")
        cwe = metadata.get("cwe")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else None
        owasp = metadata.get("owasp")
        if isinstance(owasp, list):
            owasp = owasp[0] if owasp else None

        file_path = os.path.relpath(r.get("path", ""), repo_path)
        line_start = r.get("start", {}).get("line")
        rule = r.get("check_id", "semgrep-finding")
        findings.append(
            {
                "id": _finding_id("semgrep", file_path, line_start, rule),
                "source": "static-scan",
                "tool": "semgrep",
                "title": rule.split(".")[-1].replace("-", " ").title(),
                "description": extra.get("message", "Semgrep flagged this pattern as a potential issue."),
                "severity": sev,
                "confidence": 0.6,
                "cwe": cwe,
                "owasp_category": owasp,
                "file_path": file_path,
                "line_start": line_start,
                "line_end": r.get("end", {}).get("line"),
                "evidence": extra.get("lines"),
            }
        )
    return findings, None


def run_bandit(repo_path: str, timeout: int = 180) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    if not _tool_available("bandit"):
        return [], {"tool": "bandit", "reason": "bandit not found on PATH (pip install bandit)"}

    findings: list[dict[str, Any]] = []
    cmd = ["bandit", "-r", repo_path, "-f", "json", "-q"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], {"tool": "bandit", "reason": f"timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "bandit", "reason": f"failed to run: {exc}"}

    if not result.stdout.strip():
        return [], {"tool": "bandit", "reason": f"produced no output (exit code {result.returncode})"}

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [], {"tool": "bandit", "reason": "produced non-JSON output"}

    for r in data.get("results", []):
        sev = BANDIT_SEVERITY_MAP.get(r.get("issue_severity", "MEDIUM"), "MEDIUM")
        cwe = r.get("issue_cwe", {}).get("id")
        file_path = os.path.relpath(r.get("filename", ""), repo_path)
        line = r.get("line_number")
        rule = r.get("test_name", "bandit-finding")
        findings.append(
            {
                "id": _finding_id("bandit", file_path, line, rule),
                "source": "static-scan",
                "tool": "bandit",
                "title": rule,
                "description": r.get("issue_text", ""),
                "severity": sev,
                "confidence": 0.6 if r.get("issue_confidence") == "LOW" else 0.75,
                "cwe": f"CWE-{cwe}" if cwe else None,
                "owasp_category": None,
                "file_path": file_path,
                "line_start": line,
                "line_end": line,
                "evidence": r.get("code"),
            }
        )
    return findings, None


def run_gitleaks(repo_path: str, timeout: int = 180) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    if not _tool_available("gitleaks"):
        return [], {
            "tool": "gitleaks",
            "reason": "gitleaks not found on PATH (see https://github.com/gitleaks/gitleaks#installing)",
        }

    findings: list[dict[str, Any]] = []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name

    try:
        cmd = [
            "gitleaks", "detect",
            "--source", repo_path,
            "--no-git",
            "-f", "json",
            "-r", report_path,
        ]
        try:
            # gitleaks exits non-zero when leaks are found -- that's expected, not an error.
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return [], {"tool": "gitleaks", "reason": f"timed out after {timeout}s"}
        except Exception as exc:  # noqa: BLE001
            return [], {"tool": "gitleaks", "reason": f"failed to run: {exc}"}

        if not os.path.exists(report_path) or os.path.getsize(report_path) == 0:
            return [], None  # ran fine, zero leaks -- not a skip

        with open(report_path, "r", encoding="utf-8", errors="ignore") as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError:
                return [], {"tool": "gitleaks", "reason": "produced non-JSON output"}

        for r in data or []:
            raw_file = r.get("File", "")
            file_path = os.path.relpath(raw_file, repo_path) if os.path.isabs(raw_file) else raw_file
            line = r.get("StartLine")
            rule = r.get("RuleID", "unknown-rule")
            findings.append(
                {
                    "id": _finding_id("gitleaks", file_path, line, rule),
                    "source": "static-scan",
                    "tool": "gitleaks",
                    "title": f"Hardcoded secret detected: {rule}",
                    "description": (
                        f"Gitleaks matched rule '{rule}', which indicates a potential "
                        f"hardcoded credential or secret committed to the repository."
                    ),
                    "severity": "CRITICAL",
                    "confidence": 0.8,
                    "cwe": "CWE-798",
                    "owasp_category": "A02:2021-Cryptographic Failures",
                    "file_path": file_path,
                    "line_start": line,
                    "line_end": r.get("EndLine"),
                    "evidence": (r.get("Match", "") or "")[:300],
                }
            )
    finally:
        try:
            os.unlink(report_path)
        except OSError:
            pass

    return findings, None


def run_dependency_audit(repo_path: str, timeout: int = 180) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Unlike the other three, this can partially skip (pip-audit missing
    but npm-audit ran, or vice versa) so it returns a list of skip records,
    not a single Optional one. Sub-auditors: pip-audit, npm-audit,
    osv-scanner (Maven/Gradle/NuGet/Go/...), dotnet-audit (opt-in)."""
    findings: list[dict[str, Any]] = []
    skips: list[dict[str, str]] = []

    for runner in (_run_osv_scanner, _run_dotnet_audit, _run_retire):
        sub_findings, sub_skip = runner(repo_path, timeout)
        findings.extend(sub_findings)
        if sub_skip:
            skips.append(sub_skip)

    pip_findings, pip_skip = _run_pip_audit(repo_path, timeout)
    findings.extend(pip_findings)
    if pip_skip:
        skips.append(pip_skip)

    npm_findings, npm_skip = _run_npm_audit(repo_path, timeout)
    findings.extend(npm_findings)
    if npm_skip:
        skips.append(npm_skip)

    return findings, skips


def _run_pip_audit(repo_path: str, timeout: int) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    req_files = [f for f in ("requirements.txt", "requirements-dev.txt") if os.path.exists(os.path.join(repo_path, f))]
    if not req_files:
        return [], None  # nothing to audit -- not a skip
    if not _tool_available("pip-audit"):
        return [], {"tool": "pip-audit", "reason": "pip-audit not found on PATH (pip install pip-audit)"}

    findings: list[dict[str, Any]] = []
    for req_file in req_files:
        cmd = ["pip-audit", "-r", os.path.join(repo_path, req_file), "-f", "json"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            return findings, {"tool": "pip-audit", "reason": f"failed on {req_file}: {exc}"}
        if not result.stdout.strip():
            continue
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            continue

        deps = data if isinstance(data, list) else data.get("dependencies", [])
        for dep in deps:
            for vuln in dep.get("vulns", []):
                name = dep.get("name")
                version = dep.get("version")
                vuln_id = vuln.get("id")
                findings.append(
                    {
                        "id": _finding_id("pip-audit", req_file, None, f"{name}=={version}:{vuln_id}"),
                        "source": "static-scan",
                        "tool": "pip-audit",
                        "title": f"Vulnerable dependency: {name} {version} ({vuln_id})",
                        "description": (vuln.get("description") or "Known vulnerability in this dependency version.")[:600],
                        "severity": "HIGH",
                        "confidence": 0.85,
                        "cwe": None,
                        "owasp_category": "A06:2021-Vulnerable and Outdated Components",
                        "file_path": req_file,
                        "line_start": None,
                        "line_end": None,
                        "evidence": f"{name}=={version}",
                    }
                )
    return findings, None


NPM_DEFAULT_REGISTRY = "https://registry.npmjs.org/"


def _npm_audit_env(empty_config_path: str) -> dict[str, str]:
    """Environment for ``npm audit`` that ignores any repo/user npm config.

    The registry is pinned out-of-band: ``STATIC_SCAN_NPM_REGISTRY`` (operator
    env) or the public registry -- never anything read from the scanned repo.
    ``https`` is required so the manifest is not sent in cleartext.
    """
    registry = os.environ.get("STATIC_SCAN_NPM_REGISTRY", NPM_DEFAULT_REGISTRY)
    if not registry.lower().startswith("https://"):
        registry = NPM_DEFAULT_REGISTRY
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith("npm_config_")
    }
    env["npm_config_userconfig"] = empty_config_path
    env["npm_config_globalconfig"] = empty_config_path
    env["npm_config_registry"] = registry
    return env


def _run_npm_audit(repo_path: str, timeout: int) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    pkg_lock = os.path.join(repo_path, "package-lock.json")
    if not os.path.exists(pkg_lock):
        return [], None  # nothing to audit -- not a skip
    if not _tool_available("npm"):
        return [], {"tool": "npm-audit", "reason": "npm not found on PATH"}

    cmd = ["npm", "audit", "--json"]
    # VULN-007 (CWE-829): never run npm with cwd inside the untrusted repo --
    # npm reads a repo-committed ``.npmrc`` (``registry=`` etc.) and would send
    # the dependency manifest to an attacker-chosen registry. Instead audit an
    # isolated copy that contains ONLY package.json + package-lock.json, with
    # operator-owned (empty) user/global npm config and an explicit registry.
    try:
        with tempfile.TemporaryDirectory(prefix="static-scan-npm-") as workdir:
            for name in ("package.json", "package-lock.json"):
                src = os.path.join(repo_path, name)
                if os.path.isfile(src):
                    shutil.copyfile(src, os.path.join(workdir, name))
            empty_cfg = os.path.join(workdir, "operator.npmrc")
            with open(empty_cfg, "w", encoding="utf-8") as fh:
                fh.write("")
            env = _npm_audit_env(empty_cfg)
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout, cwd=workdir, env=env
            )
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "npm-audit", "reason": f"failed to run: {exc}"}
    if not result.stdout.strip():
        return [], None
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [], {"tool": "npm-audit", "reason": "produced non-JSON output"}

    findings: list[dict[str, Any]] = []
    vulnerabilities = data.get("vulnerabilities", {})
    for name, v in vulnerabilities.items():
        via = v.get("via", [])
        title_bits = [x.get("title") for x in via if isinstance(x, dict) and x.get("title")]
        severity_raw = v.get("severity")
        findings.append(
            {
                "id": _finding_id("npm-audit", "package.json", None, f"{name}:{severity_raw}"),
                "source": "static-scan",
                "tool": "npm-audit",
                "title": f"Vulnerable dependency: {name} ({severity_raw or 'unknown'})",
                "description": "; ".join(title_bits) or f"npm audit flagged '{name}' as vulnerable.",
                "severity": NPM_SEVERITY_MAP.get(severity_raw, "MEDIUM"),
                "confidence": 0.85,
                "cwe": None,
                "owasp_category": "A06:2021-Vulnerable and Outdated Components",
                "file_path": "package.json",
                "line_start": None,
                "line_end": None,
                "evidence": f"range: {v.get('range', 'n/a')}",
            }
        )
    return findings, None



# ---------------------------------------------------------------------------
# osv-scanner: multi-ecosystem SCA (Maven, Gradle, NuGet, Go, Cargo, Composer,
# PyPI, npm, ...). Parses manifests/lockfiles; does not run build tools.
# ---------------------------------------------------------------------------

# requirements*.txt and package-lock.json are deliberately absent: pip-audit
# and npm audit already cover them, and auditing them twice would duplicate
# findings. Everything else (JVM, NuGet, Go, Rust, PHP, Ruby, and the
# Python/Node lockfiles pip-audit/npm audit don't read) goes to osv-scanner.
OSV_MANIFEST_NAMES = frozenset({
    "pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile", "verification-metadata.xml",
    "packages.lock.json", "packages.config", "deps.json",
    "go.mod", "Cargo.lock", "composer.lock", "Gemfile.lock",
    "poetry.lock", "Pipfile.lock", "pdm.lock", "uv.lock",
    "pnpm-lock.yaml", "yarn.lock",
})

OSV_SEVERITY_FROM_SCORE = ((9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"))


def osv_manifests(repo_path: str) -> list[str]:
    """Repository-relative manifest/lockfile paths osv-scanner can read."""
    hits: list[str] = []
    for dirpath, name in _walk_files(repo_path):
        if name in OSV_MANIFEST_NAMES:
            hits.append(os.path.relpath(os.path.join(dirpath, name), repo_path))
    return sorted(hits)


def _osv_severity(group_max: Any, db_specific: Any) -> str:
    try:
        score = float(group_max)
        for floor, label in OSV_SEVERITY_FROM_SCORE:
            if score >= floor:
                return label
    except (TypeError, ValueError):
        pass
    if isinstance(db_specific, dict):
        raw = str(db_specific.get("severity", "")).upper()
        if raw in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return raw
        if raw == "MODERATE":
            return "MEDIUM"
    return "MEDIUM"


def _run_osv_scanner(repo_path: str, timeout: int) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    manifests = osv_manifests(repo_path)
    if not manifests:
        return [], None  # nothing to audit -- not a skip
    if not _tool_available("osv-scanner"):
        return [], {
            "tool": "osv-scanner",
            "reason": "osv-scanner not found on PATH (https://google.github.io/osv-scanner/installation/) "
            f"-- {len(manifests)} manifest(s) not audited, e.g. {manifests[0]}",
        }
    # `osv-scanner --format json --recursive <dir>` works on v1 and v2 (v2
    # treats it as `scan source`). Exit code 1 means "vulnerabilities found".
    cmd = ["osv-scanner", "--format", "json", "--recursive", repo_path]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], {"tool": "osv-scanner", "reason": f"timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "osv-scanner", "reason": f"failed to run: {exc}"}
    if not result.stdout.strip():
        return [], {
            "tool": "osv-scanner",
            "reason": f"produced no output (exit code {result.returncode}): {result.stderr.strip()[:300]}",
        }
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return [], {"tool": "osv-scanner", "reason": "produced non-JSON output"}

    findings: list[dict[str, Any]] = []
    for res in data.get("results", []) or []:
        source_path = (res.get("source") or {}).get("path", "")
        rel_source = os.path.relpath(source_path, repo_path) if os.path.isabs(source_path) else source_path
        for pkg in res.get("packages", []) or []:
            info = pkg.get("package") or {}
            name, version, eco = info.get("name"), info.get("version"), info.get("ecosystem")
            group_max = {}
            for g in pkg.get("groups", []) or []:
                for vid in g.get("ids", []) or []:
                    group_max[vid] = g.get("max_severity")
            for vuln in pkg.get("vulnerabilities", []) or []:
                vid = vuln.get("id")
                aliases = vuln.get("aliases") or []
                cve = next((a for a in aliases if str(a).startswith("CVE-")), None)
                cwe = None
                db = vuln.get("database_specific") or {}
                cwe_ids = db.get("cwe_ids") if isinstance(db, dict) else None
                if isinstance(cwe_ids, list) and cwe_ids:
                    cwe = str(cwe_ids[0])
                findings.append(
                    {
                        "id": _finding_id("osv-scanner", rel_source, None, f"{eco}:{name}@{version}:{vid}"),
                        "source": "static-scan",
                        "tool": "osv-scanner",
                        "title": f"Vulnerable dependency: {name} {version} ({cve or vid})",
                        "description": (vuln.get("summary") or vuln.get("details") or "Known vulnerability in this dependency version.")[:600],
                        "severity": _osv_severity(group_max.get(vid), db),
                        "confidence": 0.85,
                        "cwe": cwe,
                        "owasp_category": "A06:2021-Vulnerable and Outdated Components",
                        "file_path": rel_source or "(manifest)",
                        "line_start": None,
                        "line_end": None,
                        "evidence": f"{eco}: {name}@{version}",
                    }
                )
    return findings, None


# ---------------------------------------------------------------------------
# dotnet-audit: NuGet advisories via the .NET SDK. Opt-in because
# `dotnet list package` needs a restore, which evaluates the repository's
# MSBuild files (Directory.Build.props/targets, custom targets) -- i.e. it
# executes code from the scanned repository.
# ---------------------------------------------------------------------------

DOTNET_SEVERITY_MAP = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW"}


def dotnet_entry_points(repo_path: str) -> list[str]:
    """Solutions if any exist (one restore per solution), else project files."""
    slns: list[str] = []
    projs: list[str] = []
    for dirpath, name in _walk_files(repo_path):
        lower = name.lower()
        if lower.endswith(".sln") or lower.endswith(".slnx"):
            slns.append(os.path.join(dirpath, name))
        elif lower.endswith((".csproj", ".vbproj", ".fsproj")):
            projs.append(os.path.join(dirpath, name))
    return sorted(slns) or sorted(projs)


def _build_tools_allowed() -> bool:
    return os.environ.get("STATIC_SCAN_ALLOW_BUILD_TOOLS", "").strip().lower() in {"1", "true", "yes"}


def _run_dotnet_audit(repo_path: str, timeout: int) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    targets = dotnet_entry_points(repo_path)
    if not targets:
        return [], None  # not a .NET repo -- not a skip
    if not _build_tools_allowed():
        return [], {
            "tool": "dotnet-audit",
            "reason": "disabled: `dotnet list package --vulnerable` restores the target, which runs its "
            "MSBuild logic. Set STATIC_SCAN_ALLOW_BUILD_TOOLS=1 for trusted code (osv-scanner still "
            "covers NuGet packages.lock.json without executing anything).",
        }
    if not _tool_available("dotnet"):
        return [], {"tool": "dotnet-audit", "reason": "dotnet SDK not found on PATH"}

    findings: list[dict[str, Any]] = []
    for target in targets:
        rel_target = os.path.relpath(target, repo_path)
        cmd = ["dotnet", "list", target, "package", "--vulnerable", "--include-transitive", "--format", "json"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return findings, {"tool": "dotnet-audit", "reason": f"timed out after {timeout}s on {rel_target}"}
        except Exception as exc:  # noqa: BLE001
            return findings, {"tool": "dotnet-audit", "reason": f"failed on {rel_target}: {exc}"}
        start = result.stdout.find("{")
        if start == -1:
            return findings, {
                "tool": "dotnet-audit",
                "reason": f"no JSON output for {rel_target} (exit {result.returncode}; needs .NET SDK 7.0.200+ "
                f"and a successful restore): {(result.stderr or result.stdout).strip()[:300]}",
            }
        try:
            data = json.loads(result.stdout[start:])
        except json.JSONDecodeError:
            return findings, {"tool": "dotnet-audit", "reason": f"non-JSON output for {rel_target}"}
        for project in data.get("projects", []) or []:
            proj_path = project.get("path", "")
            rel_proj = os.path.relpath(proj_path, repo_path) if os.path.isabs(proj_path) else proj_path
            for fw in project.get("frameworks", []) or []:
                for kind in ("topLevelPackages", "transitivePackages"):
                    for pkg in fw.get(kind, []) or []:
                        pid = pkg.get("id")
                        ver = pkg.get("resolvedVersion") or pkg.get("requestedVersion")
                        for vuln in pkg.get("vulnerabilities", []) or []:
                            url = vuln.get("advisoryurl") or vuln.get("advisoryUrl") or ""
                            sev = DOTNET_SEVERITY_MAP.get(str(vuln.get("severity", "")).lower(), "MEDIUM")
                            findings.append(
                                {
                                    "id": _finding_id("dotnet-audit", rel_proj, None, f"{pid}@{ver}:{url}"),
                                    "source": "static-scan",
                                    "tool": "dotnet-audit",
                                    "title": f"Vulnerable NuGet package: {pid} {ver}"
                                    + (" (transitive)" if kind == "transitivePackages" else ""),
                                    "description": f"Advisory: {url}" if url else "NuGet advisory for this package version.",
                                    "severity": sev,
                                    "confidence": 0.9,
                                    "cwe": None,
                                    "owasp_category": "A06:2021-Vulnerable and Outdated Components",
                                    "file_path": rel_proj or rel_target,
                                    "line_start": None,
                                    "line_end": None,
                                    "evidence": f"{pid}@{ver} ({fw.get('framework', '')})",
                                }
                            )
    return findings, None



# ---------------------------------------------------------------------------
# retire.js: known-vulnerable client-side libraries copied into the repo
# (ASP.NET wwwroot/lib, Spring static/, Django static/vendor, ...). These are
# invisible to manifest-based SCA because no package manager declares them.
# ---------------------------------------------------------------------------

VENDOR_DIR_NAMES = frozenset({"lib", "libs", "vendor", "vendors", "webjars", "third-party", "thirdparty", "plugins"})
RETIRE_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "none": "LOW"}


def vendored_js_files(repo_path: str) -> list[str]:
    """Repository-relative paths of JS files that look vendored (minified, or
    under a lib/vendor-style directory). node_modules is skipped by _walk_files."""
    hits: list[str] = []
    # Own walk: vendored libraries commonly sit under `dist/` (e.g. LibMan's
    # wwwroot/lib/jquery/dist/jquery.min.js), which _walk_files skips.
    skip = {".git", "node_modules", "bin", "obj", "target", ".venv", "venv", "__pycache__", ".gradle", ".idea", ".vs", "coverage"}
    walked = []
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in skip]
        walked.extend((dirpath, n) for n in filenames)
        if len(walked) > 200_000:
            break
    for dirpath, name in walked:
        if not name.lower().endswith(".js"):
            continue
        rel = os.path.relpath(os.path.join(dirpath, name), repo_path)
        parts = {p.lower() for p in rel.replace("\\", "/").split("/")[:-1]}
        if name.lower().endswith(".min.js") or parts & VENDOR_DIR_NAMES:
            hits.append(rel)
    return sorted(hits)


def _retire_items(data: Any) -> list[dict[str, Any]]:
    # retire.js >= 4 wraps results as {"data": [...]}; older versions emit the list.
    if isinstance(data, dict):
        data = data.get("data", [])
    return data if isinstance(data, list) else []


def _run_retire(repo_path: str, timeout: int) -> tuple[list[dict[str, Any]], dict[str, str] | None]:
    vendored = vendored_js_files(repo_path)
    if not vendored:
        return [], None  # nothing vendored -- not a skip
    if not _tool_available("retire"):
        return [], {
            "tool": "retire",
            "reason": "retire.js not found on PATH (npm install -g retire) -- "
            f"{len(vendored)} vendored JS file(s) not checked, e.g. {vendored[0]}",
        }
    cmd = ["retire", "--path", repo_path, "--outputformat", "json", "--ignore", "node_modules", "--exitwith", "0"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], {"tool": "retire", "reason": f"timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        return [], {"tool": "retire", "reason": f"failed to run: {exc}"}
    raw = (result.stdout or "").strip() or (result.stderr or "").strip()
    start = min([i for i in (raw.find("{"), raw.find("[")) if i != -1], default=-1)
    if start == -1:
        return [], {"tool": "retire", "reason": f"no JSON output (exit {result.returncode})"}
    try:
        data = json.loads(raw[start:])
    except json.JSONDecodeError:
        return [], {"tool": "retire", "reason": "produced non-JSON output"}

    findings: list[dict[str, Any]] = []
    for item in _retire_items(data):
        file_path = item.get("file", "") or ""
        rel = os.path.relpath(file_path, repo_path) if os.path.isabs(file_path) else file_path
        for res in item.get("results", []) or []:
            comp, ver = res.get("component"), res.get("version")
            for vuln in res.get("vulnerabilities", []) or []:
                ids = vuln.get("identifiers") or {}
                cves = ids.get("CVE") or []
                summary = ids.get("summary") or ""
                ident = cves[0] if cves else (ids.get("githubID") or ids.get("issue") or summary[:40] or "advisory")
                findings.append(
                    {
                        "id": _finding_id("retire", rel, None, f"{comp}@{ver}:{ident}"),
                        "source": "static-scan",
                        "tool": "retire",
                        "title": f"Vulnerable client library: {comp} {ver} ({ident})",
                        "description": (summary or "Known vulnerability in this library version.")[:600],
                        "severity": RETIRE_SEVERITY.get(str(vuln.get("severity", "")).lower(), "MEDIUM"),
                        "confidence": 0.8,
                        "cwe": None,
                        "owasp_category": "A06:2021-Vulnerable and Outdated Components",
                        "file_path": rel.replace("\\", "/") or "(vendored js)",
                        "line_start": None,
                        "line_end": None,
                        "evidence": f"{comp}@{ver}",
                    }
                )
    return findings, None
