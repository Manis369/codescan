"""Shared URL helpers for cloning and publishing.

Both the clone stage (cloning the target repo) and the publish stage
(cloning the destination repo and pushing back) need to (a) inject a
GitHub token only into URLs whose host matches the configured one and
(b) redact basic-auth credentials before logging. This module owns those
two operations so neither caller has to reach into the other's privates.
"""

from __future__ import annotations

import base64
import os
import re
from collections.abc import Iterable, Mapping
from urllib.parse import urlparse, urlunparse


class InsecureTransportError(ValueError):
    """Raised when a credential would be sent over cleartext HTTP (CWE-319)."""

_BASIC_AUTH_RE = re.compile(r"://[^@/]+@")
# Authorization: Bearer/token <secret>  (case-insensitive header name+scheme).
_BEARER_RE = re.compile(r"(?i)(authorization\s*:\s*(?:bearer|token|basic)\s+)(\S+)")
# ?access_token=<secret> / &token=<secret> query parameters.
_QUERY_TOKEN_RE = re.compile(r"(?i)([?&](?:access_token|token)=)([^&\s]+)")
# Raw token prefixes GitHub / Anthropic emit. Prefix is preserved so an
# operator can still tell what kind of token leaked; the secret body is masked.
_RAW_TOKEN_RE = re.compile(
    r"(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sk-ant-)[A-Za-z0-9_-]+"
)


def redact(text: str) -> str:
    """Mask credentials embedded in ``text`` before it is logged or audited.

    Four passes (CWE-532) — ``text`` is treated as free-form audit content,
    not just a URL:

    1. URL basic-auth (``://userinfo@``).
    2. ``Authorization: Bearer/token <secret>`` header values.
    3. ``?access_token=`` / ``&token=`` query parameters.
    4. Known raw token prefixes (``ghp_``, ``gho_``, ``ghu_``, ``ghs_``,
       ``ghr_``, ``github_pat_``, ``sk-ant-``) — the prefix is preserved so
       the token kind stays identifiable while the secret body is masked.
    """
    s = _BASIC_AUTH_RE.sub("://***@", text)
    s = _BEARER_RE.sub(r"\1***", s)
    s = _QUERY_TOKEN_RE.sub(r"\1***", s)
    s = _RAW_TOKEN_RE.sub(r"\1***", s)
    # Residual risk (VULN-012, CWE-532): redaction is pattern-based over
    # enumerated token formats; a novel/unknown secret format not in the pass
    # list above would still pass through to the audit stream.
    return s


def _normalize_repo_path(path: str) -> str:
    """Normalize a URL path to a bare ``owner/repo`` form for prefix matching.

    Strips the leading/trailing slashes and a trailing ``.git`` so
    ``/acme/shared-libs.git`` and ``acme/shared-libs`` compare equal.
    """
    p = path.strip("/")
    if p.endswith(".git"):
        p = p[:-4]
    return p


def _path_is_authorized(path: str, allowed_path_prefixes: Iterable[str]) -> bool:
    """True if ``path`` falls under one of ``allowed_path_prefixes``.

    A prefix matches when the normalized path equals it or is nested under
    it (``acme`` authorizes ``acme/repo``; ``acme/repo`` authorizes only
    ``acme/repo`` and anything beneath it).
    """
    candidate = _normalize_repo_path(path)
    for raw in allowed_path_prefixes:
        prefix = _normalize_repo_path(raw)
        if not prefix:
            continue
        if candidate == prefix or candidate.startswith(prefix + "/"):
            return True
    return False


def inject_token(
    repo_url: str,
    token: str,
    expected_host: str,
    *,
    allowed_path_prefixes: Iterable[str] | None = None,
) -> str:
    """Return repo_url with the token injected as basic-auth user info.

    DEPRECATED for subprocess use: a URL with embedded userinfo lands in the
    ``git`` argv (visible via ``/proc/<pid>/cmdline``, CWE-532). Production
    call sites use :func:`git_auth_env` instead, which delivers the credential
    through the process environment. This helper is retained for callers that
    need a one-off authenticated URL for a non-subprocess purpose.

    HTTPS only (CWE-319): a ``http://`` URL on the configured host with a token
    set raises :class:`InsecureTransportError` rather than silently sending the
    token in cleartext Basic auth. Non-matching hosts are returned unchanged.
    """
    if not token:
        return repo_url
    if not _token_applies(repo_url, expected_host, allowed_path_prefixes):
        return repo_url
    parsed = urlparse(repo_url)
    netloc = f"x-access-token:{token}@{parsed.hostname}"
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc))


def _token_applies(
    repo_url: str,
    expected_host: str,
    allowed_path_prefixes: Iterable[str] | None,
) -> bool:
    """True when a token may be attached to ``repo_url``.

    Raises :class:`InsecureTransportError` when the URL targets the configured
    host over plain HTTP — the credential must never travel in cleartext.
    """
    parsed = urlparse(repo_url)
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    if not parsed.hostname:
        return False
    if parsed.hostname.lower() != expected_host.lower():
        return False
    if parsed.scheme != "https":
        raise InsecureTransportError(
            f"refusing to send the GitHub token over cleartext HTTP to "
            f"{parsed.hostname}; use an https:// URL"
        )
    if allowed_path_prefixes is not None and not _path_is_authorized(
        parsed.path, allowed_path_prefixes
    ):
        return False
    return True


def git_auth_env(
    repo_url: str,
    token: str,
    expected_host: str,
    *,
    base_env: Mapping[str, str] | None = None,
    allowed_path_prefixes: Iterable[str] | None = None,
) -> dict[str, str]:
    """Return a copy of ``base_env`` that authenticates git to ``repo_url``.

    The credential is delivered out-of-band via git's environment config
    (``GIT_CONFIG_COUNT`` / ``GIT_CONFIG_KEY_n`` / ``GIT_CONFIG_VALUE_n``, git
    >= 2.31) as a URL-scoped ``http.<origin>/.extraHeader`` — so the token never
    appears in a git argv element, in ``.git/config``, or in a remote URL
    (CWE-532). The header is scoped to the origin of ``repo_url`` so it is not
    sent to any other host.

    Same eligibility rules as :func:`inject_token`: HTTPS only (raises
    :class:`InsecureTransportError` for http on the configured host), host must
    match, no pre-existing userinfo, and ``allowed_path_prefixes`` scoping. When
    the token does not apply the environment is returned unchanged.
    """
    env = dict(os.environ if base_env is None else base_env)
    if not token or not _token_applies(repo_url, expected_host, allowed_path_prefixes):
        return env

    parsed = urlparse(repo_url)
    origin = f"https://{parsed.hostname}"
    if parsed.port:
        origin = f"{origin}:{parsed.port}"
    raw = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    try:
        n = int(env.get("GIT_CONFIG_COUNT", "0"))
    except ValueError:
        n = 0
    env[f"GIT_CONFIG_KEY_{n}"] = f"http.{origin}/.extraHeader"
    env[f"GIT_CONFIG_VALUE_{n}"] = f"Authorization: Basic {raw}"
    env["GIT_CONFIG_COUNT"] = str(n + 1)
    return env
