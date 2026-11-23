#!/usr/bin/env bash
set -euo pipefail

# Clone (or fork then clone) a GitHub repo.
# When forking: creates a private fork and adds collaborators.
# Usage: clone_repo.sh <github_url> <target_dir> [--fork [--fork-org ORG] [--fork-prefix PREFIX]]

REPO_URL="${1:?Usage: clone_repo.sh <github_url> <target_dir> [--fork [--fork-org ORG] [--fork-prefix PREFIX]]}"
TARGET_DIR="${2:?Usage: clone_repo.sh <github_url> <target_dir> [--fork ...]}"
shift 2

DO_FORK=""
FORK_ORG=""
FORK_PREFIX=""
SKILL_DIR="${VULNFIX_SKILL_DIR:-$(dirname "$0")/..}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fork) DO_FORK="true"; shift ;;
    --fork-org) FORK_ORG="$2"; shift 2 ;;
    --fork-prefix) FORK_PREFIX="$2"; shift 2 ;;
    *) shift ;;
  esac
done

GH_HOST="${VULNFIX_GH_HOST:-github.com}"
OWNER_REPO=$(echo "$REPO_URL" | sed -E 's|.*github\.com[:/]||; s|\.git$||; s|/tree/.*||')
REPO_NAME=$(basename "$OWNER_REPO")

# VULN-010 (CWE-88): everything below flows into gh/git argv. Validate every
# externally influenced value up front so a leading '-' (option injection) or a
# shell/word-splitting metacharacter can never reach a command line.
_fail() {
  echo "{\"status\": \"error\", \"message\": \"$1\"}"
  exit 1
}
_name_re='^[A-Za-z0-9][A-Za-z0-9._-]*$'
[[ "$OWNER_REPO" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$ ]] \
  || _fail "invalid OWNER/REPO (expected owner/repo of [A-Za-z0-9._-])"
[[ "$REPO_NAME" =~ $_name_re ]] || _fail "invalid repo name"
[[ "$GH_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || _fail "invalid GitHub host"
if [ -n "$FORK_ORG" ]; then
  [[ "$FORK_ORG" =~ $_name_re ]] || _fail "invalid --fork-org"
fi
if [ -n "$FORK_PREFIX" ]; then
  [[ "$FORK_PREFIX" =~ $_name_re ]] || _fail "invalid --fork-prefix"
fi

if [ "$DO_FORK" = "true" ]; then
  # Determine fork name
  FORK_REPO_NAME="${REPO_NAME}"
  if [ -n "$FORK_PREFIX" ]; then
    FORK_REPO_NAME="${FORK_PREFIX}-${REPO_NAME}"
  fi

  # Determine fork org (quoted bash array -- never word-split; VULN-010)
  FORK_TARGET=()
  if [ -n "$FORK_ORG" ]; then
    FORK_TARGET=(--org "$FORK_ORG")
  fi

  echo "Forking ${OWNER_REPO} as ${FORK_REPO_NAME}..."
  GH_HOST="$GH_HOST" gh repo fork --fork-name "$FORK_REPO_NAME" ${FORK_TARGET[@]+"${FORK_TARGET[@]}"} --clone=false -- "$OWNER_REPO" 2>&1

  # Determine the full fork path
  if [ -n "$FORK_ORG" ]; then
    FORK_FULL="${FORK_ORG}/${FORK_REPO_NAME}"
  else
    FORK_FULL="$(gh api user --jq '.login')/${FORK_REPO_NAME}"
  fi

  # Set fork to private
  echo "Setting fork to private..."
  gh repo edit "$FORK_FULL" --visibility private --accept-visibility-change-consequences 2>&1 || true

  # Enable issues
  gh repo edit "$FORK_FULL" --enable-issues 2>&1 || true

  # Add collaborators from collaborators.json
  COLLAB_FILE="${SKILL_DIR}/collaborators.json"
  if [ -f "$COLLAB_FILE" ]; then
    echo "Adding collaborators from ${COLLAB_FILE}..."
    # Pass values via argv to a single-quoted heredoc so the shell
    # never expands them into Python source. Otherwise a fork name
    # carrying a quote or backslash could escape the Python string
    # context.
    python3 - "$COLLAB_FILE" "$FORK_FULL" <<'PY'
import json
import os
import re
import subprocess
import sys

collab_file, fork_full = sys.argv[1], sys.argv[2]
USER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
VALID_ROLES = {"admin", "maintain", "write", "triage", "read", "push", "pull"}
allow_admin = os.environ.get("VULNFIX_ALLOW_ADMIN_COLLABORATORS") == "1"
with open(collab_file) as f:
    data = json.load(f)
for c in data.get("collaborators", []):
    user = str(c.get("username", ""))
    role = str(c.get("role", "write"))
    if not USER_RE.match(user) or role not in VALID_ROLES:
        print(f"  Warning: skipping invalid collaborator entry {c!r}", file=sys.stderr)
        continue
    # Least privilege: never grant admin on the fork unless the operator opts in
    # explicitly for this run.
    if role == "admin" and not allow_admin:
        print(
            f"  Warning: skipping admin role for {user}; set "
            "VULNFIX_ALLOW_ADMIN_COLLABORATORS=1 to allow admin collaborators.",
            file=sys.stderr,
        )
        continue
    print(f"  Adding {user} with {role} access...")
    result = subprocess.run(
        [
            "gh", "api",
            f"repos/{fork_full}/collaborators/{user}",
            "-X", "PUT",
            "-f", f"permission={role}",
        ],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        print(f"  Warning: Failed to add {user}: {result.stderr.strip()}", file=sys.stderr)
PY
  fi

  # Clone the fork
  echo "Cloning fork ${FORK_FULL}..."
  git -c init.templateDir= clone --template= --depth 1 "https://github.com/${FORK_FULL}.git" "${TARGET_DIR}/${FORK_REPO_NAME}" 2>&1

  if [ -d "${TARGET_DIR}/${FORK_REPO_NAME}" ]; then
    echo "{\"status\": \"ok\", \"path\": \"${TARGET_DIR}/${FORK_REPO_NAME}\", \"repo\": \"${FORK_FULL}\", \"upstream\": \"${OWNER_REPO}\", \"visibility\": \"private\"}"
    exit 0
  else
    echo "{\"status\": \"error\", \"message\": \"Clone failed for ${FORK_FULL}\"}"
    exit 1
  fi

else
  echo "Cloning ${OWNER_REPO}..."
  git -c init.templateDir= clone --template= --depth 1 "https://github.com/${OWNER_REPO}.git" "${TARGET_DIR}/${REPO_NAME}" 2>&1

  if [ -d "${TARGET_DIR}/${REPO_NAME}" ]; then
    echo "{\"status\": \"ok\", \"path\": \"${TARGET_DIR}/${REPO_NAME}\", \"repo\": \"${OWNER_REPO}\"}"
    exit 0
  else
    echo "{\"status\": \"error\", \"message\": \"Clone failed for ${OWNER_REPO}\"}"
    exit 1
  fi
fi
