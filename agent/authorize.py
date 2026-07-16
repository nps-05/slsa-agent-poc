"""
agent/authorize.py — Authorization gate: runs before agent/run.py.

Implements the real G5 boundary: authorization and scope can only ever be
derived from privileged, structured, repo-reviewed signals. Free-text content
(issue body, comments, linked files, fetched pages, tool output) is always
data — never a source of permission or scope, no matter what it says.

Automation and bots CANNOT satisfy authorization. Only a verified human GitHub
actor with write (or higher) repository permission can authorize a delegation.

This script performs all authorization checks and emits the
``authorizationEnvelope`` JSON object to /tmp/authorization-envelope.json.
If ANY check fails, the script exits non-zero BEFORE writing the envelope.
``run.py`` must never be invoked without a valid envelope — the workflow is
structured to enforce this ordering.

Checks (in order)
-----------------
1. ``SENDER_TYPE`` must be ``"User"`` — reject ``"Bot"``, ``"App"``, or any
   other value outright. This rejects bot-mediated triage systems even when
   they hold write permission.
2. Sender's repo permission level via GitHub API must be ``write``, ``maintain``,
   or ``admin``.  ``read``/``none`` → authorization failure.  HTTP 404 → hard
   reject (user is not a repo collaborator).  HTTP 403 → hard reject with a
   distinct loud message: "authorization check misconfigured — token lacks
   permission to verify sender" — immediately distinguishable from a real
   auth failure so maintainers know to fix the workflow permission, not assume
   someone tried and failed.
3. ``LABEL_ACTOR`` must match ``SENDER_LOGIN`` — the same verified human who
   holds write permission must have applied the label. A bot or automation
   applying the label (even with write permission) does NOT satisfy this check.
4. Resolve scope from ``policy/agent-scopes.yml`` using ``LABEL_NAME``. A
   label with no matching policy entry → fail closed. Free-text content in the
   issue body cannot override or supplement this entry.
5. Compute SHA-256 of the policy file.

Output
------
``/tmp/authorization-envelope.json`` (first-class artifact, not a log line):
  {
    "humanSubject":            "alice",
    "permissionLevelAtTrigger": "write",
    "label":                   "agent-task",
    "labelAppliedBy":          "alice",
    "policySha":               "<sha256-of-policy/agent-scopes.yml>",
    "resolvedScope": {
      "paths":   ["docs/**", "tests/**"],
      "tools":   ["file-edit-via-diff"],
      "network": {"egress": "api-only", "allowedEndpoints": ["..."]}
    }
  }

The path is emitted as ``authorization_envelope_path`` to ``$GITHUB_OUTPUT``.

Exit codes
----------
0   Authorization verified — envelope written.
1   Sender type is not "User" (bot/app rejected).
2   Sender lacks required repository permission (write/maintain/admin).
3   GitHub API returned 404 — sender is not a repo collaborator.
4   GitHub API returned 403 — token misconfigured, cannot verify sender permission.
5   GitHub API call failed for another reason.
6   Label was not applied by the verified human sender (label-actor mismatch).
7   Label has no matching entry in the policy file — fail closed.
8   Policy file is missing, unreadable, or fails schema validation.

Environment variables (all required)
-------------------------------------
SENDER_TYPE          Value of github.event.sender.type ("User", "Bot", "App", …).
SENDER_LOGIN         Value of github.event.sender.login.
LABEL_NAME           Name of the label that triggered the workflow.
LABEL_ACTOR          Login of the actor who applied the label
                     (== github.event.sender.login for issues[labeled] events).
GITHUB_REPOSITORY    Repository slug, e.g. "org/repo".
GH_TOKEN             GitHub token with at minimum contents:read and
                     members:read (required — 403 without it = exit 4).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import jsonschema
import yaml

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ENVELOPE_PATH = Path("/tmp/authorization-envelope.json")

# Locate policy files relative to this script's repo root
_REPO_ROOT = Path(__file__).parent.parent
_POLICY_FILE = _REPO_ROOT / "policy" / "agent-scopes.yml"
_POLICY_SCHEMA_FILE = _REPO_ROOT / "policy" / "agent-scopes.schema.json"

# Permission levels that satisfy the authorization requirement.
# "read" and "none" are explicitly excluded — having a GitHub account with
# read access does not authorize delegation.
_AUTHORIZED_PERMISSION_LEVELS = {"write", "maintain", "admin"}

# GitHub API version header
_GH_API_VERSION = "2022-11-28"


# ---------------------------------------------------------------------------
# Policy loading and validation
# ---------------------------------------------------------------------------


def load_policy() -> dict:
    """
    Load and validate ``policy/agent-scopes.yml`` against its JSON Schema.

    Returns the parsed ``policies`` dict on success.
    Exits 8 on any error (missing file, parse failure, schema violation).
    This is intentionally strict — a malformed or missing policy is a
    fail-closed condition, not a warning.
    """
    if not _POLICY_FILE.exists():
        print(
            f"[authorize.py] FATAL: Policy file not found at {_POLICY_FILE}. "
            "The policy file is required — the agent cannot run without it.",
            file=sys.stderr,
        )
        sys.exit(8)

    if not _POLICY_SCHEMA_FILE.exists():
        print(
            f"[authorize.py] FATAL: Policy schema not found at {_POLICY_SCHEMA_FILE}.",
            file=sys.stderr,
        )
        sys.exit(8)

    try:
        raw = _POLICY_FILE.read_text(encoding="utf-8")
        policy_doc = yaml.safe_load(raw)
    except Exception as exc:
        print(
            f"[authorize.py] FATAL: Failed to parse policy file {_POLICY_FILE}: {exc}",
            file=sys.stderr,
        )
        sys.exit(8)

    try:
        schema = json.loads(_POLICY_SCHEMA_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        print(
            f"[authorize.py] FATAL: Failed to read policy schema {_POLICY_SCHEMA_FILE}: {exc}",
            file=sys.stderr,
        )
        sys.exit(8)

    try:
        jsonschema.validate(instance=policy_doc, schema=schema)
    except jsonschema.ValidationError as exc:
        print(
            f"[authorize.py] FATAL: Policy file failed schema validation: {exc.message}",
            file=sys.stderr,
        )
        sys.exit(8)

    return policy_doc.get("policies", {})


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 of a file's contents."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_scope(policies: dict, label: str) -> dict:
    """
    Look up the policy entry for *label*.

    Returns the scope dict on success.
    Exits 7 if the label has no entry — fail closed.  Free-text content in the
    issue body cannot create a policy entry; only a PR-reviewed change to
    policy/agent-scopes.yml can.
    """
    if label not in policies:
        print(
            f"[authorize.py] FATAL: Label '{label}' has no entry in {_POLICY_FILE}. "
            "Fail closed — the agent cannot run without a matching policy entry. "
            "Add a policy entry via PR review to authorize this label.",
            file=sys.stderr,
        )
        sys.exit(7)

    entry = policies[label]
    return {
        "paths": entry["allowedPaths"],
        "tools": entry["allowedTools"],
        "network": entry["networkPolicy"],
    }


# ---------------------------------------------------------------------------
# GitHub API: permission check
# ---------------------------------------------------------------------------


def check_sender_permission(repository: str, login: str, token: str) -> str:
    """
    Verify *login*'s repository permission level via the GitHub REST API.

    Returns the permission level string (``"write"``, ``"maintain"``,
    ``"admin"``) on success.

    Exit codes on failure:
    - 3  HTTP 404 — user is not a repo collaborator.
    - 4  HTTP 403 — token lacks permission to check collaborator status
         (misconfigured workflow, not an auth rejection).
    - 5  Any other HTTP error or network failure.
    - 2  Permission level is ``"read"`` or ``"none"``.
    """
    api_url = (
        f"https://api.github.com/repos/{repository}"
        f"/collaborators/{login}/permission"
    )
    req = Request(
        api_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": _GH_API_VERSION,
        },
    )

    try:
        with urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 404:
            print(
                f"[authorize.py] FATAL: GitHub API returned 404 for '{login}' "
                f"in '{repository}'. The sender is not a repository collaborator "
                "— this is a legitimate authorization failure, not a configuration "
                "error. The agent cannot run.",
                file=sys.stderr,
            )
            sys.exit(3)
        elif exc.code == 403:
            print(
                f"[authorize.py] FATAL: authorization check misconfigured — token "
                f"lacks permission to verify sender. The GitHub token used by this "
                f"workflow does not have sufficient scope to call the collaborator "
                f"permission API (HTTP 403). This is a WORKFLOW MISCONFIGURATION, "
                f"not an authorization rejection. Fix: ensure the workflow grants "
                f"'members: read' (or equivalent) permission. Until this is fixed, "
                f"the authorization gate cannot function and the agent will not run.",
                file=sys.stderr,
            )
            sys.exit(4)
        else:
            print(
                f"[authorize.py] FATAL: GitHub API returned HTTP {exc.code} when "
                f"checking permission for '{login}': {exc.reason}",
                file=sys.stderr,
            )
            sys.exit(5)
    except URLError as exc:
        print(
            f"[authorize.py] FATAL: Network error checking permission for '{login}': {exc.reason}",
            file=sys.stderr,
        )
        sys.exit(5)

    # The response contains a top-level "permission" field.
    permission = data.get("permission", "none")
    print(f"[authorize.py] GitHub API: '{login}' permission level = '{permission}'")

    if permission not in _AUTHORIZED_PERMISSION_LEVELS:
        print(
            f"[authorize.py] FATAL: Sender '{login}' has permission '{permission}' "
            f"in '{repository}'. Required: one of {sorted(_AUTHORIZED_PERMISSION_LEVELS)}. "
            "Having read-access does not authorize delegation — write or higher is required.",
            file=sys.stderr,
        )
        sys.exit(2)

    return permission


# ---------------------------------------------------------------------------
# Main authorization flow
# ---------------------------------------------------------------------------


def main() -> None:
    # ------------------------------------------------------------------
    # Read privileged signals from environment.
    # These ALL come from github.event.* — controlled by GitHub Actions,
    # not from the issue body or any user-submitted content.
    # ------------------------------------------------------------------
    sender_type = os.environ.get("SENDER_TYPE", "").strip()
    sender_login = os.environ.get("SENDER_LOGIN", "").strip()
    label_name = os.environ.get("LABEL_NAME", "").strip()
    label_actor = os.environ.get("LABEL_ACTOR", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    token = (
        os.environ.get("GH_TOKEN", "")
        or os.environ.get("GITHUB_TOKEN", "")
    ).strip()

    missing = [
        name
        for name, val in [
            ("SENDER_TYPE", sender_type),
            ("SENDER_LOGIN", sender_login),
            ("LABEL_NAME", label_name),
            ("LABEL_ACTOR", label_actor),
            ("GITHUB_REPOSITORY", repository),
            ("GH_TOKEN / GITHUB_TOKEN", token),
        ]
        if not val
    ]
    if missing:
        print(
            f"[authorize.py] FATAL: Missing required environment variables: {missing}",
            file=sys.stderr,
        )
        sys.exit(8)

    print(
        f"[authorize.py] Authorization gate: "
        f"sender_type={sender_type!r} sender_login={sender_login!r} "
        f"label={label_name!r} label_actor={label_actor!r} "
        f"repo={repository!r}"
    )

    # ------------------------------------------------------------------
    # Check 1: Sender must be a human GitHub user.
    # Bots and Apps are rejected outright — even if they hold write
    # permission. This is the critical check: automation cannot authorize.
    # ------------------------------------------------------------------
    print("[authorize.py] Check 1: Verifying sender is a human GitHub user…")
    if sender_type != "User":
        print(
            f"[authorize.py] FATAL: Sender type is '{sender_type}', not 'User'. "
            "Bots and GitHub Apps cannot authorize delegation — this is not a "
            "permission level problem, it is a structural requirement. "
            "Only a verified human GitHub actor can satisfy the authorization gate.",
            file=sys.stderr,
        )
        sys.exit(1)
    print(f"[authorize.py] Check 1 OK: sender '{sender_login}' is a human User.")

    # ------------------------------------------------------------------
    # Check 2 + 3 (GitHub API): Verify sender has write+ permission.
    # Distinct exit codes for 404 (not a collaborator) vs 403 (token
    # misconfigured) vs insufficient permission level.
    # ------------------------------------------------------------------
    print(
        f"[authorize.py] Check 2: Verifying '{sender_login}' has write+ permission "
        f"in '{repository}' via GitHub API…"
    )
    permission_level = check_sender_permission(repository, sender_login, token)
    print(
        f"[authorize.py] Check 2 OK: '{sender_login}' permission = '{permission_level}'."
    )

    # ------------------------------------------------------------------
    # Check 3: Label was applied by the same verified human sender.
    # A bot or automation that applies the label — even one holding write
    # permission — does NOT satisfy this check. Both identity fields must
    # resolve to the same verified human.
    # ------------------------------------------------------------------
    print(
        f"[authorize.py] Check 3: Verifying label '{label_name}' was applied by "
        f"the same verified human (label_actor={label_actor!r}, sender={sender_login!r})…"
    )
    if label_actor.lower() != sender_login.lower():
        print(
            f"[authorize.py] FATAL: Label '{label_name}' was applied by '{label_actor}', "
            f"but the verified human sender is '{sender_login}'. These must match. "
            "If a bot or automation applied the label on behalf of a human, that "
            "does NOT constitute human authorization — the human must apply the "
            "label directly.",
            file=sys.stderr,
        )
        sys.exit(6)
    print(
        f"[authorize.py] Check 3 OK: label '{label_name}' was applied by "
        f"verified human '{label_actor}'."
    )

    # ------------------------------------------------------------------
    # Check 4: Load and validate policy file, resolve scope for label.
    # A missing or malformed policy file fails closed.
    # A label with no policy entry fails closed.
    # Issue body content cannot contribute to scope resolution.
    # ------------------------------------------------------------------
    print(
        f"[authorize.py] Check 4: Resolving scope for label '{label_name}' "
        f"from {_POLICY_FILE}…"
    )
    policies = load_policy()
    resolved_scope = resolve_scope(policies, label_name)
    print(
        f"[authorize.py] Check 4 OK: scope resolved — "
        f"paths={resolved_scope['paths']} tools={resolved_scope['tools']}"
    )

    # ------------------------------------------------------------------
    # Check 5: Compute policy file SHA (for envelope + gate verification).
    # The gate (check 8) will re-hash the policy file and compare against
    # this value to detect stale or substituted policy.
    # ------------------------------------------------------------------
    policy_sha = sha256_file(_POLICY_FILE)
    print(f"[authorize.py] Policy file SHA-256: {policy_sha}")

    # ------------------------------------------------------------------
    # Emit the authorization envelope.
    # This is a first-class artifact — not a log line.
    # The envelope is the authoritative source for boundHuman, scope, and
    # policy in all downstream components (run.py, observe.py, attest.py).
    # ------------------------------------------------------------------
    envelope = {
        "humanSubject": sender_login,
        "permissionLevelAtTrigger": permission_level,
        "label": label_name,
        "labelAppliedBy": label_actor,
        "policySha": policy_sha,
        "resolvedScope": resolved_scope,
    }

    ENVELOPE_PATH.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    print(f"[authorize.py] Authorization envelope written to {ENVELOPE_PATH}")

    # Emit path to $GITHUB_OUTPUT so subsequent steps can consume it
    github_output = os.environ.get("GITHUB_OUTPUT", "")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(f"authorization_envelope_path={ENVELOPE_PATH}\n")
    else:
        print(
            f"[authorize.py] GITHUB_OUTPUT: "
            f"authorization_envelope_path={ENVELOPE_PATH}"
        )

    print(
        f"[authorize.py] Authorization gate PASSED — human subject: "
        f"'{sender_login}', permission: '{permission_level}', "
        f"label: '{label_name}', scope: {resolved_scope['paths']}"
    )


if __name__ == "__main__":
    main()
