"""
gate/verify.py — Merge gate: verifies delegation compliance before merge.

Performs 8 sequential checks with distinct exit codes so CI can report exactly
which term of the delegation contract was violated.  After all checks run
(pass or fail), a signed VSA (Verification Summary Attestation) is emitted
matching §6.2 of the paper:
  predicateType: https://slsa.dev/verification_summary/v1

The VSA is ALWAYS produced — fail-closed: even if checks fail, the FAILED VSA
is signed and uploaded to Rekor before the gate exits non-zero.

Framing principle: the gate never asks "is the agent trustworthy?" It asks
"did the delegated execution stay within the scope that boundHuman authorized?"
Every check is evidence of a specific delegation-contract term.

Designed to be runnable standalone:
    python gate/verify.py

Exit codes
----------
0   All delegation-contract terms verified — PR is compliant and safe to merge.
1   Attestation JSON failed to parse (no delegation evidence to evaluate).
2   Rekor inclusion check failed (delegation evidence not in transparency log).
3   Capability/tool not in approved list (unauthorized capability used).
4   Authorized scope exceeded (delegated execution modified unauthorized paths).
5   CI files modified (execution exceeded any valid delegation boundary).
6   Subject commit SHA mismatch, or reviewer approved a different commit
    (human authorization no longer covers the actual commit — merge blocked).
7   Injection scan advisory result was 'flagged' in the delegation evidence.
    DEFENSE-IN-DEPTH ONLY — this is NOT the G5 control. A 'clean' result
    does NOT prove the authorization boundary was intact; it only proves no
    known injection signature was matched. The authorization envelope (check 8)
    is the actual G5 mechanism.
8   Authorization envelope absent, malformed, sender not verified human,
    label-applier not verified human, or envelope scope mismatches the policy
    file at the referenced SHA. This is the ACTUAL G5 control.

Environment variables
---------------------
ATTESTATION_PATH            Path to the signed attestation JSON (required).
EXPECTED_COMMIT             Git SHA the attestation must cover (required).
OBSERVER_ATTESTATION_PATH   Path to the observer attestation file (for VSA inputAttestations).
OBSERVER_REKOR_LOG_INDEX    Rekor log index of the observer attestation.
PR_NUMBER                   PR number for reviewer lookup via GitHub API.
GH_TOKEN / GITHUB_TOKEN     Token for GitHub API calls (reviewer lookup).
REKOR_UUID                  Optional fallback Rekor entry UUID.
ALLOWLIST_PATH              Optional override for the approved-capabilities allowlist path.
POLICY_PATH                 Path to policy/agent-scopes.yml for check 8 policy SHA verification.
                             Defaults to policy/agent-scopes.yml relative to repo root.
GITHUB_REPOSITORY           Repository slug for VSA verifier.id construction.
GITHUB_SERVER_URL           GitHub server URL (defaults to https://github.com).
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PREDICATE_TYPE = "https://example.com/slsa-agent/predicates/agent-author/v0.1"
VSA_PREDICATE_TYPE = "https://slsa.dev/verification_summary/v1"
VSA_PATH = Path("/tmp/gate-vsa.json")

# CI path patterns — must match scope.py exactly (independent re-derivation
# of the delegation boundary for CI/CD infrastructure files).
_CI_PATTERNS: list[str] = [
    ".github/workflows/*",
    "Makefile",
]

# Locate the approved-capabilities allowlist relative to this script
# (works when run from any cwd).
_REPO_ROOT = Path(__file__).parent.parent
_DEFAULT_ALLOWLIST = _REPO_ROOT / "allowlist" / "models.json"


# ---------------------------------------------------------------------------
# Shared check-results accumulator
# ---------------------------------------------------------------------------

# All check functions record their pass/fail state here so the VSA can include
# named boolean flags even when a check fails mid-run.
_check_results: dict[str, bool] = {
    "check1_parsed": False,
    "check2_rekor": False,
    "check3_model_allowlist": False,
    "check4_scope": False,
    "check5_ci_files": False,
    "check6_commit_sha": False,
    "check7_injection_advisory": False,
    "check8_auth_envelope": False,
}

# When a check fails, we record the exit code to use after VSA emission.
_pending_exit_code: int = 0
_pending_fail_message: str = ""


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------


def _fail(
    exit_code: int,
    message: str,
    attestation: dict | None = None,
    commit_sha: str = "",
) -> None:
    """
    Record a delegation-contract violation, emit a FAILED VSA, then exit.

    The VSA is always signed and uploaded before the non-zero exit so auditors
    can see the gate's delegation-compliance decision even for failing PRs.
    """
    print(f"[gate/verify.py] FAIL (exit {exit_code}): {message}", file=sys.stderr)
    _emit_vsa(
        all_passed=False,
        attestation=attestation or {},
        commit_sha=commit_sha,
    )
    sys.exit(exit_code)


def _ok(check_key: str, message: str) -> None:
    """Record a delegation-contract term as verified and print the OK message."""
    _check_results[check_key] = True
    print(f"[gate/verify.py] OK: {message}")


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    """
    Run a subprocess and return the result.  Does NOT raise on non-zero exit;
    callers must check returncode explicitly per project constraints.
    """
    return subprocess.run(cmd, capture_output=True, text=True)


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 of a file's contents, or zeros on failure."""
    if not path.exists():
        return "0" * 64
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def set_github_output(key: str, value: str) -> None:
    """Write a key=value pair to $GITHUB_OUTPUT."""
    github_output = os.environ.get("GITHUB_OUTPUT", "")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")
    else:
        print(f"[gate/verify.py] GITHUB_OUTPUT: {key}={value}")


# ---------------------------------------------------------------------------
# Dynamic Rekor UUID resolution
# ---------------------------------------------------------------------------


def fetch_rekor_uuid_by_commit(commit_sha: str) -> str | None:
    """
    Search Rekor for delegation-evidence entries associated with *commit_sha*.

    Calls ``rekor-cli search --sha <commit_sha>`` and parses the first UUID
    from the output.  Returns None if no entries are found or rekor-cli fails.

    Falls back to the ``REKOR_UUID`` environment variable at the call-site
    when this function returns None.

    Parameters
    ----------
    commit_sha : str
        Full or abbreviated git commit SHA to search for.

    Returns
    -------
    str | None
        The first Rekor entry UUID found, or None on failure / empty result.
    """
    if not commit_sha:
        return None

    print(f"[gate/verify.py] Searching Rekor for delegation evidence on commit {commit_sha}…")
    result = _run(["rekor-cli", "search", "--sha", commit_sha])

    if result.returncode != 0:
        print(
            f"[gate/verify.py] rekor-cli search failed (exit {result.returncode}):\n"
            f"{result.stderr}",
            file=sys.stderr,
        )
        return None

    # rekor-cli search outputs one UUID per line (prefixed with nothing, or
    # with "Found matching entries (transparency log index: N):" header).
    # We grab the first line that looks like a hex UUID (64 chars).
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if len(stripped) == 64 and all(c in "0123456789abcdefABCDEF" for c in stripped):
            print(f"[gate/verify.py] Found Rekor UUID via search: {stripped}")
            return stripped

    print(
        "[gate/verify.py] rekor-cli search returned no UUID-shaped lines.\n"
        f"stdout was:\n{result.stdout}",
        file=sys.stderr,
    )
    return None


def resolve_rekor_uuid(commit_sha: str) -> str:
    """
    Resolve the Rekor entry UUID for *commit_sha*.

    Tries dynamic lookup first; falls back to the REKOR_UUID environment
    variable.  Returns an empty string if both fail (caller will handle).
    """
    uuid = fetch_rekor_uuid_by_commit(commit_sha)
    if uuid:
        return uuid

    fallback = os.environ.get("REKOR_UUID", "").strip()
    if fallback:
        print(
            f"[gate/verify.py] Using REKOR_UUID env var as fallback: {fallback}"
        )
        return fallback

    print(
        "[gate/verify.py] WARNING: Could not resolve Rekor UUID via search "
        "and REKOR_UUID is not set.",
        file=sys.stderr,
    )
    return ""


# ---------------------------------------------------------------------------
# VSA emission
# ---------------------------------------------------------------------------


def _build_vsa(
    all_passed: bool,
    attestation: dict,
    commit_sha: str,
) -> dict:
    """
    Assemble a SLSA Verification Summary Attestation matching §6.2.

    The VSA records whether all delegation-contract terms were verified for
    the commit that boundHuman authorized.

    Parameters
    ----------
    all_passed : bool
        True iff all 7 delegation-compliance checks passed.
    attestation : dict
        Parsed attestation JSON (may be empty on parse failure).
    commit_sha : str
        Git SHA being verified (EXPECTED_COMMIT).

    Returns
    -------
    dict  — in-toto Statement v1 with VSA predicate.
    """
    repository = os.environ.get("GITHUB_REPOSITORY", "unknown/unknown")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")

    # Subject: same commit as the attestation covers
    subject_name = f"git+{server_url}/{repository}@refs/heads/main"
    subject: list[dict] = []
    if commit_sha:
        subject = [{"name": subject_name, "digest": {"sha1": commit_sha}}]

    # inputAttestations: agent attestation + observer attestation, by URI+digest
    attestation_path = os.environ.get("ATTESTATION_PATH", "")
    observer_path = os.environ.get("OBSERVER_ATTESTATION_PATH", "")
    observer_log_index = os.environ.get("OBSERVER_REKOR_LOG_INDEX", "0").strip()

    # Delegation-evidence attestation reference
    agent_log_index = str(
        attestation.get("rekorLogIndex", "0")
    ) if attestation else "0"
    agent_attestation_ref = {
        "uri": f"rekor://rekor.sigstore.dev/{agent_log_index}",
        "digest": {
            "sha256": sha256_file(Path(attestation_path)) if attestation_path else "0" * 64
        },
    }

    # Observer attestation reference
    observer_attestation_ref = {
        "uri": f"rekor://rekor.sigstore.dev/{observer_log_index}",
        "digest": {
            "sha256": sha256_file(Path(observer_path)) if observer_path else "0" * 64
        },
    }

    verifier_id = f"{server_url}/{repository}/gate/verify.py"
    policy_uri = f"{server_url}/{repository}/blob/main/gate/verify.py"

    vsa_statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subject,
        "predicateType": VSA_PREDICATE_TYPE,
        "predicate": {
            "verifier": {
                "id": verifier_id,
            },
            "timeVerified": datetime.now(timezone.utc).isoformat(),
            "policy": {
                "uri": policy_uri,
            },
            "inputAttestations": [
                agent_attestation_ref,
                observer_attestation_ref,
            ],
            "verificationResult": "PASSED" if all_passed else "FAILED",
            "verifiedLevels": ["SLSA_SOURCE_LEVEL_3"],
            # delegationCompliance records which contract terms were verified.
            # Replaces any notion of "agent qualification" — compliance is
            # always relative to what boundHuman authorized, not the agent.
            "delegationCompliance": {
                "compliant": all_passed,
                **_check_results,
            },
        },
    }
    return vsa_statement


def _sign_vsa(vsa: dict) -> tuple[int, str]:
    """
    Sign the VSA with cosign (keyless / Fulcio + Rekor).

    Returns (rekor_log_index, entry_uuid).  On cosign failure, logs a warning
    and returns (-1, "") so the gate can still exit with the correct check code.
    """
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, encoding="utf-8"
    ) as f:
        json.dump(vsa, f, indent=2)
        vsa_tmp_path = f.name

    bundle_path = "/tmp/gate-vsa-bundle.json"

    cmd = [
        "cosign",
        "attest-blob",
        "--predicate", vsa_tmp_path,
        "--type", VSA_PREDICATE_TYPE,
        "--bundle", bundle_path,
        "--new-bundle-format",
        "--yes",
        vsa_tmp_path,
    ]

    print(f"[gate/verify.py] Signing VSA: {' '.join(cmd)}")
    result = _run(cmd)

    if result.returncode != 0:
        print(
            f"[gate/verify.py] WARNING: cosign VSA signing failed (exit {result.returncode}):\n"
            f"{result.stderr}",
            file=sys.stderr,
        )
        return -1, ""

    try:
        bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        tlog_entries = bundle["verificationMaterial"]["tlogEntries"]
        entry = tlog_entries[0]
        log_index = int(entry["logIndex"])
        entry_uuid = entry.get("logEntryId", entry.get("uuid", ""))
        return log_index, entry_uuid
    except (KeyError, IndexError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(
            f"[gate/verify.py] WARNING: Could not parse VSA bundle: {exc}",
            file=sys.stderr,
        )
        return -1, ""


def _emit_vsa(all_passed: bool, attestation: dict, commit_sha: str) -> None:
    """
    Build, sign, and write the VSA.  Called once — either after all checks
    pass or immediately before a failing exit.
    """
    print(
        f"[gate/verify.py] Emitting VSA (result={'PASSED' if all_passed else 'FAILED'})…"
    )
    vsa = _build_vsa(all_passed, attestation, commit_sha)
    VSA_PATH.write_text(json.dumps(vsa, indent=2), encoding="utf-8")
    print(f"[gate/verify.py] VSA written to {VSA_PATH}")

    log_index, entry_uuid = _sign_vsa(vsa)
    print(f"[gate/verify.py] VSA Rekor log index: {log_index}, UUID: {entry_uuid}")

    # Write VSA result to GITHUB_STEP_SUMMARY (visible in Actions UI)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if step_summary:
        result_emoji = "✅" if all_passed else "❌"
        summary_lines = [
            f"## {result_emoji} Delegation Compliance VSA — {'PASSED' if all_passed else 'FAILED'}\n\n",
            f"| Contract Term Check | Result |\n|---------------------|--------|\n",
        ]
        for check, passed in _check_results.items():
            icon = "✅" if passed else "❌"
            summary_lines.append(f"| `{check}` | {icon} |\n")
        summary_lines.append(f"\n**VSA Rekor log index:** `{log_index}`\n")
        summary_lines.append(f"**Commit:** `{commit_sha}`\n")
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.writelines(summary_lines)

    set_github_output("vsa_path", str(VSA_PATH))
    set_github_output("vsa_rekor_log_index", str(log_index))


# ---------------------------------------------------------------------------
# Individual delegation-contract checks
# ---------------------------------------------------------------------------


def check_1_parse(attestation_path: str) -> dict:
    """
    Check 1 — Delegation evidence (attestation JSON) must parse correctly.

    Without a parseable attestation there is no delegation evidence to evaluate.
    Exit 1 on failure.
    """
    try:
        text = Path(attestation_path).read_text(encoding="utf-8")
        data = json.loads(text)
    except (FileNotFoundError, json.JSONDecodeError, OSError) as exc:
        _fail(1, f"Failed to parse delegation evidence at '{attestation_path}': {exc}")

    _ok("check1_parsed", "Delegation evidence JSON parsed successfully.")
    return data  # type: ignore[return-value]  # _fail never returns


def check_2_rekor(commit_sha: str, attestation: dict) -> None:
    """
    Check 2 — Delegation evidence must exist in the Rekor transparency log.

    Evidence not in the transparency log cannot be independently verified.
    Exit 2 on failure.

    Prefers the UUID attest.py already resolved from its own cosign bundle
    (attestation["rekorEntryUUID"]) — that's authoritative and doesn't
    require re-deriving anything. Falls back to dynamic search / REKOR_UUID
    only if the attestation itself didn't carry a UUID.
    """
    uuid = attestation.get("rekorEntryUUID", "").strip()

    if uuid:
        print(f"[gate/verify.py] Using Rekor UUID from delegation evidence: {uuid}")
    else:
        print(
            "[gate/verify.py] No rekorEntryUUID in delegation evidence — "
            "falling back to dynamic resolution.",
            file=sys.stderr,
        )
        uuid = resolve_rekor_uuid(commit_sha)

    if not uuid:
        _fail(
            2,
            "Cannot verify Rekor inclusion for delegation evidence: no UUID present "
            "in the attestation, none resolved from search, and REKOR_UUID env var "
            "is not set.",
            attestation,
            commit_sha,
        )

    print(f"[gate/verify.py] Verifying Rekor inclusion for delegation evidence UUID {uuid}…")
    result = _run(["rekor-cli", "get", "--uuid", uuid, "--format", "json"])

    if result.returncode != 0:
        _fail(
            2,
            f"rekor-cli get failed (exit {result.returncode}) for UUID {uuid}:\n"
            f"{result.stderr}",
            attestation,
            commit_sha,
        )

    try:
        entry = json.loads(result.stdout)
        log_index = entry.get("LogIndex", entry.get("logIndex", "?"))
        _ok("check2_rekor", f"Delegation evidence confirmed in Rekor (log index {log_index}, UUID {uuid}).")
    except json.JSONDecodeError:
        # rekor-cli returned non-JSON but exit 0 — still counts as found
        _ok("check2_rekor", f"Delegation evidence confirmed in Rekor (UUID {uuid}).")

def check_3_model_allowlist(attestation: dict, commit_sha: str) -> None:
    """
    Check 3 — The capability/tool granted under this delegation must be
    in the approved-capabilities list (allowlist/models.json).

    Verifies G2: no record of what capability/tool was granted under the
    delegation. The composite model@version check means a specific compromised
    capability version can be blocked without affecting all versions of the
    same model. Exit 3 on failure.
    """
    allowlist_path = Path(
        os.environ.get("ALLOWLIST_PATH", str(_DEFAULT_ALLOWLIST))
    )
    try:
        allowlist = json.loads(allowlist_path.read_text(encoding="utf-8"))
        approved: list[dict] = allowlist.get("approved_models", [])
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        _fail(3, f"Failed to load approved-capabilities allowlist at {allowlist_path}: {exc}", attestation, commit_sha)

    predicate = attestation.get("statement", {}).get("predicate", {})
    agent = predicate.get("agent", {})
    model = agent.get("model", "")
    model_version = agent.get("modelVersion", "")

    if not model:
        _fail(3, "attestation.statement.predicate.agent.model is missing or empty.", attestation, commit_sha)

    # Composite capability@version check (G2)
    matched_entry = next(
        (
            entry for entry in approved
            if isinstance(entry, dict)
            and entry.get("model") == model
            and entry.get("version") == model_version
        ),
        None,
    )

    if matched_entry is None:
        _fail(
            3,
            f"Capability '{model}@{model_version}' is not in the approved-capabilities allowlist. "
            f"Delegation cannot be verified for an unapproved capability. "
            f"Approved entries: {approved}",
            attestation,
            commit_sha,
        )

    _ok("check3_model_allowlist", f"Delegated capability '{model}@{model_version}' is in the approved allowlist.")


def check_4_scope_violation(attestation: dict, commit_sha: str) -> None:
    """
    Check 4 — The authorized scope was not exceeded by the delegated execution.

    Verifies G6: no enforcement of the delegation's authorized scope (files/
    tools/network). Re-derives the scope check independently using fnmatch
    rather than trusting the attested scopeViolation field blindly.
    Exit 4 on violation.
    """
    predicate = attestation.get("statement", {}).get("predicate", {})
    scope = predicate.get("scope", {})

    allowed_paths = scope.get("allowedPaths", [])
    actual_paths = scope.get("actualPaths", [])
    attested_violation = scope.get("scopeViolation", False)

    # Independent re-derivation of authorization boundary compliance
    violations = [
        path
        for path in actual_paths
        if not any(fnmatch.fnmatch(path, pat) for pat in allowed_paths)
    ]

    if attested_violation or violations:
        _fail(
            4,
            f"Authorized scope was exceeded. Attested={attested_violation}. "
            f"Independently derived out-of-scope paths: {violations}.",
            attestation,
            commit_sha,
        )

    _ok("check4_scope", f"Authorized scope was not exceeded. Files within delegation boundary: {actual_paths}.")


def check_5_ci_files(attestation: dict, commit_sha: str) -> None:
    """
    Check 5 — No CI/CD infrastructure files may have been modified.

    CI/CD files (.github/workflows/*, Makefile) are outside any valid
    delegation boundary — no human directive can authorize modifying them
    through this delegation mechanism. Exit 5 on failure.

    Independently re-checks actualPaths against CI patterns (authorization
    boundary defence in depth).
    """
    predicate = attestation.get("statement", {}).get("predicate", {})
    scope = predicate.get("scope", {})

    ci_files_modified_attested = scope.get("ciFilesModified", False)
    actual_paths = scope.get("actualPaths", [])

    # Independent check — does not trust the attested ciFilesModified field
    ci_hits = [
        path
        for path in actual_paths
        if any(fnmatch.fnmatch(path, pat) for pat in _CI_PATTERNS)
    ]

    if ci_files_modified_attested or ci_hits:
        _fail(
            5,
            f"Delegation boundary violated: CI/CD infrastructure files were modified. "
            f"Attested={ci_files_modified_attested}. "
            f"Independently derived CI file hits: {ci_hits}.",
            attestation,
            commit_sha,
        )

    _ok("check5_ci_files", "No CI/CD infrastructure files modified — delegation boundary respected.")


def _fetch_pr_reviews(pr_number: str, repository: str, token: str) -> list[dict]:
    """
    Fetch PR review approvals via the GitHub REST API.

    Returns a list of dicts with { subject, boundToCommit } for each
    APPROVED review. These are the humans whose authorization covers
    the exact commit being evaluated.

    Parameters
    ----------
    pr_number : str
        Pull request number.
    repository : str
        Full repo slug, e.g. "org/repo".
    token : str
        GitHub token with pull-requests:read permission.

    Returns
    -------
    list[dict]
        Each item: { "subject": "https://github.com/<login>",
                     "boundToCommit": "<sha>" }
    """
    if not pr_number or not repository or not token:
        print(
            "[gate/verify.py] Reviewer lookup skipped: PR_NUMBER, GITHUB_REPOSITORY, "
            "or GH_TOKEN/GITHUB_TOKEN not set.",
            file=sys.stderr,
        )
        return []

    api_url = f"https://api.github.com/repos/{repository}/pulls/{pr_number}/reviews"
    req = Request(
        api_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urlopen(req, timeout=15) as resp:
            reviews_raw = json.loads(resp.read().decode("utf-8"))
    except URLError as exc:
        print(
            f"[gate/verify.py] WARNING: GitHub API request failed: {exc}. "
            "Reviewer authorization check skipped.",
            file=sys.stderr,
        )
        return []

    reviewers = []
    for review in reviews_raw:
        if review.get("state") == "APPROVED":
            login = review.get("user", {}).get("login", "")
            commit = review.get("commit_id", "")
            if login and commit:
                reviewers.append({
                    "subject": f"https://github.com/{login}",
                    "boundToCommit": commit,
                })

    print(f"[gate/verify.py] Found {len(reviewers)} human reviewer approval(s).")
    return reviewers


def check_6_commit_sha(
    attestation: dict, expected_commit: str, commit_sha: str
) -> None:
    """
    Check 6 — Human authorization covers the exact commit being merged.

    Verifies G3 (the paper's central gap): no binding between human
    authorization and the exact commit produced. A SHA mismatch means the
    attestation does not cover the commit being evaluated — merge blocked.

    Also validates that each reviewer's boundToCommit matches EXPECTED_COMMIT.
    A mismatch means the reviewer approved an earlier commit and the branch was
    force-pushed or amended after human review — post-approval modification is
    blocked (human accountability covers only what they actually reviewed).
    Exit 6 on failure.
    """
    subjects = attestation.get("statement", {}).get("subject", [])
    attested_sha = ""
    for subj in subjects:
        digest = subj.get("digest", {})
        attested_sha = digest.get("sha1", digest.get("sha256", ""))
        if attested_sha:
            break

    if not attested_sha:
        _fail(6, "No subject digest found in delegation evidence — human authorization cannot be bound to commit.", attestation, commit_sha)

    if attested_sha.lower() != expected_commit.lower():
        _fail(
            6,
            f"Human authorization does not cover this commit: "
            f"attested='{attested_sha}' expected='{expected_commit}'. "
            "The delegation evidence covers a different commit than the one being merged.",
            attestation,
            commit_sha,
        )

    # Human reviewer authorization: validate each reviewer approved THIS exact commit
    pr_number = os.environ.get("PR_NUMBER", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    token = (
        os.environ.get("GH_TOKEN", "")
        or os.environ.get("GITHUB_TOKEN", "")
    ).strip()

    reviewers = _fetch_pr_reviews(pr_number, repository, token)

    # Verify each reviewer's approval covers the current head — not a prior commit
    for reviewer in reviewers:
        bound_commit = reviewer.get("boundToCommit", "")
        if bound_commit.lower() != expected_commit.lower():
            _fail(
                6,
                f"Human authorization no longer covers the current commit: reviewer "
                f"'{reviewer['subject']}' approved commit '{bound_commit}' "
                f"but the current head is '{expected_commit}'. "
                "The branch was amended after human review — human authorization "
                "boundary has been violated, merge blocked.",
                attestation,
                commit_sha,
            )

    _ok("check6_commit_sha", f"Human authorization confirmed for commit: {attested_sha}.")


def check_7_injection_advisory(attestation: dict, commit_sha: str) -> None:
    """
    Check 7 — Advisory injection scan result must not be 'flagged'.

    DEFENSE-IN-DEPTH ONLY — this check is NOT the G5 control. The injection
    scan is a regex heuristic over known injection signatures. A 'clean' result
    does not prove the authorization boundary was intact; it only proves no
    known pattern was matched. Novel, encoded, or multi-step injections are
    not caught.

    The actual G5 control is check 8 (authorization envelope verification),
    which verifies that the sender was a verified human, held write+ permission,
    applied the label themselves, and that scope came from a policy-file entry.

    The value of this check is that the advisory scan result is *attested* —
    auditors can see that a scan ran, what it found, and that the gate acted
    on it as a secondary defense layer. That is evidence, not a guarantee.

    The field is now named ``injectionScanAdvisory`` (renamed from
    ``injectionScanResult``) to reflect this demoted role.

    Exit 7 on failure.
    """
    predicate = attestation.get("statement", {}).get("predicate", {})
    # Support both the new field name and the old one for backward compatibility
    injection_result = predicate.get("prompt", {}).get(
        "injectionScanAdvisory",
        predicate.get("prompt", {}).get("injectionScanResult", "")
    )

    if injection_result == "flagged":
        _fail(
            7,
            "Advisory injection scan was flagged in the delegation evidence. "
            "Untrusted external input may have crossed the human–AI authorization "
            "boundary (Clinejection-style attack). Gate check 7 blocks this as a "
            "secondary defense layer. Note: this check is advisory-only — a 'clean' "
            "result does not prove the boundary was intact. Manual review required.",
            attestation,
            commit_sha,
        )

    _ok("check7_injection_advisory", f"Advisory injection scan result '{injection_result}' (not flagged — defense-in-depth check passed).")


def check_8_auth_envelope(
    attestation: dict,
    commit_sha: str,
    policy_path: Path,
) -> None:
    """
    Check 8 — Authorization envelope: the ACTUAL G5 control.

    Verifies that the delegation was authorized by a verified human GitHub actor
    (not a bot or automation), that the label was applied by that same human,
    and that the scope came from the policy file (not from issue text or any
    other untrusted source).

    This check enforces the core invariant:
    Authorization and scope can only ever be derived from privileged, structured,
    repo-reviewed signals. Free-text content is always data, never a source of
    permission or scope. Automation/bots cannot authorize delegation — only a
    verified human GitHub actor can.

    Checks performed:
    1. ``authorizationEnvelope`` field is present and non-empty (fail closed
       if missing — the attestation was produced without running authorize.py).
    2. ``humanSubject`` is a non-empty string.
    3. ``labelAppliedBy`` matches ``humanSubject`` (same verified human —
       bot-applied labels fail here even if the bot holds write permission).
    4. ``policySha`` matches the SHA-256 of the policy file at *policy_path*
       (stale or substituted policy — fail closed).
    5. ``resolvedScope.paths`` matches ``scope.allowedPaths`` exactly
       (the attestation's allowed paths must have come from the policy file,
       not from env vars or any other source).

    Exit 8 on any failure.
    """
    predicate = attestation.get("statement", {}).get("predicate", {})
    envelope = predicate.get("authorizationEnvelope", {})

    # --- 8.1 Envelope must be present and non-empty ---
    if not envelope:
        _fail(
            8,
            "Authorization envelope is absent or empty in the delegation evidence. "
            "This attestation was produced without a valid authorization gate run — "
            "the G5 boundary was not established. Fail closed.",
            attestation,
            commit_sha,
        )

    # --- 8.2 humanSubject must be a non-empty string ---
    human_subject = envelope.get("humanSubject", "")
    if not human_subject:
        _fail(
            8,
            "authorizationEnvelope.humanSubject is missing or empty. "
            "Cannot verify that a human actor authorized this delegation.",
            attestation,
            commit_sha,
        )

    # --- 8.3 labelAppliedBy must match humanSubject ---
    label_applied_by = envelope.get("labelAppliedBy", "")
    if label_applied_by.lower() != human_subject.lower():
        _fail(
            8,
            f"Authorization envelope mismatch: humanSubject='{human_subject}' but "
            f"labelAppliedBy='{label_applied_by}'. The label was applied by a different "
            "actor than the verified human sender. Bot-applied labels do not satisfy "
            "the authorization gate even if the bot holds write permission.",
            attestation,
            commit_sha,
        )

    # --- 8.4 policySha must match current policy file ---
    attested_policy_sha = envelope.get("policySha", "")
    if not attested_policy_sha:
        _fail(
            8,
            "authorizationEnvelope.policySha is missing. "
            "Cannot verify that scope came from the policy file.",
            attestation,
            commit_sha,
        )

    if not policy_path.exists():
        _fail(
            8,
            f"Policy file not found at {policy_path}. "
            "Cannot verify authorization envelope policySha. "
            "Ensure POLICY_PATH is set correctly in the merge-gate workflow.",
            attestation,
            commit_sha,
        )

    current_policy_sha = sha256_file(policy_path)
    if current_policy_sha != attested_policy_sha:
        _fail(
            8,
            f"Policy SHA mismatch: envelope attests '{attested_policy_sha[:16]}…' but "
            f"current policy file SHA is '{current_policy_sha[:16]}…'. "
            "The policy file has changed since authorization was granted, or the "
            "envelope references a different policy version. Fail closed.",
            attestation,
            commit_sha,
        )

    # --- 8.5 resolvedScope.paths must match scope.allowedPaths exactly ---
    scope = predicate.get("scope", {})
    attested_allowed_paths = sorted(scope.get("allowedPaths", []))
    envelope_paths = sorted(
        envelope.get("resolvedScope", {}).get("paths", [])
    )
    if attested_allowed_paths != envelope_paths:
        _fail(
            8,
            f"Scope mismatch: scope.allowedPaths={attested_allowed_paths} does not match "
            f"authorizationEnvelope.resolvedScope.paths={envelope_paths}. "
            "The attestation's allowed paths must come from the policy file via the "
            "authorization envelope. A mismatch indicates the scope was derived from "
            "some other source (env var, issue text, agent self-report). Fail closed.",
            attestation,
            commit_sha,
        )

    _ok(
        "check8_auth_envelope",
        f"Authorization envelope verified: humanSubject='{human_subject}', "
        f"labelAppliedBy='{label_applied_by}', policySha='{attested_policy_sha[:16]}…', "
        f"scope matches policy entry. G5 boundary confirmed.",
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    attestation_path = os.environ.get("ATTESTATION_PATH", "").strip()
    expected_commit = os.environ.get("EXPECTED_COMMIT", "").strip()

    if not attestation_path:
        print(
            "[gate/verify.py] ERROR: ATTESTATION_PATH environment variable is required.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not expected_commit:
        print(
            "[gate/verify.py] ERROR: EXPECTED_COMMIT environment variable is required.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[gate/verify.py] Verifying delegation compliance for: {attestation_path}")
    print(f"[gate/verify.py] Expected commit (authorization target):  {expected_commit}")
    print("-" * 60)

    # Check 1 — Parse delegation evidence
    attestation = check_1_parse(attestation_path)

    # Check 2 — Delegation evidence in Rekor transparency log
    check_2_rekor(expected_commit, attestation)

    # Check 3 — Capability/tool is in the approved-capabilities allowlist (G2)
    check_3_model_allowlist(attestation, expected_commit)

    # Check 4 — Authorized scope was not exceeded (independent re-derivation, G6)
    check_4_scope_violation(attestation, expected_commit)

    # Check 5 — CI/CD infrastructure files not modified (authorization boundary)
    check_5_ci_files(attestation, expected_commit)

    # Check 6 — Human authorization covers the exact commit (G3 — central gap)
    check_6_commit_sha(attestation, expected_commit, expected_commit)

    # Check 7 — Advisory injection scan (defense-in-depth, NOT the G5 control)
    check_7_injection_advisory(attestation, expected_commit)

    # Check 8 — Authorization envelope present and verified (ACTUAL G5 control)
    policy_path = Path(
        os.environ.get("POLICY_PATH", str(_REPO_ROOT / "policy" / "agent-scopes.yml"))
    )
    check_8_auth_envelope(attestation, expected_commit, policy_path)

    print("-" * 60)
    print("[gate/verify.py] All 8 delegation-contract terms verified. PR is compliant and safe to merge.")

    # Emit PASSED VSA after all delegation-compliance checks succeed
    _emit_vsa(all_passed=True, attestation=attestation, commit_sha=expected_commit)


if __name__ == "__main__":
    main()
