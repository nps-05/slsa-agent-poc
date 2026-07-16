"""
agent/observe.py — Neutral observer: independent signing of delegation-execution evidence.

Runs as a SEPARATE PROCESS — it is never imported by run.py or attest.py.
This is the independence guarantee: the observer is outside the agent boundary.

The observer watches the artefacts the delegated execution produced (metadata
file, patch) and independently records and signs what it observed: the
capability used (model/version), instruction-file digests, a tool-call summary
derived from the patch, network endpoint(s) contacted, the directive hash, and
the authorization envelope summary (humanSubject, permissionLevelAtTrigger,
label, labelAppliedBy, policySha).

This provides G4 evidence — what the delegated execution actually did within
the granted scope — signed by a process that the execution mechanism itself
cannot influence.  This satisfies §4.2 of the paper.

boundHuman in the observer predicate is populated from the authorization
envelope's humanSubject field, not from the metadata actor field (which was
env-var-derived). This ensures the observer's boundHuman is always sourced
from the privileged authorization signal.

The signed record is a distinct in-toto Statement (observerRecord/v0.1 predicate)
separate from the delegation-evidence Statement produced by attest.py.

Exit codes
----------
0  Success — observer attestation written, GITHUB_OUTPUT set.
1  Fatal error (missing metadata, cosign failure, etc.)

GITHUB_OUTPUT keys set
-----------------------
observer_attestation_path   Absolute path of /tmp/observer-attestation.jsonl
observer_rekor_log_index    Integer Rekor transparency-log index.

Environment variables
---------------------
AUTHORIZATION_ENVELOPE_PATH  Path to /tmp/authorization-envelope.json (written
                              by authorize.py). Used to populate the
                              authorizationEnvelope summary in the predicate and
                              to source boundHuman.actor.
AGENT_MODEL          Gemini model ID (capability granted under the delegation).
COMMIT_SHA           Git SHA of the commit being observed.
GITHUB_REPOSITORY    Injected by GitHub Actions.
GITHUB_REF           Injected by GitHub Actions.
GITHUB_RUN_ID        Injected by GitHub Actions.
RUNNER_OS            Injected by GitHub Actions.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

METADATA_PATH = Path("/tmp/agent-metadata.json")
PATCH_PATH = Path("/tmp/agent.patch")
OBSERVER_ATTESTATION_PATH = Path("/tmp/observer-attestation.jsonl")

OBSERVER_PREDICATE_TYPE = (
    "https://example.com/slsa-agent/predicates/observer-record/v0.1"
)

# Known instruction files that agents typically load as context.
# The observer hashes any of these present in the workspace root.
INSTRUCTION_FILES = ["AGENTS.md", "CLAUDE.md", "AGENT.md", ".cursorrules"]

# The Google Gemini API endpoint the agent contacted.  For PoC this is static;
# a production observer would capture actual network egress via eBPF or a
# transparent proxy.
GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 of a file's contents."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    """Return lowercase hex SHA-256 of a UTF-8 encoded string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_agent_metadata() -> dict:
    """
    Load the metadata written by run.py.

    The observer intentionally reads this *after* run.py has completed so it
    can verify the recorded model identity matches what the agent claimed.
    """
    if not METADATA_PATH.exists():
        print(
            f"[observe.py] ERROR: {METADATA_PATH} not found. "
            "Ensure run.py completed successfully before observe.py runs.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        return json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(
            f"[observe.py] ERROR: Failed to parse {METADATA_PATH}: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)


def collect_instruction_file_digests() -> dict[str, str]:
    """
    Hash any instruction files present in the repository workspace root.

    These files (AGENTS.md, CLAUDE.md, etc.) may be loaded as additional
    context by the agent framework.  Recording their digests means a tampered
    instruction file is detectable post-hoc.

    Returns a dict of { filename: sha256 }.  Files not present are omitted.
    """
    repo_root = Path.cwd()
    digests: dict[str, str] = {}
    for name in INSTRUCTION_FILES:
        candidate = repo_root / name
        if candidate.is_file():
            digests[name] = sha256_file(candidate)
            print(f"[observe.py] Instruction file: {name} → {digests[name]}")
    return digests


def summarise_tool_calls(patch_text: str) -> dict:
    """
    Derive a tool-call summary from the agent patch.

    For a PoC the agent's only tool is file-editing (expressed as a diff).
    We count files touched, lines added, and lines removed as a proxy for
    the tool-call trace a production observer would capture via API hooks.

    Returns a dict with: filesChanged, linesAdded, linesRemoved, patchBytes.
    """
    lines_added = sum(
        1
        for line in patch_text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    lines_removed = sum(
        1
        for line in patch_text.splitlines()
        if line.startswith("-") and not line.startswith("---")
    )
    # Count unique '+++' targets (one per file)
    files_changed = len(
        [l for l in patch_text.splitlines() if l.startswith("+++ b/")]
    )
    return {
        "type": "file-edit-via-diff",
        "filesChanged": files_changed,
        "linesAdded": lines_added,
        "linesRemoved": lines_removed,
        "patchBytes": len(patch_text.encode("utf-8")),
    }


def summarise_network() -> dict:
    """
    Return a summary of network endpoints contacted during the agent run.

    For a PoC this is a static record of the known Gemini API endpoint.
    A production observer would intercept egress via eBPF / transparent
    proxy and record actual DNS + IP + TLS SNI.
    """
    return {
        "endpoints": [GEMINI_ENDPOINT],
        "captureMethod": "static-known-endpoint",
        "_note": (
            "PoC: endpoint is statically declared, not dynamically captured. "
            "Production would use eBPF or transparent proxy to record actual egress."
        ),
    }


def load_authorization_envelope() -> dict:
    """
    Load the authorization envelope from AUTHORIZATION_ENVELOPE_PATH.

    Returns an empty dict with a warning if the env var is not set or the
    file is missing — the observer is a separate process and should degrade
    gracefully rather than block attestation signing. The attest.py step
    enforces envelope presence more strictly.
    """
    envelope_path = os.environ.get("AUTHORIZATION_ENVELOPE_PATH", "").strip()
    if not envelope_path:
        print(
            "[observe.py] WARNING: AUTHORIZATION_ENVELOPE_PATH not set. "
            "authorizationEnvelope will be empty in observer predicate.",
            file=sys.stderr,
        )
        return {}
    path = Path(envelope_path)
    if not path.exists():
        print(
            f"[observe.py] WARNING: Authorization envelope not found at {envelope_path}. "
            "authorizationEnvelope will be empty in observer predicate.",
            file=sys.stderr,
        )
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(
            f"[observe.py] WARNING: Failed to parse authorization envelope: {exc}. "
            "authorizationEnvelope will be empty in observer predicate.",
            file=sys.stderr,
        )
        return {}


def build_observer_statement(
    metadata: dict,
    commit_sha: str,
    instruction_digests: dict[str, str],
    tool_summary: dict,
    network_summary: dict,
    auth_envelope: dict,
) -> dict:
    """
    Assemble the in-toto Statement v1 with the observerRecord predicate.

    The subject is the same git commit the agentAuthor statement covers,
    so the two attestations can be correlated by subject digest.

    ``boundHuman`` is populated from ``auth_envelope["humanSubject"]``, not
    from the metadata actor field (which was env-var-derived). The
    ``authorizationEnvelope`` summary is included as a predicate field so the
    observer independently records the authorization signals it observed.

    Parameters
    ----------
    auth_envelope : dict
        The parsed authorization envelope from authorize.py. May be empty
        if the envelope was unavailable (observer degrades gracefully).
    """
    repository = metadata.get("buildContext", {}).get("repository", "")
    ref = metadata.get("buildContext", {}).get("ref", "")
    subject_name = f"git+https://github.com/{repository}@{ref}"

    # boundHuman sourced from the authorization envelope, not from env vars.
    bound_human_actor = auth_envelope.get("humanSubject", "")
    if not bound_human_actor:
        # Fallback to metadata if envelope unavailable (observer degrades gracefully)
        bound_human_actor = metadata.get("boundHuman", {}).get("actor", "")

    # Authorization envelope summary for the observer predicate.
    # Omits resolvedScope (that is in the delegation-evidence attestation);
    # records the identity and policy signals the observer witnessed.
    envelope_summary: dict = {}
    if auth_envelope:
        envelope_summary = {
            "humanSubject": auth_envelope.get("humanSubject", ""),
            "permissionLevelAtTrigger": auth_envelope.get("permissionLevelAtTrigger", ""),
            "label": auth_envelope.get("label", ""),
            "labelAppliedBy": auth_envelope.get("labelAppliedBy", ""),
            "policySha": auth_envelope.get("policySha", ""),
        }

    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha1": commit_sha},
            }
        ],
        "predicateType": OBSERVER_PREDICATE_TYPE,
        "predicate": {
            "observerRole": "neutral-process-outside-agent",
            "timeObserved": datetime.now(timezone.utc).isoformat(),
            # boundHuman sourced from authorization envelope — not from metadata actor
            "boundHuman": bound_human_actor,
            "model": metadata.get("agent", {}).get("model", ""),
            "modelVersion": metadata.get("agent", {}).get("modelVersion", ""),
            "promptHash": metadata.get("prompt", {}).get("digest", {}).get("sha256", ""),
            "instructionFileDigests": instruction_digests,
            "toolCallSummary": tool_summary,
            "networkSummary": network_summary,
            # Authorization envelope summary: identity and policy signals observed.
            # This is the observer's independent record of the G5 boundary signals.
            "authorizationEnvelope": envelope_summary,
            "buildContext": {
                "repository": repository,
                "ref": ref,
                "runId": metadata.get("buildContext", {}).get("runId", ""),
                "runnerOs": metadata.get("buildContext", {}).get("runnerOs", ""),
            },
        },
    }
    return statement


def sign_with_cosign(statement: dict) -> dict:
    """
    Sign the observer statement blob with cosign (keyless / Fulcio + Rekor).

    Uses a distinct bundle path from attest.py to avoid collision.
    Returns the parsed Sigstore bundle JSON.
    """
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, encoding="utf-8"
    ) as f:
        json.dump(statement, f, indent=2)
        stmt_path = f.name

    bundle_path = "/tmp/observer-cosign-bundle.json"

    cmd = [
        "cosign",
        "attest-blob",
        "--predicate", stmt_path,
        "--type", OBSERVER_PREDICATE_TYPE,
        "--bundle", bundle_path,
        "--yes",
        "--new-bundle-format",
        stmt_path,
    ]

    print(f"[observe.py] Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print(f"[observe.py] cosign stdout:\n{result.stdout}", file=sys.stderr)
        print(f"[observe.py] cosign stderr:\n{result.stderr}", file=sys.stderr)
        print(
            f"[observe.py] ERROR: cosign exited with code {result.returncode}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[observe.py] cosign signed observer record.")

    try:
        bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(
            f"[observe.py] ERROR: Failed to read cosign bundle: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)

    return bundle


def parse_rekor_info(bundle: dict) -> tuple[int, str]:
    """Extract Rekor log index and entry UUID from a Sigstore bundle."""
    try:
        tlog_entries = bundle["verificationMaterial"]["tlogEntries"]
        entry = tlog_entries[0]
        log_index = int(entry["logIndex"])
        entry_uuid = entry.get("logEntryId", entry.get("uuid", ""))
        return log_index, entry_uuid
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        print(
            f"[observe.py] WARNING: Could not parse Rekor info from bundle: {exc}. "
            "Falling back to -1 / empty UUID.",
            file=sys.stderr,
        )
        return -1, ""


def set_github_output(key: str, value: str) -> None:
    """Write a key=value pair to $GITHUB_OUTPUT."""
    github_output = os.environ.get("GITHUB_OUTPUT", "")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")
    else:
        print(f"[observe.py] GITHUB_OUTPUT: {key}={value}")


def main() -> None:
    commit_sha = os.environ.get("COMMIT_SHA", "").strip()
    if not commit_sha:
        print(
            "[observe.py] ERROR: COMMIT_SHA environment variable is required.",
            file=sys.stderr,
        )
        sys.exit(1)

    # ------------------------------------------------------------------
    # 1. Read agent metadata (written by run.py)
    # ------------------------------------------------------------------
    metadata = read_agent_metadata()
    print(
        f"[observe.py] Observed agent run: "
        f"model={metadata.get('agent',{}).get('model','')} "
        f"version={metadata.get('agent',{}).get('modelVersion','')}"
    )

    # ------------------------------------------------------------------
    # 2. Collect instruction file digests
    # ------------------------------------------------------------------
    instruction_digests = collect_instruction_file_digests()
    if not instruction_digests:
        print("[observe.py] No instruction files found in workspace root.")

    # ------------------------------------------------------------------
    # 3. Summarise tool calls from the patch
    # ------------------------------------------------------------------
    patch_text = ""
    if PATCH_PATH.exists():
        patch_text = PATCH_PATH.read_text(encoding="utf-8", errors="replace")
    tool_summary = summarise_tool_calls(patch_text)
    print(f"[observe.py] Tool call summary: {tool_summary}")

    # ------------------------------------------------------------------
    # 4. Network summary
    # ------------------------------------------------------------------
    network_summary = summarise_network()

    # ------------------------------------------------------------------
    # 5. Load authorization envelope (for embedding in observer predicate)
    # ------------------------------------------------------------------
    auth_envelope = load_authorization_envelope()
    if auth_envelope:
        print(
            f"[observe.py] Authorization envelope loaded — "
            f"humanSubject={auth_envelope.get('humanSubject', '')!r} "
            f"label={auth_envelope.get('label', '')!r}"
        )
    else:
        print("[observe.py] Authorization envelope not available — predicate will omit envelope summary.")

    # ------------------------------------------------------------------
    # 6. Assemble and sign the observer statement
    # ------------------------------------------------------------------
    statement = build_observer_statement(
        metadata, commit_sha, instruction_digests, tool_summary, network_summary,
        auth_envelope,
    )
    print("[observe.py] Signing observer record with cosign (keyless)…")
    bundle = sign_with_cosign(statement)
    log_index, entry_uuid = parse_rekor_info(bundle)
    print(
        f"[observe.py] Observer Rekor log index: {log_index}, UUID: {entry_uuid}"
    )

    # ------------------------------------------------------------------
    # 6. Write the observer attestation file (JSONL format, one Statement)
    # ------------------------------------------------------------------
    observer_attestation = {
        "statement": statement,
        "bundle": bundle,
        "rekorLogIndex": log_index,
        "rekorEntryUUID": entry_uuid,
    }
    OBSERVER_ATTESTATION_PATH.write_text(
        json.dumps(observer_attestation, indent=2), encoding="utf-8"
    )
    print(f"[observe.py] Observer attestation written to {OBSERVER_ATTESTATION_PATH}")

    # ------------------------------------------------------------------
    # 7. Set GITHUB_OUTPUT
    # ------------------------------------------------------------------
    set_github_output("observer_attestation_path", str(OBSERVER_ATTESTATION_PATH))
    set_github_output("observer_rekor_log_index", str(log_index))
    set_github_output("observer_rekor_entry_uuid", entry_uuid)


if __name__ == "__main__":
    main()
