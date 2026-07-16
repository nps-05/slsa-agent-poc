"""
agent/attest.py — Build and sign a delegation-evidence attestation (in-toto Statement).

Reads /tmp/agent-metadata.json (written by run.py), assembles a full
in-toto Statement with the delegation-evidence predicate (agent-author/v0.1),
signs it with cosign (keyless / Fulcio + Rekor), parses the Rekor log index
and entry UUID from the resulting bundle, then writes
/tmp/agent-attestation.json.

The observer attestation (produced by observe.py as a separate process) is
referenced by URI + sha256 digest in the processAttestation field — the
content is never inlined, preserving the independence guarantee (G4 evidence
of what the delegated execution actually did within granted scope).

boundHuman is populated FROM the authorization envelope's humanSubject field,
not from workflow env vars or the metadata actor field. The full
authorizationEnvelope is included as a first-class predicate field — not a
log line. This is the actual G5 artifact recording the structural boundary
between human-authorized intent and untrusted external content.

The human identified in boundHuman is the accountable party. This script
produces evidence that the delegation stayed within authorized scope — it
does not assert any form of agent trustworthiness.

Exit codes
----------
0  Success — delegation-evidence attestation written, GITHUB_OUTPUT set.
3  Authorized scope exceeded — attestation still written for audit trail
   (gate check 4 will also block merge).

GITHUB_OUTPUT keys set
-----------------------
attestation_path   Absolute path of /tmp/agent-attestation.json.
rekor_log_index    Integer Rekor transparency-log index.
scope_violation    "true" or "false".

Environment variables (injected by GitHub Actions or agent-run.yml)
-------------------------------------------------------------------
AUTHORIZATION_ENVELOPE_PATH          Path to /tmp/authorization-envelope.json
                                      written by authorize.py. Required — the
                                      attestation cannot be assembled without it.
COMMIT_SHA                    Git SHA of the commit being attested.
OBSERVER_ATTESTATION_PATH     Path to /tmp/observer-attestation.jsonl (set by observe step).
OBSERVER_REKOR_LOG_INDEX      Rekor log index from observer signing (set by observe step).
GITHUB_ACTOR                  GitHub username of the workflow actor (for bindingProof).
GITHUB_OIDC_TOKEN             Provided automatically when id-token: write is granted.
ACTIONS_ID_TOKEN_REQUEST_URL  As above (cosign reads these internally).
ACTIONS_ID_TOKEN_REQUEST_TOKEN As above.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

METADATA_PATH = Path("/tmp/agent-metadata.json")
ATTESTATION_PATH = Path("/tmp/agent-attestation.json")
PREDICATE_TYPE = "https://example.com/slsa-agent/predicates/agent-author/v0.1"

# GitHub Actions OIDC issuer (used for the agent.oidcIssuer field,
# which records the execution environment's workload identity)
OIDC_ISSUER = "https://token.actions.githubusercontent.com"


def read_metadata() -> dict:
    """Load and return the metadata dict written by run.py."""
    if not METADATA_PATH.exists():
        print(
            f"[attest.py] ERROR: {METADATA_PATH} not found. "
            "Ensure run.py completed successfully.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        return json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[attest.py] ERROR: Failed to parse {METADATA_PATH}: {exc}", file=sys.stderr)
        sys.exit(1)


def read_authorization_envelope() -> dict:
    """
    Load and return the authorization envelope written by authorize.py.

    The envelope is the authoritative source for:
    - boundHuman.actor (humanSubject)
    - authorizationEnvelope predicate field (full envelope)
    - delegationContract.authorizedScope (resolvedScope.paths)

    Exits 1 if missing or malformed — the attestation cannot be assembled
    without a valid envelope.
    """
    envelope_path = os.environ.get("AUTHORIZATION_ENVELOPE_PATH", "").strip()
    if not envelope_path:
        print(
            "[attest.py] FATAL: AUTHORIZATION_ENVELOPE_PATH is not set. "
            "authorize.py must run before attest.py.",
            file=sys.stderr,
        )
        sys.exit(1)
    path = Path(envelope_path)
    if not path.exists():
        print(
            f"[attest.py] FATAL: Authorization envelope not found at {envelope_path}.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(
            f"[attest.py] FATAL: Authorization envelope at {envelope_path} is not valid JSON: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
    return envelope


def get_fulcio_subject_alt_name() -> str:
    """
    Derive the Fulcio certificate Subject Alternative Name from Actions env vars.

    Format: https://github.com/<repo>/.github/workflows/<workflow>@<ref>
    Falls back to a generic string if env vars are absent (e.g. local testing).
    """
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    workflow = os.environ.get("GITHUB_WORKFLOW_REF", os.environ.get("GITHUB_WORKFLOW", ""))
    ref = os.environ.get("GITHUB_REF", "")

    if repository and workflow and ref:
        # Strip the repo prefix if workflow already contains it
        if workflow.startswith(repository + "/"):
            workflow = workflow[len(repository) + 1:]
        return f"https://github.com/{repository}/{workflow}@{ref}"

    return f"https://github.com/{repository}/.github/workflows/agent-run.yml@{ref}"


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 of a file's contents."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_process_attestation_ref(
    observer_path: str, observer_log_index: str
) -> dict:
    """
    Build the processAttestation reference field.

    References the observer attestation by Rekor URI and sha256 digest of the
    file — content is never inlined, preserving the independence guarantee (§4.2).

    Parameters
    ----------
    observer_path : str
        Path to /tmp/observer-attestation.jsonl written by observe.py.
    observer_log_index : str
        Rekor log index from the observer cosign signing.

    Returns
    -------
    dict with 'uri' and 'digest' keys as required by the schema.
    """
    obs_path = Path(observer_path)
    if not obs_path.exists():
        print(
            f"[attest.py] WARNING: Observer attestation not found at {observer_path}. "
            "processAttestation will reference a placeholder URI.",
            file=sys.stderr,
        )
        return {
            "uri": "rekor://rekor.sigstore.dev/unavailable",
            "digest": {"sha256": "0" * 64},
        }

    digest = sha256_file(obs_path)
    log_index = observer_log_index.strip() if observer_log_index else "0"
    rekor_uri = f"rekor://rekor.sigstore.dev/{log_index}"
    return {
        "uri": rekor_uri,
        "digest": {"sha256": digest},
    }


def build_binding_proof() -> str:
    """
    Construct the boundHuman.bindingProof URI.

    For PoC: embeds the GitHub Actions OIDC actor claim and run ID into a URI
    that can be verified against the Actions OIDC token.

    TODO: Production would use a dedicated SSO binding claim signed by the IdP,
    not a self-asserted URI constructed at run time.
    """
    actor = os.environ.get("GITHUB_ACTOR", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    oidc_issuer = "https://token.actions.githubusercontent.com"
    return (
        f"https://github.com/{actor}"
        f"?oidc_issuer={oidc_issuer}"
        f"&run_id={run_id}"
    )


def build_statement(
    metadata: dict,
    commit_sha: str,
    process_attestation_ref: dict,
    authorization_envelope: dict,
) -> dict:
    """
    Assemble a complete in-toto Statement v0.1 with the delegation-evidence predicate.

    The statement subject is the git commit SHA (encoded as a sha1 digest).
    processAttestation references the observer record by URI+digest only,
    providing evidence of what the delegated execution did within granted scope.

    CRITICAL: boundHuman.actor is populated from authorization_envelope["humanSubject"],
    not from metadata["boundHuman"]["actor"] (which was env-var-derived). The full
    authorizationEnvelope is embedded as a first-class predicate field — it is the
    actual G5 artifact, not a log entry.

    delegationContract.authorizedScope is populated from
    authorization_envelope["resolvedScope"]["paths"] (policy-file-sourced),
    not from the metadata allowedPaths (which was env-var-driven).
    """
    subject_name = (
        f"git+https://github.com/{metadata['buildContext']['repository']}"
        f"@{metadata['buildContext']['ref']}"
    )

    # Scope from envelope (policy-file-sourced), not from env var
    authorized_scope = authorization_envelope.get("resolvedScope", {}).get("paths", [])
    authorized_tools = authorization_envelope.get("resolvedScope", {}).get("tools", ["file-edit-via-diff"])
    network_policy = authorization_envelope.get("resolvedScope", {}).get("network", {})
    network_egress = network_policy.get("egress", "api-only")

    statement = {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha1": commit_sha},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            # PRIMARY: the human whose authorization this delegation operates under.
            # boundHuman.actor is sourced FROM the authorization envelope —
            # NOT from env vars or the issue author.
            "boundHuman": {
                "actor": authorization_envelope["humanSubject"],
                "directiveRef": metadata["boundHuman"]["directiveRef"],
                # bindingProof — PoC uses OIDC actor claim URI.
                # TODO: production would use a dedicated SSO binding signed by IdP.
                "bindingProof": build_binding_proof(),
            },
            # authorizationEnvelope: first-class predicate field — the actual G5 artifact.
            # Records the structural boundary: humanSubject, permission, label, labelAppliedBy,
            # and policy SHA. Gate check 8 verifies this field independently.
            "authorizationEnvelope": {
                "humanSubject": authorization_envelope.get("humanSubject", ""),
                "permissionLevelAtTrigger": authorization_envelope.get("permissionLevelAtTrigger", ""),
                "label": authorization_envelope.get("label", ""),
                "labelAppliedBy": authorization_envelope.get("labelAppliedBy", ""),
                "policySha": authorization_envelope.get("policySha", ""),
                "resolvedScope": authorization_envelope.get("resolvedScope", {}),
            },
            # delegationContract: terms sourced from the policy file via envelope.
            "delegationContract": {
                "authorizedScope": authorized_scope,
                "authorizedTools": authorized_tools,
                "networkPolicy": network_egress,
            },
            # agent: the capability/tool granted under this delegation.
            "agent": {
                "model": metadata["agent"]["model"],
                "modelVersion": metadata["agent"]["modelVersion"],
                "oidcIssuer": OIDC_ISSUER,
                "subjectAltName": get_fulcio_subject_alt_name(),
            },
            "prompt": {
                "digest": metadata["prompt"]["digest"],
                # Renamed from injectionScanResult to injectionScanAdvisory.
                # The scan is defense-in-depth only — NOT the G5 control.
                # Gate check 7 blocks 'flagged' as a secondary defense layer.
                # Gate check 8 (authorization envelope) is the actual G5 boundary.
                "injectionScanAdvisory": metadata["prompt"].get(
                    "injectionScanAdvisory",
                    # Backward compat: fall back to old field name if present
                    metadata["prompt"].get("injectionScanResult", "unknown")
                ),
            },
            "scope": {
                "allowedPaths": metadata["scope"]["allowedPaths"],
                "actualPaths": metadata["scope"]["actualPaths"],
                "scopeViolation": metadata["scope"]["scopeViolation"],
                "ciFilesModified": metadata["scope"]["ciFilesModified"],
            },
            "buildContext": {
                "repository": metadata["buildContext"]["repository"],
                "ref": metadata["buildContext"]["ref"],
                "runId": metadata["buildContext"]["runId"],
                "runnerOs": metadata["buildContext"]["runnerOs"],
            },
            # processAttestation: reference to observer attestation — URI + digest only,
            # content never inlined (independence guarantee, G4 evidence).
            "processAttestation": process_attestation_ref,
            # reviewers: initialised empty; gate/verify.py populates from GitHub API
            # to bind human review approval to the exact commit.
            "reviewers": [],
        },
    }
    return statement


def sign_with_cosign(predicate: dict, predicate_type: str) -> dict:
    """
    Sign the predicate blob with cosign (keyless / Fulcio + Rekor).

    Uses `cosign attest-blob` which:
      1. Obtains a Fulcio certificate via the GitHub Actions OIDC token.
      2. Signs the predicate blob.
      3. Records the signature in Rekor.
      4. Writes a Sigstore bundle JSON.

    Parameters
    ----------
    predicate : dict
        The in-toto Statement (including subject + predicate).
    predicate_type : str
        The predicate type URI to pass to cosign.

    Returns
    -------
    dict
        Parsed Sigstore bundle JSON containing rekorLogIndex and tlogEntries.
    """
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, encoding="utf-8"
    ) as pred_file:
        json.dump(predicate, pred_file, indent=2)
        pred_path = pred_file.name

    bundle_path = "/tmp/cosign-bundle.json"

    cmd = [
        "cosign",
        "attest-blob",
        "--predicate", pred_path,
        "--type", predicate_type,
        "--bundle", bundle_path,
        "--new-bundle-format",
        "--yes",           # non-interactive: accept Fulcio ToS
        pred_path,         # blob to attest (we attest the predicate file itself)
    ]

    print(f"[attest.py] Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print(f"[attest.py] cosign stdout:\n{result.stdout}", file=sys.stderr)
        print(f"[attest.py] cosign stderr:\n{result.stderr}", file=sys.stderr)
        print(
            f"[attest.py] ERROR: cosign exited with code {result.returncode}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"[attest.py] cosign stdout:\n{result.stdout}")

    # Parse the Sigstore bundle written by cosign
    try:
        bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"[attest.py] ERROR: Failed to read cosign bundle: {exc}", file=sys.stderr)
        sys.exit(1)

    return bundle


def parse_rekor_info(bundle: dict) -> tuple[int, str]:
    """
    Extract the Rekor log index and entry UUID from a Sigstore bundle.

    The bundle schema (Sigstore bundle v0.2+) stores Rekor entries under
    ``verificationMaterial.tlogEntries[0]``.

    Parameters
    ----------
    bundle : dict
        Parsed Sigstore bundle JSON from cosign.

    Returns
    -------
    (log_index, entry_uuid) : (int, str)
    """
    try:
        tlog_entries = bundle["verificationMaterial"]["tlogEntries"]
        entry = tlog_entries[0]
        log_index = int(entry["logIndex"])
        entry_uuid = entry.get("logEntryId", entry.get("uuid", ""))
        return log_index, entry_uuid
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        print(
            f"[attest.py] WARNING: Could not parse Rekor info from bundle: {exc}. "
            "Falling back to -1 / empty UUID.",
            file=sys.stderr,
        )
        return -1, ""


def set_github_output(key: str, value: str) -> None:
    """Write a key=value pair to $GITHUB_OUTPUT (Actions step output)."""
    github_output = os.environ.get("GITHUB_OUTPUT", "")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")
    else:
        # Local / non-Actions execution: just print
        print(f"[attest.py] GITHUB_OUTPUT: {key}={value}")


def main() -> None:
    # ------------------------------------------------------------------
    # 1. Read metadata from run.py
    # ------------------------------------------------------------------
    metadata = read_metadata()

    commit_sha = os.environ.get("COMMIT_SHA", "").strip()
    if not commit_sha:
        print(
            "[attest.py] ERROR: COMMIT_SHA environment variable is required.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Read observer attestation info set by the observe step.
    observer_attestation_path = os.environ.get("OBSERVER_ATTESTATION_PATH", "").strip()
    observer_rekor_log_index = os.environ.get("OBSERVER_REKOR_LOG_INDEX", "0").strip()

    if not observer_attestation_path:
        print(
            "[attest.py] WARNING: OBSERVER_ATTESTATION_PATH not set. "
            "processAttestation will use a placeholder. "
            "Ensure observe.py ran before attest.py.",
            file=sys.stderr,
        )

    # ------------------------------------------------------------------
    # 2. Build the processAttestation reference (URI + digest, no inline)
    # ------------------------------------------------------------------
    process_attestation_ref = build_process_attestation_ref(
        observer_attestation_path, observer_rekor_log_index
    )
    print(
        f"[attest.py] processAttestation ref: "
        f"uri={process_attestation_ref['uri']} "
        f"sha256={process_attestation_ref['digest']['sha256'][:16]}…"
    )

    # ------------------------------------------------------------------
    # 3. Assemble in-toto Statement
    # ------------------------------------------------------------------
    # Read authorization envelope (required — boundHuman and scope source)
    authorization_envelope = read_authorization_envelope()
    print(
        f"[attest.py] Authorization envelope loaded — "
        f"humanSubject={authorization_envelope.get('humanSubject', '')!r} "
        f"label={authorization_envelope.get('label', '')!r}"
    )

    statement = build_statement(metadata, commit_sha, process_attestation_ref, authorization_envelope)

    # ------------------------------------------------------------------
    # 4. Sign with cosign (keyless)
    # ------------------------------------------------------------------
    print("[attest.py] Signing attestation with cosign (keyless)…")
    bundle = sign_with_cosign(statement, PREDICATE_TYPE)
    log_index, entry_uuid = parse_rekor_info(bundle)
    print(f"[attest.py] Rekor log index: {log_index}, entry UUID: {entry_uuid}")

    # ------------------------------------------------------------------
    # 5. Compose and write the final attestation JSON
    # ------------------------------------------------------------------
    attestation = {
        "statement": statement,
        "bundle": bundle,
        "rekorLogIndex": log_index,
        "rekorEntryUUID": entry_uuid,
    }
    ATTESTATION_PATH.write_text(json.dumps(attestation, indent=2), encoding="utf-8")
    print(f"[attest.py] Attestation written to {ATTESTATION_PATH}")

    # ------------------------------------------------------------------
    # 6. Set GITHUB_OUTPUT
    # ------------------------------------------------------------------
    scope_violation = metadata["scope"]["scopeViolation"]
    set_github_output("attestation_path", str(ATTESTATION_PATH))
    set_github_output("rekor_log_index", str(log_index))
    set_github_output("scope_violation", str(scope_violation).lower())

    # ------------------------------------------------------------------
    # 7. Exit 3 on authorized-scope exceedance (gate check 4 will also block,
    #    but the workflow can use the output to branch or annotate the PR)
    # ------------------------------------------------------------------
    if scope_violation:
        print(
            "[attest.py] Authorized scope was exceeded — recorded in delegation evidence. "
            "Gate check 4 will reject this PR.",
            file=sys.stderr,
        )
        sys.exit(3)


if __name__ == "__main__":
    main()
