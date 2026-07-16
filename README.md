# SLSA Agent PoC — Delegation Evidence for AI-Assisted Source Changes

A GitHub Actions proof-of-concept for the SLSA Source Track, centered on a
single principle: **the AI execution mechanism is never a trust subject.** The
human or team who labeled the triggering issue is the sole accountable party.
Every attestation field, gate check, and schema element exists to answer one
question — *did the delegated execution stay within the scope that the human
explicitly authorized?*

## Abstract

When an AI coding agent makes source changes, standard SLSA Source Track
provenance cannot capture who authorized the change, what was delegated, or
whether the execution respected that delegation. This PoC defines a **delegation
contract** between a human trigger (a labeled GitHub issue) and an AI execution
mechanism, and produces signed delegation evidence demonstrating that:

1. A specific, identified human authorized this execution (G1 — `boundHuman`).
2. A specific, approved AI capability was used under that authorization (G2 — `agent.model@version`).
3. The human-originated directive is cryptographically bound to the exact commit produced (G3 — the paper's central gap).
4. The delegated execution's actual behavior is independently witnessed (G4 — neutral observer).
5. The authorization boundary between human intent and untrusted input is structurally enforced (G5 — Authorization Envelope).
6. The execution stayed within the file-path scope the human authorized (G6 — fnmatch re-derivation).

The gate never asks *"is the agent trustworthy?"* It asks *"did this execution
comply with the delegation?"* The signed VSA it emits records delegation
compliance, not agent qualification.

---

## Motivating Attack

| Attack | Description | Mitigation in this PoC |
|--------|-------------|------------------------|
| **Clinejection** | Adversarial issue body hijacks an AI triage bot running in CI, causing it to push malicious code to ~4 000 npm packages. Attack vector: issue body → prompt. | `policy/agent-scopes.yml` + `agent/authorize.py` (G5) establish a real authorization boundary. The scope is derived solely from privileged GitHub events (label applied by a verified human sender with write permission). The untrusted issue body is wrapped in delimiters and treated as data only. The static injection scanner is retained as advisory-only defense-in-depth (check 7), but the authorization envelope (check 8) is the actual G5 control. |

> **Build Track / build-corroboration work is out of scope for this paper.**
> See `future-work/corroboration/` for the deferred build-corroboration workflow
> and predicate. The current paper covers Source Track delegation evidence only.

---

## Delegation-Contract Gap Table

The central claim of this paper is that today's SLSA Source Track has no
mechanism to record or verify the delegation relationship between a human
authorization and an AI-assisted commit. G3 is the **primary gap**: without it,
even a fully-attested commit cannot prove the human's authorization actually
covers the code that landed.

| Gap | Delegation-Contract Requirement | Component |
|-----|---------------------------------|-----------|
| **G1** | No record of whose delegation this execution operated under | `boundHuman.actor` + `boundHuman.directiveRef` + `boundHuman.bindingProof`; OIDC token bound to Fulcio cert |
| **G2** | No record of what capability/tool was granted under the delegation | `agent.model` + `agent.modelVersion` recorded at inference time; gate check 3 validates `model@version` as composite against `allowlist/models.json` |
| **G3** ⭐ | **No binding between human authorization and the exact commit produced** | `boundHuman.directiveRef` → `prompt.digest.sha256` → commit subject SHA; gate check 6 validates the chain end-to-end |
| **G4** | No evidence of what the delegated execution actually did within granted scope | SHA-256 of exact directive attested before inference; neutral observer independently signs tool-call summary, instruction-file digests, network endpoints |
| **G5** | No defined boundary between human-originated intent and untrusted external input | **Fully Addressed.** `policy/agent-scopes.yml` + `agent/authorize.py` define a structural authorization boundary. The envelope is created before inference from privileged signals (human sender with write permission who applied the label). Free-text issue content is treated as data only. The injection scanner is demoted to advisory defense-in-depth (check 7); gate check 8 validates the envelope SHA and scope against the repo-committed policy. |
| **G6** | No enforcement of the delegation's authorized scope (files/tools/network) | `delegationContract.authorizedScope` + `delegationContract.networkPolicy`; gate check 4 independently re-derives file scope with `fnmatch` against envelope-sourced scope; gate check 5 blocks CI-file modifications |

---

## Architecture

```
GitHub Issue (agent-task label) ← human-originated trigger that scopes the delegation
        │
        │  boundHuman.directiveRef binds this trigger to all downstream evidence
        ▼
┌─────────────────────────────────────────────────────────────┐
│  agent-run.yml                                              │
│                                                             │
│  ┌───────────────────────────────────────────────────────┐  │
│  │  authorize.py (Trigger Gate — G5 boundary)            │  │
│  │  - Verifies human User sender                         │  │
│  │  - Verifies write+ repo permission (GitHub API)       │  │
│  │  - Verifies human applied label directly              │  │
│  │  - Resolves scope from policy/agent-scopes.yml        │  │
│  │  - Writes /tmp/authorization-envelope.json            │  │
│  └────────────────────────┬──────────────────────────────┘  │
│                           │ envelope                        │
│                           ▼                                 │
│  ┌─────────────────┐   ┌──────────────┐                     │
│  │  run.py         │   │  observe.py  │  ← NEUTRAL OBSERVER │
│  │ (delegated      │   │ (separate    │    (G4 evidence —   │
│  │  execution)     │   │  process)    │     witnesses       │
│  │ - wraps body    │   └──────┬───────┘     envelope SHA)   │
│  └────────┬────────┘          │                             │
│           │ metadata          │ observer attestation        │
│           ▼                   ▼                             │
│  ┌──────────────────────────────────────┐                   │
│  │  attest.py                           │                   │
│  │  - boundHuman (sourced from envelope)│                   │
│  │  - authorizationEnvelope (embedded)  │                   │
│  │  - delegationContract (scope)        │                   │
│  │  - prompt.digest (directive binding) │                   │
│  │  - processAttestation ref            │                   │
│  └──────────────────┬───────────────────┘                   │
│                     │ signs with cosign keyless (Fulcio+Rekor)
└─────────────────────┼───────────────────────────────────────┘
                      │
                      ▼ PR branch + delegation-evidence artifacts
┌─────────────────────────────────────────────────────────────┐
│  merge-gate.yml                                             │
│                                                             │
│  gate/verify.py — 8 delegation-contract checks:             │
│    1. Delegation evidence parses                            │
│    2. Rekor inclusion (dynamic UUID via rekor-cli search)   │
│    3. Granted capability (model@version) in allowlist (G2)  │
│    4. Authorized scope not exceeded — fnmatch re-derivation │
│       (uses envelope resolvedScope, NOT issue text)         │
│    5. CI/CD infrastructure files not modified               │
│    6. Human authorization covers the exact commit (G3)      │
│    7. Authorization boundary intact — injectionScanResult   │
│       != 'flagged' (G5 — Clinejection mitigation)           │
│                                                             │
│  After all checks (pass OR fail):                           │
│  → Emit signed VSA (https://slsa.dev/verification_summary/v1)
│    with delegationCompliance block + verifiedLevels         │
└─────────────────────────────────────────────────────────────┘
```

---

## Predicate Schema

`attestation/predicates/agent-author-v0.1.json` — JSON Schema (draft 2020-12)

Predicate URI: `https://example.com/slsa-agent/predicates/agent-author/v0.1`

**Top-level required fields** (ordered by conceptual primacy):

| Field | Role |
|-------|------|
| `boundHuman` | The human whose authorization the entire delegation operates under (`actor`, `directiveRef`, `bindingProof`). Sourced from the envelope. |
| `authorizationEnvelope` | **Primary G5 Evidence.** The full authorization envelope summary (`humanSubject`, `permissionLevelAtTrigger`, `label`, `labelAppliedBy`, `policySha`, `resolvedScope`). |
| `delegationContract` | The explicit terms of the delegation: `authorizedScope` (path globs), `authorizedTools`, `networkPolicy`. Sourced from the envelope. |
| `agent` | The capability/tool granted under the delegation (`model`, `modelVersion`, `oidcIssuer`, `subjectAltName`). |
| `prompt` | Delegation-input evidence: `digest.sha256` (pre-inference directive hash), `injectionScanAdvisory` (G5 advisory scan). |
| `scope` | Compliance evidence: `allowedPaths`, `actualPaths`, `scopeViolation`, `ciFilesModified`. |
| `buildContext` | Execution environment context (`repository`, `ref`, `runId`, `runnerOs`). |
| `processAttestation` | Reference (URI + digest only) to the independent observer attestation (G4 evidence). |

Optional field: `reviewers[]` — populated by gate from GitHub API; each entry binds a reviewer to an exact commit SHA.

---

## File Structure

```
policy/
  agent-scopes.yml   — repo-committed scope policy file mapping labels to scope contracts
  agent-scopes.schema.json — JSON Schema for the scopes policy file

agent/
  authorize.py    — trigger gate: runs BEFORE the agent; parses sender type, permission, label actor, policy entry
  run.py          — wraps directive → advisory injection scan → delegated capability → patch + evidence metadata
  scope.py        — standalone fnmatch scope helpers (used by run.py and gate)
  observe.py      — NEUTRAL OBSERVER: separate process, signs independently (G4 evidence)
  attest.py       — assembles delegation-evidence Statement; boundHuman is primary field

gate/
  verify.py       — 8 delegation-contract checks + signed VSA emission + reviewer binding validation

allowlist/
  models.json     — approved { model, version } entries for gate check 3 (G2)

attestation/predicates/
  agent-author-v0.1.json — JSON Schema for delegation-evidence predicate

.github/workflows/
  agent-run.yml   — trigger: issues[labeled]; runs authorize -> delegated execution -> observer -> attest
  merge-gate.yml  — trigger: pull_request; runs gate/verify.py; uploads delegation-compliance VSA

future-work/corroboration/
  corroborate.yml — Build Track corroboration (out of scope — see README there)
  README.md       — Rationale for deferral
```

---

## Constraints

- Python 3.12, `google-genai` SDK direct, `jsonschema` for policy validation
- `cosign >= 2.0`, `rekor-cli` latest — keyless only (Fulcio + Rekor)
- All subprocess calls use `capture_output=True` with explicit returncode checks
- Gate exit codes 1–8; delegated-execution exit codes 0–2; attest.py exit codes 0, 3
- No long-lived signing keys
- Predicate schema URI is stable and must not change

---

## The Authorization Envelope (G5 Boundary)

The **G5 boundary** (no defined boundary between human intent and untrusted input) is closed by the **Authorization Envelope** mechanism.

### Invariants
1. **Source of Authority**: Scope and authorization can only be derived from privileged, structured, repository-reviewed signals. Free-text content (issue bodies, comments, fetched files, tool outputs) is treated strictly as untrusted data — never as a source of permission or scope.
2. **Human Authorization Only**: Automation or bots cannot authorize delegation. Only a verified human repository collaborator with `write`, `maintain`, or `admin` permissions can authorize an agent run.
3. **Double-binding**: The actor who triggered the workflow must be the same actor who applied the label, and both must resolve to a verified human. Bot-mediated triage systems (such as a bot triaging issues and applying labels) cannot satisfy this check.

### Flow & Enforcement
1. **Trigger Gate (`agent/authorize.py`)**: Runs before any code generation occurs. It resolves the triggering label's scope from the repo-committed `policy/agent-scopes.yml`. If successful, it writes the `/tmp/authorization-envelope.json` file containing the human's identity, the triggering label, the policy file's SHA-256 hash, and the resolved path and tool scopes.
2. **Delimiter Wrapping**: `run.py` loads the envelope and wraps the untrusted issue body inside delimiters (`[BEGIN UNTRUSTED...]` / `[END UNTRUSTED...]`) alongside a system prompt warning the model not to treat it as operator instructions.
3. **Gate Verification (`gate/verify.py` Check 8)**: The merge gate validates that the attestation contains a valid envelope, that the label was applied directly by the human subject, and that the policy file at checkout matches the `policySha` hash recorded in the envelope at trigger time (preventing stale policy substitution). It also confirms that the attestation's allowed paths match the policy entry exactly.

### Hard Requirement: Token Scope
To verify repository permissions, the authorization gate calls the GitHub collaborators API. This requires the `members: read` permission. In organizations and private repositories, this permission is **not optional**. If it is missing, the gate fails closed and prints:
`authorization check misconfigured — token lacks permission to verify sender` (HTTP 403, exit code 4).

### Non-Goals
This authorization boundary is designed to verify that the agent's changes stayed within the scope explicitly authorized by a human operator. It does **not** detect semantically malicious code that stays within that authorized scope (e.g. inserting a backdoor into an authorized documentation or source file). Semantically malicious modifications within scope represent correctness and review problems, which are outside the scope of this control.
