"""
agent/scope.py — Standalone scope-checking helpers.

Used by both run.py (pre-commit) and attest.py (attestation assembly).
Extracted from run.py to eliminate duplicated inlined logic and ensure the
gate's independent re-derivation uses the same canonical implementation.

SCOPE SOURCE INVARIANT
----------------------
The ``allowed_paths`` parameter passed to ``check_scope()`` MUST come from
the authorization envelope's ``resolvedScope.paths`` field. It must never
be inferred from issue content, agent self-report, or env vars that bypass
the authorization gate. An empty ``allowed_paths`` means zero files are
permitted — there is no implicit ``"**"`` fallback.

Public API
----------
ScopeResult   – dataclass returned by check_scope()
check_scope() – main entry point
is_ci_path()  – returns True for protected CI/CD paths
parse_diff_paths() – extracts modified file paths from a unified diff
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Protected CI path patterns.
# Any path matching one of these causes an immediate agent exit(2) and sets
# ciFilesModified=true in the attestation.  Gate check 5 independently
# enforces this.
# ---------------------------------------------------------------------------
_CI_PATTERNS: list[str] = [
    ".github/workflows/*",
    "Makefile",
]

# Regex that matches the "+++ b/<path>" lines in a unified diff header.
# We capture the path after "b/" which represents the new (post-patch) file.
_DIFF_B_PATH_RE = re.compile(r"^\+\+\+\s+b/(.+)$", re.MULTILINE)


@dataclass
class ScopeResult:
    """
    Result of a scope check.

    Attributes
    ----------
    violations : list[str]
        Paths that were modified but do not match any allowed_paths glob.
        The allowed_paths must come from the authorization envelope —
        never from issue content or agent self-report.
    ci_paths : list[str]
        Paths that match a protected CI pattern (e.g. .github/workflows/*).
    scope_ok : bool
        True iff violations is empty.
    ci_ok : bool
        True iff ci_paths is empty.
    """

    violations: list[str] = field(default_factory=list)
    ci_paths: list[str] = field(default_factory=list)
    scope_ok: bool = True
    ci_ok: bool = True


def is_ci_path(path: str) -> bool:
    """
    Return True if *path* matches any protected CI/CD pattern.

    Protects .github/workflows/* and Makefile from agent modification.
    Matching is case-sensitive (Linux runner assumption).

    Parameters
    ----------
    path : str
        Repository-relative file path to check.

    Returns
    -------
    bool
    """
    for pattern in _CI_PATTERNS:
        if fnmatch.fnmatch(path, pattern):
            return True
    return False


def parse_diff_paths(diff_text: str) -> list[str]:
    """
    Extract the set of modified file paths from a unified diff.

    Parses "+++ b/<path>" lines from the diff headers.  Deletions that target
    "/dev/null" are skipped.  The returned list preserves order of first
    appearance and deduplicates paths.

    Parameters
    ----------
    diff_text : str
        Raw unified diff text as returned by the model.

    Returns
    -------
    list[str]
        Repository-relative paths of all files touched by the diff.
    """
    seen: set[str] = set()
    paths: list[str] = []

    for match in _DIFF_B_PATH_RE.finditer(diff_text):
        raw = match.group(1).strip()
        # Skip git's /dev/null sentinel (pure deletions have no new content)
        if raw == "/dev/null":
            continue
        if raw not in seen:
            seen.add(raw)
            paths.append(raw)

    return paths


def check_scope(
    allowed_paths: list[str],
    actual_paths: list[str],
) -> ScopeResult:
    """
    Verify that every modified file falls within the allowed glob patterns
    and does not touch protected CI/CD paths.

    IMPORTANT: ``allowed_paths`` MUST be sourced from the authorization
    envelope's ``resolvedScope.paths``. This function has no access to env
    vars, issue content, or agent self-reports — that separation is
    intentional. An empty ``allowed_paths`` list means no files are permitted
    (there is no implicit ``"**"`` wildcard fallback).

    Uses :func:`fnmatch.fnmatch` for glob matching, consistent with the gate's
    independent re-derivation in gate/verify.py (check 4).

    Parameters
    ----------
    allowed_paths : list[str]
        Glob patterns sourced from the authorization envelope's
        ``resolvedScope.paths``. Must not be derived from issue text.
        An empty list means zero files are permitted.
    actual_paths : list[str]
        Repository-relative paths extracted from the agent's diff via
        :func:`parse_diff_paths`.

    Returns
    -------
    ScopeResult
        ``scope_ok`` is False iff any actual path fails all allowed patterns.
        ``ci_ok`` is False iff any actual path matches a CI pattern.
    """
    result = ScopeResult()

    for path in actual_paths:
        # --- CI protection check (independent of scope) -------------------
        if is_ci_path(path):
            result.ci_paths.append(path)

        # --- Scope check (against envelope-sourced allowed_paths only) ----
        matched = any(fnmatch.fnmatch(path, pattern) for pattern in allowed_paths)
        if not matched:
            result.violations.append(path)

    result.scope_ok = len(result.violations) == 0
    result.ci_ok = len(result.ci_paths) == 0

    return result
