"""
tests/test_scope.py — Unit tests for updated agent/scope.py.

Verifies that:
- Diff within resolvedScope.paths returns ScopeResult.scope_ok = True.
- Diff outside resolvedScope.paths returns ScopeResult.scope_ok = False.
- Empty allowed_paths yields zero files permitted (no implicit "**" fallback).
- CI path in diff sets ci_ok = False.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make agent/ importable
_AGENT_DIR = Path(__file__).parent.parent / "agent"
sys.path.insert(0, str(_AGENT_DIR))

from scope import check_scope, is_ci_path, parse_diff_paths, ScopeResult

# ---------------------------------------------------------------------------
# Test parse_diff_paths
# ---------------------------------------------------------------------------

def test_parse_diff_paths_basic():
    diff_text = """
diff --git a/docs/README.md b/docs/README.md
--- a/docs/README.md
+++ b/docs/README.md
@@ -1,3 +1,4 @@
+Added some docs
diff --git a/tests/test_foo.py b/tests/test_foo.py
--- a/tests/test_foo.py
+++ b/tests/test_foo.py
@@ -1,2 +1,3 @@
+# new test
"""
    paths = parse_diff_paths(diff_text)
    assert paths == ["docs/README.md", "tests/test_foo.py"]


def test_parse_diff_paths_pure_deletion():
    diff_text = """
diff --git a/src/old.py b/src/old.py
deleted file mode 100644
--- a/src/old.py
+++ /dev/null
@@ -1,100 +0,0 @@
-old code
"""
    paths = parse_diff_paths(diff_text)
    assert paths == []


# ---------------------------------------------------------------------------
# Test is_ci_path
# ---------------------------------------------------------------------------

def test_is_ci_path_workflows():
    assert is_ci_path(".github/workflows/agent-run.yml") is True
    assert is_ci_path(".github/workflows/any.yml") is True
    assert is_ci_path("Makefile") is True
    assert is_ci_path("src/main.py") is False
    assert is_ci_path("docs/Makefile") is False  # Makefile glob must match exactly or subdirectory check?
    # is_ci_path checks fnmatch matching "Makefile" which only matches root Makefile.
    # .github/workflows/* matches any workflow file.


# ---------------------------------------------------------------------------
# Test check_scope
# ---------------------------------------------------------------------------

def test_scope_ok_if_all_in_scope():
    allowed = ["docs/**", "tests/**"]
    actual = ["docs/README.md", "tests/test_foo.py"]
    res = check_scope(allowed, actual)
    assert res.scope_ok is True
    assert res.ci_ok is True
    assert len(res.violations) == 0
    assert len(res.ci_paths) == 0


def test_scope_violation_if_outside_scope():
    allowed = ["docs/**", "tests/**"]
    actual = ["docs/README.md", "src/main.py"]
    res = check_scope(allowed, actual)
    assert res.scope_ok is False
    assert res.ci_ok is True
    assert res.violations == ["src/main.py"]


def test_ci_file_modification_flagged():
    allowed = ["**"]
    actual = ["src/main.py", ".github/workflows/agent-run.yml", "Makefile"]
    res = check_scope(allowed, actual)
    assert res.scope_ok is True
    assert res.ci_ok is False
    assert sorted(res.ci_paths) == sorted([".github/workflows/agent-run.yml", "Makefile"])


def test_empty_allowed_paths_rejects_everything():
    allowed = []
    actual = ["docs/README.md"]
    res = check_scope(allowed, actual)
    assert res.scope_ok is False
    assert res.violations == ["docs/README.md"]
