"""
tests/test_authorize.py — Unit tests for agent/authorize.py.

Mocks the GitHub API to test all authorization gate outcomes without
network calls. Tests cover every enumerated exit code.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import textwrap
from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import pytest
import yaml

# Make agent/ importable
_AGENT_DIR = Path(__file__).parent.parent / "agent"
sys.path.insert(0, str(_AGENT_DIR))

import authorize

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_POLICY_DIR = Path(__file__).parent.parent / "policy"
_REAL_POLICY = _POLICY_DIR / "agent-scopes.yml"
_REAL_SCHEMA = _POLICY_DIR / "agent-scopes.schema.json"


def _make_env(
    sender_type: str = "User",
    sender_login: str = "alice",
    label_name: str = "agent-task",
    label_actor: str = "alice",
    repository: str = "org/repo",
    gh_token: str = "ghs_test",
) -> dict:
    return {
        "SENDER_TYPE": sender_type,
        "SENDER_LOGIN": sender_login,
        "LABEL_NAME": label_name,
        "LABEL_ACTOR": label_actor,
        "GITHUB_REPOSITORY": repository,
        "GH_TOKEN": gh_token,
    }


def _mock_api_permission(permission: str):
    """Return a mock urlopen context manager that yields a permission response."""
    resp_data = json.dumps({"permission": permission}).encode()
    mock_resp = MagicMock()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    mock_resp.read.return_value = resp_data
    return mock_resp


def _make_policy_file(tmp_path: Path, content: str | None = None) -> Path:
    """Write a temporary policy file, defaulting to the real one's content."""
    policy_path = tmp_path / "agent-scopes.yml"
    if content is None:
        policy_path.write_text(_REAL_POLICY.read_text(), encoding="utf-8")
    else:
        policy_path.write_text(content, encoding="utf-8")
    return policy_path


# ---------------------------------------------------------------------------
# Test: sender type checks
# ---------------------------------------------------------------------------


def test_bot_sender_rejected(tmp_path):
    """SENDER_TYPE=Bot must be rejected with exit code 1."""
    env = _make_env(sender_type="Bot")
    with patch.dict(os.environ, env, clear=True):
        with pytest.raises(SystemExit) as exc:
            authorize.main()
    assert exc.value.code == 1


def test_app_sender_rejected(tmp_path):
    """SENDER_TYPE=App must be rejected with exit code 1."""
    env = _make_env(sender_type="App")
    with patch.dict(os.environ, env, clear=True):
        with pytest.raises(SystemExit) as exc:
            authorize.main()
    assert exc.value.code == 1


def test_unknown_sender_type_rejected(tmp_path):
    """Any non-User sender type must be rejected with exit code 1."""
    env = _make_env(sender_type="Organization")
    with patch.dict(os.environ, env, clear=True):
        with pytest.raises(SystemExit) as exc:
            authorize.main()
    assert exc.value.code == 1


# ---------------------------------------------------------------------------
# Test: GitHub API permission checks
# ---------------------------------------------------------------------------


def test_insufficient_permission_rejected(tmp_path, capsys):
    """Sender with 'read' permission must be rejected with exit code 2."""
    env = _make_env()
    mock_resp = _mock_api_permission("read")
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with pytest.raises(SystemExit) as exc:
                authorize.main()
    assert exc.value.code == 2


def test_no_permission_rejected(tmp_path, capsys):
    """Sender with 'none' permission must be rejected with exit code 2."""
    env = _make_env()
    mock_resp = _mock_api_permission("none")
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with pytest.raises(SystemExit) as exc:
                authorize.main()
    assert exc.value.code == 2


def test_api_404_hard_reject(tmp_path, capsys):
    """HTTP 404 from GitHub API (not a collaborator) must hard-reject with exit code 3."""
    env = _make_env()
    http_error = HTTPError(url="", code=404, msg="Not Found", hdrs={}, fp=None)
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", side_effect=http_error):
            with pytest.raises(SystemExit) as exc:
                authorize.main()
    assert exc.value.code == 3
    # Message must distinguish this from misconfiguration
    captured = capsys.readouterr()
    assert "not a repository collaborator" in captured.err.lower() or "not a collaborator" in captured.err


def test_api_403_misconfiguration_distinct_message(tmp_path, capsys):
    """HTTP 403 from GitHub API must hard-reject with exit code 4 and a loud distinct message."""
    env = _make_env()
    http_error = HTTPError(url="", code=403, msg="Forbidden", hdrs={}, fp=None)
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", side_effect=http_error):
            with pytest.raises(SystemExit) as exc:
                authorize.main()
    assert exc.value.code == 4
    captured = capsys.readouterr()
    # Must contain the distinctive misconfiguration message
    assert "authorization check misconfigured" in captured.err
    assert "token lacks permission" in captured.err


# ---------------------------------------------------------------------------
# Test: label-actor mismatch
# ---------------------------------------------------------------------------


def test_label_applied_by_different_actor_rejected(tmp_path, capsys):
    """Label applied by a different actor than the sender must be rejected with exit code 6."""
    env = _make_env(sender_login="alice", label_actor="bot-user")
    mock_resp = _mock_api_permission("write")
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with pytest.raises(SystemExit) as exc:
                authorize.main()
    assert exc.value.code == 6


def test_label_applied_by_bot_rejected(tmp_path, capsys):
    """Label applied by a bot actor (different from human sender) must be rejected."""
    env = _make_env(sender_login="alice", label_actor="dependabot[bot]")
    mock_resp = _mock_api_permission("write")
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with pytest.raises(SystemExit) as exc:
                authorize.main()
    assert exc.value.code == 6


# ---------------------------------------------------------------------------
# Test: policy file checks
# ---------------------------------------------------------------------------


def test_missing_policy_entry_fail_closed(tmp_path, capsys):
    """Label with no matching policy entry must fail closed with exit code 7."""
    env = _make_env(label_name="agent-task:nonexistent-label")
    mock_resp = _mock_api_permission("write")
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", _REAL_POLICY):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with pytest.raises(SystemExit) as exc:
                        authorize.main()
    assert exc.value.code == 7


def test_malformed_policy_file_fail_closed(tmp_path, capsys):
    """Malformed (invalid YAML) policy file must fail closed with exit code 8."""
    bad_policy = tmp_path / "bad-policy.yml"
    bad_policy.write_text("policies: {[invalid yaml", encoding="utf-8")
    env = _make_env()
    mock_resp = _mock_api_permission("write")
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", bad_policy):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with pytest.raises(SystemExit) as exc:
                        authorize.main()
    assert exc.value.code == 8


def test_policy_missing_required_field_fail_closed(tmp_path, capsys):
    """Policy file missing required fields must fail schema validation → exit code 8."""
    bad_policy = tmp_path / "bad-policy.yml"
    # Missing 'allowedPaths' in policy entry
    bad_policy.write_text(
        "policies:\n  agent-task:\n    allowedTools: [file-edit-via-diff]\n"
        "    networkPolicy:\n      egress: api-only\n      allowedEndpoints: []\n",
        encoding="utf-8",
    )
    env = _make_env()
    mock_resp = _mock_api_permission("write")
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", bad_policy):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with pytest.raises(SystemExit) as exc:
                        authorize.main()
    assert exc.value.code == 8


def test_missing_policy_file_fail_closed(tmp_path, capsys):
    """Missing policy file must fail closed with exit code 8."""
    env = _make_env()
    mock_resp = _mock_api_permission("write")
    nonexistent = tmp_path / "nonexistent.yml"
    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", nonexistent):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with pytest.raises(SystemExit) as exc:
                        authorize.main()
    assert exc.value.code == 8


# ---------------------------------------------------------------------------
# Test: happy path — all checks pass, envelope emitted
# ---------------------------------------------------------------------------


def test_happy_path_envelope_written(tmp_path, capsys):
    """Human sender with write permission, label matches policy → envelope written."""
    env = _make_env(label_name="agent-task", label_actor="alice", sender_login="alice")
    mock_resp = _mock_api_permission("write")

    envelope_file = tmp_path / "authorization-envelope.json"

    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", _REAL_POLICY):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with patch.object(authorize, "ENVELOPE_PATH", envelope_file):
                        authorize.main()

    assert envelope_file.exists(), "Envelope file must be written on success"
    envelope = json.loads(envelope_file.read_text())

    assert envelope["humanSubject"] == "alice"
    assert envelope["permissionLevelAtTrigger"] == "write"
    assert envelope["label"] == "agent-task"
    assert envelope["labelAppliedBy"] == "alice"
    assert "policySha" in envelope
    assert len(envelope["policySha"]) == 64  # SHA-256 hex
    assert "resolvedScope" in envelope
    assert "paths" in envelope["resolvedScope"]
    assert len(envelope["resolvedScope"]["paths"]) > 0


def test_happy_path_maintain_permission(tmp_path):
    """Sender with 'maintain' permission must also pass."""
    env = _make_env(label_name="agent-task")
    mock_resp = _mock_api_permission("maintain")
    envelope_file = tmp_path / "authorization-envelope.json"

    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", _REAL_POLICY):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with patch.object(authorize, "ENVELOPE_PATH", envelope_file):
                        authorize.main()

    envelope = json.loads(envelope_file.read_text())
    assert envelope["permissionLevelAtTrigger"] == "maintain"


def test_case_insensitive_label_actor_match(tmp_path):
    """Label actor match must be case-insensitive (GitHub login comparison)."""
    env = _make_env(sender_login="Alice", label_actor="alice")
    mock_resp = _mock_api_permission("write")
    envelope_file = tmp_path / "authorization-envelope.json"

    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", _REAL_POLICY):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with patch.object(authorize, "ENVELOPE_PATH", envelope_file):
                        authorize.main()  # should not raise

    assert envelope_file.exists()


def test_policy_sha_is_deterministic(tmp_path):
    """Policy SHA in envelope must match SHA-256 of the policy file."""
    env = _make_env(label_name="agent-task")
    mock_resp = _mock_api_permission("write")
    envelope_file = tmp_path / "authorization-envelope.json"

    with patch.dict(os.environ, env, clear=True):
        with patch("authorize.urlopen", return_value=mock_resp):
            with patch.object(authorize, "_POLICY_FILE", _REAL_POLICY):
                with patch.object(authorize, "_POLICY_SCHEMA_FILE", _REAL_SCHEMA):
                    with patch.object(authorize, "ENVELOPE_PATH", envelope_file):
                        authorize.main()

    envelope = json.loads(envelope_file.read_text())
    expected_sha = hashlib.sha256(_REAL_POLICY.read_bytes()).hexdigest()
    assert envelope["policySha"] == expected_sha
