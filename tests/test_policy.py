"""
tests/test_policy.py — Unit tests for policy loading and schema validation.

Verifies that:
- Valid policy file matches the schema.
- Invalid configurations (missing required fields, empty allowedPaths) fail validation.
- Valid YAML with wrong structure fails.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

# Make agent/ importable so we can use its schema validation logic
_AGENT_DIR = Path(__file__).parent.parent / "agent"
sys.path.insert(0, str(_AGENT_DIR))

import authorize

_REPO_ROOT = Path(__file__).parent.parent
_SCHEMA_PATH = _REPO_ROOT / "policy" / "agent-scopes.schema.json"


def _load_schema() -> dict:
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Test Schema Validation
# ---------------------------------------------------------------------------

def test_schema_valid_real_policy():
    """The real policy file must be valid against the schema."""
    schema = _load_schema()
    policy_text = (_REPO_ROOT / "policy" / "agent-scopes.yml").read_text(encoding="utf-8")
    policy_doc = yaml.safe_load(policy_text)
    jsonschema.validate(instance=policy_doc, schema=schema)


def test_schema_rejects_empty_policies():
    """Policy must have policies property and at least one policy entry."""
    schema = _load_schema()
    bad_doc = {"policies": {}}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad_doc, schema=schema)


def test_schema_rejects_missing_allowed_paths():
    """A policy entry must contain allowedPaths."""
    schema = _load_schema()
    bad_doc = {
        "policies": {
            "agent-task": {
                "allowedTools": ["file-edit-via-diff"],
                "networkPolicy": {
                    "egress": "none",
                    "allowedEndpoints": []
                }
            }
        }
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad_doc, schema=schema)


def test_schema_rejects_empty_allowed_paths():
    """allowedPaths must have at least 1 item."""
    schema = _load_schema()
    bad_doc = {
        "policies": {
            "agent-task": {
                "allowedPaths": [],
                "allowedTools": ["file-edit-via-diff"],
                "networkPolicy": {
                    "egress": "none",
                    "allowedEndpoints": []
                }
            }
        }
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad_doc, schema=schema)


def test_schema_rejects_invalid_network_egress():
    """networkPolicy.egress must be one of the enum values."""
    schema = _load_schema()
    bad_doc = {
        "policies": {
            "agent-task": {
                "allowedPaths": ["docs/**"],
                "allowedTools": ["file-edit-via-diff"],
                "networkPolicy": {
                    "egress": "invalid-enum-value",
                    "allowedEndpoints": []
                }
            }
        }
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad_doc, schema=schema)
