"""Optional jsonschema integration.

``jsonschema`` is deliberately an optional dependency: it is not required to
run the structural audit.  Schema-validating checks (corpus and capability)
must fail closed with an incomplete result when the validator or a required
schema is absent; they never silently skip schema validation.
"""
from __future__ import annotations

import json
from pathlib import Path

from .report import sha256_bytes


class SchemaError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def load_validator():
    """Return (validator_module, version, error)."""
    try:
        import jsonschema  # type: ignore
    except Exception as exc:
        return None, None, SchemaError("MISSING_VALIDATOR",
                                       "jsonschema is required for schema validation: %s" % exc)
    try:
        from importlib import metadata
        try:
            version = metadata.version("jsonschema")
        except Exception:
            version = getattr(jsonschema, "__version__", "unknown")
    except Exception:
        version = "unknown"
    if not hasattr(jsonschema, "Draft202012Validator"):
        return None, version, SchemaError("MISSING_VALIDATOR",
                                          "jsonschema installation lacks Draft202012Validator")
    return jsonschema, version, None


def load_schema(path, expected_id=None):
    path = Path(path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise SchemaError("SCHEMA_MISSING", "required schema file is missing")
    except OSError as exc:
        raise SchemaError("SCHEMA_MISSING", "schema file is unreadable: %s" % exc)
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SchemaError("SCHEMA_INVALID", "schema is not valid UTF-8 JSON: %s" % exc)
    if not isinstance(data, dict):
        raise SchemaError("SCHEMA_INVALID", "schema root must be an object")
    return data, sha256_bytes(raw)


def validate(instance, schema, validator):
    """Return a deterministic list of human-readable validation errors."""
    errors = []
    for error in validator.Draft202012Validator(schema).iter_errors(instance):
        location = "/".join(str(part) for part in error.absolute_path) or "<root>"
        errors.append("%s: %s" % (location, error.message))
    return sorted(errors)
