"""Caller configuration validation and effective optional-check resolution.

Trusted identity (product type, native-code flag, visibility, public context)
comes from the ruleset repository registry.  A caller configuration may add
stricter conditional checks and configure registered optional checks, but it
can never disable or downgrade mandatory or conditional requirements.
"""
from __future__ import annotations

import json
from pathlib import Path

from .report import canonical_sha256, sha256_bytes

ALLOWED_TOP_LEVEL = {
    "schema_version", "repo", "package", "product_type", "has_native_code",
    "visibility", "public_context", "corpus_required",
    "corpus_mode", "capability_matrix_required", "public_artifacts_required", "optional",
    "phases", "dependencies", "artifacts",
}
MANDATORY_KEYS = {
    "rules", "rule_overrides", "tier_overrides", "disable", "disabled",
    "downgrade", "downgrades", "mandatory", "required",
}
OPTIONAL_VALUES = {"error", "warn", "off"}
ARTIFACT_KEYS = {
    "corpus_manifest", "provider_descriptor", "schema_dir", "corpus_root",
    "observed_results", "capability_matrix", "ir", "public_artifacts",
    "artifact_manifest", "abi_evidence", "artifact_root",
}
IDENTITY_KEYS = {"product_type", "has_native_code", "visibility", "public_context"}


def _error(code, message, severity):
    return {"code": code, "message": message, "severity": severity}


def _load(path):
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return None, None, _error("CONFIG_MISSING", "configuration file is missing", "incomplete")
    except OSError as exc:
        return None, None, _error("CONFIG_INVALID", "configuration is unreadable: %s" % exc, "incomplete")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return None, None, _error("CONFIG_INVALID", "configuration is not valid UTF-8 JSON: %s" % exc, "incomplete")
    if not isinstance(data, dict):
        return None, None, _error("CONFIG_INVALID", "configuration must be a JSON object", "incomplete")
    return data, sha256_bytes(raw), None


def validate_optional_map(mapping, ruleset, phase, where, errors):
    if mapping is None:
        return {}
    if not isinstance(mapping, dict):
        errors.append(_error("CONFIG_INVALID", "%s.optional must be an object" % where, "incomplete"))
        return {}
    effective = {}
    for name, value in mapping.items():
        if name not in ruleset.optional_checks:
            if name in ruleset.rules or name in ruleset.jobs:
                errors.append(_error(
                    "MANDATORY_DISABLED",
                    "%s sets %r, which is a mandatory/conditional rule or job and cannot be configured" % (where, name),
                    "violation",
                ))
            else:
                errors.append(_error("CONFIG_INVALID", "%s has unknown option %r" % (where, name), "incomplete"))
            continue
        definition = ruleset.optional_checks[name]
        if phase not in definition.get("phases", ruleset.phases):
            errors.append(_error("CONFIG_INVALID", "optional check %r does not apply to phase %r" % (name, phase), "incomplete"))
            continue
        if value not in OPTIONAL_VALUES:
            errors.append(_error(
                "CONFIG_INVALID",
                "optional check %r must be one of error/warn/off, got %r" % (name, value),
                "incomplete",
            ))
            continue
        effective[name] = value
    return effective


def resolve_config(path, ruleset, package, phase, repo=None, corpus_mode=None):
    """Return a ConfigResult dictionary; never raises for bad caller input."""
    errors = []
    data = {}
    file_sha = None
    source = "defaults"
    if path is not None:
        data, file_sha, err = _load(path)
        source = "file"
        if err:
            errors.append(err)
            data = {}
    if not isinstance(data, dict):
        data = {}

    # 1. Unknown / forbidden top-level keys.
    for key in sorted(data):
        if key in ALLOWED_TOP_LEVEL:
            continue
        if key in MANDATORY_KEYS or key in ruleset.rules or key in ruleset.jobs:
            errors.append(_error(
                "MANDATORY_DISABLED",
                "configuration key %r attempts to disable or downgrade a mandatory/conditional check" % key,
                "violation",
            ))
        else:
            errors.append(_error("CONFIG_INVALID", "unknown configuration key %r" % key, "incomplete"))

    if "schema_version" in data and data["schema_version"] != "1.0":
        errors.append(_error("CONFIG_INVALID", "unsupported configuration schema_version", "incomplete"))

    # 2. Trusted profile.
    try:
        profile = ruleset.profile(package)
    except Exception as exc:
        errors.append(_error(getattr(exc, "code", "UNREGISTERED_REPO"), str(exc), "incomplete"))
        profile = {
            "repo": repo or ("quirewise-" + package),
            "product_type": "library", "visibility": "public",
            "has_native_code": False, "public_context": True, "baseline_package": False,
        }
    if repo is not None and profile.get("repo") != repo:
        errors.append(_error("CONFIG_INVALID", "package %r belongs to %r, not %r" % (package, profile.get("repo"), repo), "incomplete"))
    if "repo" in data and data["repo"] != profile.get("repo"):
        errors.append(_error("CONFIG_INVALID", "configuration repo %r does not match trusted repository %r" % (data["repo"], profile.get("repo")), "incomplete"))
    if "package" in data and data["package"] != package:
        errors.append(_error("CONFIG_INVALID", "configuration package %r does not match requested package %r" % (data["package"], package), "incomplete"))
    for key in IDENTITY_KEYS:
        if key in data and data[key] != profile.get(key):
            errors.append(_error(
                "MANDATORY_DISABLED",
                "configuration attempts to override trusted profile field %r (%r -> %r)" % (key, profile.get(key), data[key]),
                "violation",
            ))

    # 3. Conditional flags: caller may enable, never disable trusted requirements.
    def _flag(key, trusted_value):
        value = data.get(key)
        if value is not None and not isinstance(value, bool):
            errors.append(_error("CONFIG_INVALID", "%s must be a boolean" % key, "incomplete"))
            value = None
        if trusted_value and value is False:
            errors.append(_error(
                "MANDATORY_DISABLED",
                "configuration attempts to disable conditional mandatory check flag %s required by the trusted profile" % key,
                "violation",
            ))
        return bool(trusted_value or (value is True))

    has_native = bool(profile.get("has_native_code", False))
    public_context = bool(profile.get("public_context", False))
    corpus_required = _flag("corpus_required", bool(profile.get("corpus_required", False)))
    capability_required = _flag("capability_matrix_required", bool(profile.get("capability_matrix_required", False)))
    public_artifacts_required = _flag("public_artifacts_required", public_context)
    # Corpus mode: trusted profile default (full unless explicitly staged), caller
    # may tighten artifacts->full; attempts to weaken full->artifacts are errors.
    effective_corpus_mode = profile.get("corpus_mode", "full")
    if effective_corpus_mode not in {"artifacts", "full"}:
        errors.append(_error("RULESET_INVALID", "trusted profile has invalid corpus_mode", "incomplete"))
        effective_corpus_mode = "full"

    def _apply_mode(value, source, weakening_code):
        nonlocal effective_corpus_mode
        if value is None:
            return
        if value not in {"artifacts", "full"}:
            errors.append(_error("CONFIG_INVALID", "%s corpus_mode must be artifacts or full" % source, "incomplete"))
            return
        if value == "artifacts" and effective_corpus_mode == "full":
            errors.append(_error(weakening_code, "%s attempts to weaken corpus mode from full to artifacts" % source,
                                 "violation"))
            return
        if value == "full":
            effective_corpus_mode = "full"

    _apply_mode(data.get("corpus_mode"), "configuration", "MANDATORY_DISABLED")
    _apply_mode(corpus_mode, "command line", "CORPUS_MODE_DOWNGRADE")

    # 4. Optional checks.
    default_optional = {}
    for name, definition in ruleset.optional_checks.items():
        if phase in definition.get("phases", ruleset.phases):
            default_optional[name] = definition.get("default", "off")
    effective_optional = dict(default_optional)
    effective_optional.update(validate_optional_map(data.get("optional"), ruleset, phase, "configuration", errors))
    phases_cfg = data.get("phases", {})
    if phases_cfg is not None:
        if not isinstance(phases_cfg, dict):
            errors.append(_error("CONFIG_INVALID", "phases must be an object", "incomplete"))
        else:
            for phase_name, phase_cfg in phases_cfg.items():
                if phase_name not in ruleset.phases:
                    errors.append(_error("CONFIG_INVALID", "unknown phase %r in configuration" % phase_name, "incomplete"))
                    continue
                if not isinstance(phase_cfg, dict):
                    errors.append(_error("CONFIG_INVALID", "phases.%s must be an object" % phase_name, "incomplete"))
                    continue
                for key in phase_cfg:
                    if key != "optional":
                        errors.append(_error("CONFIG_INVALID", "unknown key %r under phases.%s" % (key, phase_name), "incomplete"))
                if phase_name == phase:
                    effective_optional.update(validate_optional_map(
                        phase_cfg.get("optional"), ruleset, phase, "phases.%s" % phase_name, errors))

    # 5. Dependencies.
    dependencies = []
    raw_dependencies = data.get("dependencies", [])
    if raw_dependencies is not None:
        if not isinstance(raw_dependencies, list):
            errors.append(_error("CONFIG_INVALID", "dependencies must be a list", "incomplete"))
        else:
            for index, entry in enumerate(raw_dependencies):
                if not isinstance(entry, dict):
                    errors.append(_error("CONFIG_INVALID", "dependencies[%d] must be an object" % index, "incomplete"))
                    continue
                unknown = set(entry) - {"package", "commit"}
                if unknown:
                    errors.append(_error("CONFIG_INVALID", "dependencies[%d] has unknown keys %s" % (index, sorted(unknown)), "incomplete"))
                dep_name = entry.get("package")
                commit = entry.get("commit")
                if not isinstance(dep_name, str) or dep_name not in ruleset.repositories:
                    errors.append(_error("UNREGISTERED_REPO", "dependency package %r is not registered" % dep_name, "incomplete"))
                    continue
                if not isinstance(commit, str) or len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
                    errors.append(_error("CONFIG_INVALID", "dependency %s commit must be a full 40-hex SHA" % dep_name, "incomplete"))
                    continue
                if entry not in dependencies:
                    dependencies.append({"package": dep_name, "commit": commit})

    # 6. Artifact paths (not part of the report/effective hash).
    artifacts = {}
    raw_artifacts = data.get("artifacts", {})
    if raw_artifacts is not None:
        if not isinstance(raw_artifacts, dict):
            errors.append(_error("CONFIG_INVALID", "artifacts must be an object", "incomplete"))
        else:
            for key, value in raw_artifacts.items():
                if key not in ARTIFACT_KEYS:
                    errors.append(_error("CONFIG_INVALID", "unknown artifacts key %r" % key, "incomplete"))
                    continue
                if key == "ir":
                    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                        errors.append(_error("CONFIG_INVALID", "artifacts.ir must be a list of paths", "incomplete"))
                        continue
                elif not isinstance(value, str):
                    errors.append(_error("CONFIG_INVALID", "artifacts.%s must be a path string" % key, "incomplete"))
                    continue
                artifacts[key] = value

    effective = {
        "package": package,
        "repo": profile.get("repo"),
        "phase": phase,
        "product_type": profile.get("product_type"),
        "visibility": profile.get("visibility"),
        "has_native_code": has_native,
        "public_context": public_context,
        "corpus_required": corpus_required,
        "capability_matrix_required": capability_required,
        "public_artifacts_required": public_artifacts_required,
        "corpus_mode": effective_corpus_mode,
        "optional": dict(sorted(effective_optional.items())),
        "dependencies": sorted(dependencies, key=lambda item: (item["package"], item["commit"])),
    }
    return {
        "source": source,
        "file_sha256": file_sha,
        "effective": effective,
        "effective_sha256": canonical_sha256(effective),
        "optional": effective_optional,
        "flags": {
            "has_native_code": has_native,
            "public_context": public_context,
            "corpus_required": corpus_required,
            "capability_matrix_required": capability_required,
            "public_artifacts_required": public_artifacts_required,
            "corpus_mode": effective_corpus_mode,
        },
        "profile": profile,
        "dependencies": dependencies,
        "artifacts": artifacts,
        "errors": errors,
    }


def report_config(result):
    return {
        "source": result["source"],
        "file_sha256": result["file_sha256"],
        "effective": result["effective"],
        "effective_sha256": result["effective_sha256"],
    }


def config_exit_code(result):
    """Map configuration errors to a fail-closed exit code."""
    codes = {0}
    for error in result.get("errors", []):
        if error["severity"] == "violation":
            codes.add(1)
        else:
            codes.add(2)
    if 2 in codes:
        return 2
    if 1 in codes:
        return 1
    return 0


def config_findings(result):
    return ["%s: %s" % (error["code"], error["message"]) for error in result.get("errors", [])]
