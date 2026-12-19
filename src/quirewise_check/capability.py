"""Capability-matrix artefact verification (ADDENDUM section 4 migrated as P15)."""
from __future__ import annotations

import json
from pathlib import Path

from . import TOOL_NAME, __version__
from .config import report_config, resolve_config
from .jsonschema_util import SchemaError, load_schema, load_validator, validate
from .paths import DEFAULT_SCHEMA_FILES, DEFAULT_SCHEMAS
from .report import build_report, make_item, sha256_bytes
from .ruleset import load_ruleset

P15_TITLE = "Capability matrix artefact truth and placeholder detection"
CAPABILITY_KEYS = ("probe", "parse", "decode", "encode", "animation", "multipage")
STATUSES = ["已实现并实测", "已实现未实测", "仅探测", "不支持", "占位"]


class CapabilityError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _read_json(path, code, label):
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        raise CapabilityError(code, "%s is missing" % label)
    except OSError as exc:
        raise CapabilityError(code, "%s is unreadable: %s" % (label, exc))
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CapabilityError(code, "%s is not valid UTF-8 JSON: %s" % (label, exc))
    return data, sha256_bytes(raw)


def run_capability(matrix, schema=None, schema_dir=None, ruleset_path=None,
                   baseline_path=None, config_path=None, phase="merge",
                   package="conformance", candidate_sha=None,
                   corpus_manifest=None, out_dir=None):
    ruleset = load_ruleset(ruleset_path, baseline_path)
    config = resolve_config(config_path, ruleset, package, phase, repo=None)
    config_errors = list(config["errors"])
    candidate = candidate_sha or "unbound"
    extra = {
        "matrix_sha256": None,
        "schema_sha256": None,
        "validator": None,
        "matrix_summary": {},
        "sample_crosscheck": {"status": "not-run"},
        "config_errors": config_errors,
    }
    findings = []
    incompletes = []
    checks = []
    details = {}

    def finish(status):
        item = make_item("P15", P15_TITLE, "conditional", status,
                         findings=findings + incompletes, checks=checks,
                         details=details, code=details.get("code"))
        return build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="capability",
            phase=phase, package=package,
            repo=config["profile"].get("repo", "quirewise-" + package),
            candidate_sha=candidate, base_sha=None,
            ruleset=ruleset.report_metadata(), config=report_config(config),
            environment={"checker": "quirewise_check.capability"}, items=[item],
            extra=extra,
        )

    if config_errors:
        mandatory = [e for e in config_errors if e["severity"] == "violation"]
        findings.extend("%s: %s" % (e["code"], e["message"]) for e in config_errors)
        if not mandatory:
            incompletes.extend(findings)
            findings = []
        details["config_errors"] = config_errors
        details["code"] = "MANDATORY_DISABLED" if mandatory else config_errors[0]["code"]
        return finish("violated" if mandatory else "incomplete")

    validator, validator_version, validator_error = load_validator()
    extra["validator"] = {"name": "jsonschema", "version": validator_version,
                          "available": validator is not None}
    if validator_error is not None:
        incompletes.append(validator_error.code + ": " + validator_error.message)
        details["code"] = validator_error.code
        return finish("incomplete")

    if schema:
        schema_path = Path(schema)
    else:
        schema_path = Path(schema_dir or DEFAULT_SCHEMAS) / DEFAULT_SCHEMA_FILES["capability"]
    try:
        schema_data, schema_sha = load_schema(schema_path)
    except SchemaError as exc:
        incompletes.append(exc.code + ": " + exc.message)
        details["code"] = exc.code
        return finish("incomplete")
    extra["schema_sha256"] = schema_sha

    try:
        matrix_data, matrix_sha = _read_json(matrix, "MATRIX_MISSING", "capability matrix")
    except CapabilityError as exc:
        incompletes.append(exc.code + ": " + exc.message)
        details["code"] = exc.code
        return finish("incomplete")
    extra["matrix_sha256"] = matrix_sha

    schema_errors = validate(matrix_data, schema_data, validator)
    checks.append({"ok": not schema_errors,
                   "detail": "capability matrix schema valid" if not schema_errors else
                   "capability matrix schema errors: %d" % len(schema_errors)})
    findings.extend("schema: " + error for error in schema_errors)

    entries = matrix_data.get("entries") if isinstance(matrix_data, dict) else None
    if not isinstance(entries, list) or not entries:
        findings.append("capability matrix has no entries")
        entries = []
    seen_formats = set()
    status_counts = {}
    for entry in entries:
        if not isinstance(entry, dict):
            findings.append("entry is not an object")
            continue
        fmt = entry.get("format")
        if fmt in seen_formats:
            findings.append("duplicate format entry %r" % fmt)
        seen_formats.add(fmt)
        overall = entry.get("overall_status")
        status_counts[str(overall)] = status_counts.get(str(overall), 0) + 1
        implemented = []
        for key in CAPABILITY_KEYS:
            capability = entry.get(key)
            if not isinstance(capability, dict):
                continue
            status = capability.get("status")
            if status == "已实现并实测":
                implemented.append(key)
            if capability.get("placeholder") is True and status not in {"占位", "不支持"}:
                findings.append("%s.%s: placeholder marked as %r" % (fmt, key, status))
        if overall == "已实现并实测":
            implemented.append("overall_status")
        evidence = entry.get("evidence")
        if implemented:
            if not isinstance(evidence, dict):
                findings.append("%s: implemented-and-tested claim lacks evidence" % fmt)
            else:
                if evidence.get("exit_code") != 0:
                    findings.append("%s: implemented-and-tested evidence exit_code is %r, expected 0" % (
                        fmt, evidence.get("exit_code")))
                if not evidence.get("test_name") or not evidence.get("command"):
                    findings.append("%s: implemented-and-tested evidence lacks test_name or command" % fmt)
                if not isinstance(evidence.get("sample_sha256"), list) or not evidence.get("sample_sha256"):
                    findings.append("%s: implemented-and-tested evidence lacks sample hashes" % fmt)
        # Placeholder rule for overall status.
        for key in CAPABILITY_KEYS:
            capability = entry.get(key)
            if isinstance(capability, dict) and capability.get("placeholder") is True:
                if overall == "已实现并实测":
                    findings.append("%s: placeholder capability cannot produce overall_status 已实现并实测" % fmt)
    extra["matrix_summary"] = {"entries": len(entries), "overall_status_counts": status_counts}
    checks.append({"ok": not any("implemented-and-tested" in f for f in findings),
                   "detail": "evidence completeness checked for %d entries" % len(entries)})

    # Optional cross-check that claimed sample hashes exist in the corpus manifest.
    if corpus_manifest:
        try:
            manifest_data, manifest_sha = _read_json(corpus_manifest, "MANIFEST_MISSING", "corpus manifest")
        except CapabilityError as exc:
            incompletes.append(exc.code + ": " + exc.message)
            manifest_data = None
        if manifest_data is not None:
            known = set()
            for item in manifest_data.get("entries", []) if isinstance(manifest_data, dict) else []:
                if isinstance(item, dict) and isinstance(item.get("sha256"), str):
                    known.add(item["sha256"])
            missing = []
            for entry in entries:
                evidence = entry.get("evidence") if isinstance(entry, dict) else None
                if not isinstance(evidence, dict):
                    continue
                for digest in evidence.get("sample_sha256", []) or []:
                    if digest not in known:
                        missing.append({"format": entry.get("format"), "sha256": digest})
                        findings.append("%s: sample hash %s is not present in the corpus manifest" % (
                            entry.get("format"), digest[:12] + "..."))
            extra["sample_crosscheck"] = {
                "status": "violated" if missing else "passed",
                "manifest_sha256": manifest_sha,
                "missing": missing,
            }
            checks.append({"ok": not missing,
                           "detail": "sample hash cross-check against corpus manifest: %d missing" % len(missing)})
    else:
        checks.append({"ok": True, "detail": "sample hash cross-check not requested (no corpus manifest)"})

    if incompletes:
        status = "incomplete"
        details["code"] = details.get("code") or "INCOMPLETE"
    elif findings:
        status = "violated"
    else:
        status = "passed"
    return finish(status)
