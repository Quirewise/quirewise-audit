"""Generic corpus, protocol and result verification (G08 handoff migration).

Contract highlights:
  * manifest, IR and provider schemas are mandatory when their inputs are
    present; a missing validator or schema is an incomplete check (exit 2),
    never a silently skipped check;
  * negative cases must observe an acceptable rejection category; a bare
    non-zero exit (especially unsupported/internal/resource/crash/timeout) is
    not proof that the expected corruption path ran;
  * skipped, excluded, unavailable, not-run and timed-out work is reported
    explicitly and cannot be counted as passed;
  * reports reference inputs by SHA-256, not by local absolute path.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import TOOL_NAME, __version__
from .config import report_config, resolve_config
from .jsonschema_util import SchemaError, load_schema, load_validator, validate
from .paths import DEFAULT_SCHEMA_FILES, DEFAULT_SCHEMAS
from .report import (
    build_report, make_item, resolve_verdict, sha256_bytes, sha256_file,
    write_outputs,
)
from .ruleset import load_ruleset

P16_TITLE = "Generic corpus manifest, protocol and result verification"


class CorpusError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _read_json(path, code, label):
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        raise CorpusError(code, "%s is missing" % label)
    except OSError as exc:
        raise CorpusError(code, "%s is unreadable: %s" % (label, exc))
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CorpusError(code, "%s is not valid UTF-8 JSON: %s" % (label, exc))
    return data, sha256_bytes(raw)


def _forbidden_keys(value, forbidden, path=""):
    hits = []
    if isinstance(value, dict):
        for key, item in value.items():
            child = "%s.%s" % (path, key) if path else key
            if key in forbidden:
                hits.append(child)
            hits.extend(_forbidden_keys(item, forbidden, child))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            hits.extend(_forbidden_keys(item, forbidden, "%s[%d]" % (path, index)))
    return hits


def _license_policy(ruleset):
    return ruleset.data.get("license_policy", {})


def _normalise_observed_entry(entry):
    """Support both the compact result schema and G08-style per-case records."""
    if not isinstance(entry, dict):
        return None
    item = {
        "id": entry.get("id") or entry.get("name"),
        "status": entry.get("status"),
        "read": entry.get("read"),
        "repair": entry.get("repair"),
        "conversions": entry.get("conversions", {}),
    }
    if item["read"] is None and "read_ok" in entry:
        item["read"] = {"status": "ok" if entry["read_ok"] else "error",
                        "exit_code": entry.get("read_exit_code"),
                        "category": entry.get("read_category")}
    if item["repair"] is None and "repair_ok" in entry:
        item["repair"] = {"status": "ok" if entry["repair_ok"] else "error",
                          "exit_code": entry.get("repair_exit_code"),
                          "category": entry.get("repair_category")}
    if item["id"] and not item["conversions"]:
        item["conversions"] = entry.get("convert", {}) or {}
    return item


def _evaluate_results(entries, observed, provider_formats, policy, excluded_formats):
    corpus_policy = policy.get("corpus_policy", {})
    acceptable = set(corpus_policy.get("acceptable_negative_categories", []))
    incomplete_categories = set(corpus_policy.get("incomplete_result_categories",
                                                  ["unsupported", "internal", "resource", "crash", "timeout"]))
    results = {}
    for raw in observed.get("results", []) or []:
        item = _normalise_observed_entry(raw)
        if item and item.get("id"):
            results[item["id"]] = item
    manifest_ids = {entry.get("id") for entry in entries}
    violations = []
    incompletes = []
    excluded = []
    skipped = []
    unavailable = []
    not_run = []
    cases = []
    for entry in entries:
        entry_id = entry.get("id")
        fmt = entry.get("format")
        if fmt in excluded_formats:
            excluded.append({"id": entry_id, "format": fmt, "reason": "excluded by --exclude-format"})
            cases.append({"id": entry_id, "format": fmt, "status": "excluded",
                          "checks": [{"ok": False, "detail": "format excluded; not executed"}]})
            continue
        result = results.get(entry_id)
        if result is None:
            not_run.append({"id": entry_id, "reason": "no observed result"})
            cases.append({"id": entry_id, "format": fmt, "status": "not-run",
                          "checks": [{"ok": False, "detail": "not executed; no observed result"}]})
            incompletes.append("%s: no observed result" % entry_id)
            continue
        entry_status = result.get("status")
        checks = []
        case_violations = []
        case_incompletes = []
        if entry_status in {"skipped", "unavailable", "timeout", "not-run", "excluded"}:
            bucket = {"skipped": skipped, "unavailable": unavailable, "timeout": not_run,
                      "not-run": not_run, "excluded": excluded}[entry_status]
            bucket.append({"id": entry_id, "reason": "observed status %s" % entry_status})
            cases.append({"id": entry_id, "format": fmt, "status": entry_status,
                          "checks": [{"ok": False, "detail": "observed status %s" % entry_status}]})
            incompletes.append("%s: observed status %s" % (entry_id, entry_status))
            continue

        expect = entry.get("expect", {}) or {}
        read_ok = expect.get("read_ok")
        read = result.get("read")
        if read_ok is True:
            if not isinstance(read, dict):
                case_incompletes.append("%s: read result missing" % entry_id)
                checks.append({"ok": False, "detail": "read result missing"})
            elif read.get("status") == "ok" and read.get("exit_code") == 0:
                checks.append({"ok": True, "detail": "read succeeded"})
            else:
                case_violations.append("%s: expected successful read, observed %s/%s" % (
                    entry_id, read.get("status"), read.get("exit_code")))
                checks.append({"ok": False, "detail": "expected successful read"})
        elif read_ok is False:
            if not isinstance(read, dict):
                case_incompletes.append("%s: read result missing" % entry_id)
                checks.append({"ok": False, "detail": "read result missing"})
            else:
                status = read.get("status")
                exit_code = read.get("exit_code")
                category = read.get("category")
                if status == "ok" or exit_code == 0:
                    case_violations.append("%s: negative case was accepted (status=%s exit=%s)" % (
                        entry_id, status, exit_code))
                    checks.append({"ok": False, "detail": "negative case was accepted"})
                elif category in acceptable:
                    checks.append({"ok": True, "detail": "read rejected with expected category %s" % category})
                elif category in incomplete_categories:
                    if category == "unsupported":
                        case_violations.append(
                            "%s: negative case observed unsupported; format/provider support is not an acceptable rejection" % entry_id)
                        checks.append({"ok": False, "detail": "unsupported is not an acceptable rejection category"})
                    else:
                        case_incompletes.append("%s: negative case observed %r category" % (entry_id, category))
                        checks.append({"ok": False, "detail": "incomplete rejection category %r" % category})
                elif category is None:
                    case_violations.append(
                        "%s: negative case exited non-zero without an error category" % entry_id)
                    checks.append({"ok": False, "detail": "missing rejection error category"})
                else:
                    case_violations.append(
                        "%s: negative case observed unexpected error category %r (expected one of %s)" % (
                            entry_id, category, sorted(acceptable)))
                    checks.append({"ok": False, "detail": "unexpected error category %r" % category})
        else:
            checks.append({"ok": True, "detail": "read expectation not declared"})

        repair_ok = expect.get("repair_ok")
        repair_level = expect.get("repair_level")
        repair = result.get("repair")
        if repair_ok is True:
            if not isinstance(repair, dict):
                case_incompletes.append("%s: repair result missing" % entry_id)
                checks.append({"ok": False, "detail": "repair result missing"})
            elif repair.get("status") == "ok" and repair.get("exit_code") == 0:
                checks.append({"ok": True, "detail": "repair %s recovered" % repair_level})
            else:
                category = repair.get("category")
                if category in {"internal", "resource", "crash", "timeout"}:
                    case_incompletes.append("%s: repair observed %r" % (entry_id, category))
                    checks.append({"ok": False, "detail": "repair incomplete category %r" % category})
                else:
                    case_violations.append("%s: repair %s expected recovery, observed exit %s category %r" % (
                        entry_id, repair_level, repair.get("exit_code"), category))
                    checks.append({"ok": False, "detail": "repair did not recover"})
        elif repair_ok is False and repair_level:
            if not isinstance(repair, dict):
                case_incompletes.append("%s: repair-negative result missing" % entry_id)
                checks.append({"ok": False, "detail": "repair-negative result missing"})
            else:
                category = repair.get("category")
                if repair.get("status") == "ok" or repair.get("exit_code") == 0:
                    case_violations.append("%s: repair %s was expected to fail but succeeded" % (
                        entry_id, repair_level))
                    checks.append({"ok": False, "detail": "repair-negative case succeeded"})
                elif category in acceptable:
                    checks.append({"ok": True, "detail": "repair rejected with category %s" % category})
                elif category in incomplete_categories:
                    if category == "unsupported":
                        case_violations.append(
                            "%s: repair-negative observed unsupported; not an acceptable rejection" % entry_id)
                        checks.append({"ok": False, "detail": "unsupported is not an acceptable rejection category"})
                    else:
                        case_incompletes.append("%s: repair-negative observed %r" % (entry_id, category))
                        checks.append({"ok": False, "detail": "incomplete repair category %r" % category})
                elif category is None:
                    case_violations.append(
                        "%s: repair-negative exited non-zero without an error category" % entry_id)
                    checks.append({"ok": False, "detail": "missing repair rejection error category"})
                else:
                    case_violations.append("%s: repair-negative observed unexpected category %r" % (entry_id, category))
                    checks.append({"ok": False, "detail": "unexpected repair category %r" % category})
        else:
            checks.append({"ok": True, "detail": "repair expectation not asserted"})

        conversions = result.get("conversions") or {}
        for target in expect.get("convert_targets") or []:
            observed_convert = conversions.get(target)
            if not isinstance(observed_convert, dict):
                case_incompletes.append("%s: conversion to %s not executed" % (entry_id, target))
                checks.append({"ok": False, "detail": "conversion to %s not-run" % target})
            elif observed_convert.get("status") == "ok" and observed_convert.get("exit_code") == 0:
                checks.append({"ok": True, "detail": "conversion to %s succeeded" % target})
            elif observed_convert.get("category") in {"internal", "resource", "crash", "timeout"}:
                case_incompletes.append("%s: conversion to %s observed %r" % (
                    entry_id, target, observed_convert.get("category")))
                checks.append({"ok": False, "detail": "conversion to %s incomplete" % target})
            else:
                case_violations.append("%s: conversion to %s failed (exit %s category %r)" % (
                    entry_id, target, observed_convert.get("exit_code"), observed_convert.get("category")))
                checks.append({"ok": False, "detail": "conversion to %s failed" % target})

        if case_violations:
            status = "violated"
            violations.extend(case_violations)
        elif case_incompletes:
            status = "incomplete"
            incompletes.extend(case_incompletes)
        else:
            status = "passed"
        cases.append({"id": entry_id, "format": fmt, "status": status, "checks": checks})

    extra_ids = sorted(set(results) - manifest_ids)
    for extra in extra_ids:
        violations.append("observed results contain id %r that is not in the manifest" % extra)
    for raw in observed.get("skipped", []) or []:
        item = raw if isinstance(raw, dict) else {"reason": str(raw)}
        skipped.append(item)
        incompletes.append("observed skipped entry: %s" % item.get("id", item.get("reason", "unknown")))
    for raw in observed.get("unavailable", []) or []:
        item = raw if isinstance(raw, dict) else {"reason": str(raw)}
        unavailable.append(item)
        incompletes.append("observed unavailable entry: %s" % item.get("id", item.get("reason", "unknown")))
    for raw in observed.get("not_run", []) or []:
        item = raw if isinstance(raw, dict) else {"reason": str(raw)}
        not_run.append(item)
        incompletes.append("observed not-run entry: %s" % item.get("id", item.get("reason", "unknown")))
    return {
        "violations": violations,
        "incompletes": incompletes,
        "excluded": excluded,
        "skipped": skipped,
        "unavailable": unavailable,
        "not_run": not_run,
        "cases": cases,
        "extra_result_ids": extra_ids,
    }


def run_corpus(manifest, schema_dir=None, provider=None, ir_files=None, observed=None,
               ruleset_path=None, baseline_path=None, config_path=None, phase="merge",
               package="conformance", candidate_sha=None, exclude_formats=None,
               corpus_root=None, require_results=False, require_provider=False,
               out_dir=None, mode=None):
    """Run generic corpus verification and return the report dictionary."""
    exclude_formats = set(exclude_formats or [])
    ruleset = load_ruleset(ruleset_path, baseline_path)
    config = resolve_config(config_path, ruleset, package, phase, repo=None, corpus_mode=mode)
    config_errors = list(config["errors"])
    effective_mode = config["flags"].get("corpus_mode", "full")
    if effective_mode == "full":
        require_results = True
        require_provider = True
    elif effective_mode == "artifacts":
        require_results = False
        require_provider = False
    schema_dir = Path(schema_dir) if schema_dir else DEFAULT_SCHEMAS
    candidate = candidate_sha or "unbound"
    base_sha = None
    extra = {
        "corpus_mode": effective_mode,
        "manifest_sha256": None,
        "provider_sha256": None,
        "observed_sha256": None,
        "schema_sha256": {},
        "validator": None,
        "excluded": [],
        "skipped": [],
        "unavailable": [],
        "not_run": [],
        "cases": [],
        "coverage": {},
        "license_summary": {},
        "reverse": {"status": "not-run"},
        "ir": [],
        "config_errors": config_errors,
    }
    item_status = "passed"
    findings = []
    incompletes = []
    details = {}
    checks = []

    def finish():
        nonlocal item_status
        if incompletes:
            item_status = "incomplete"
        elif findings:
            item_status = "violated"
        else:
            item_status = "passed"
        item = make_item("P16", P16_TITLE, "conditional", item_status,
                         findings=findings + incompletes,
                         checks=checks, details=details, code=details.get("code"),
                         executed=item_status != "passed" or True)
        report = build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="corpus", phase=phase,
            package=package, repo=config["profile"].get("repo", "quirewise-" + package),
            candidate_sha=candidate, base_sha=base_sha,
            ruleset=ruleset.report_metadata(), config=report_config(config),
            environment={"checker": "quirewise_check.corpus", "schema_dir_kind": "caller-or-default"},
            items=[item], extra=extra,
        )
        return report

    # Configuration errors fail closed before any corpus evaluation.
    if config_errors:
        mandatory = [e for e in config_errors if e["severity"] == "violation"]
        findings.extend("%s: %s" % (e["code"], e["message"]) for e in config_errors)
        if not mandatory:
            incompletes.extend(findings)
            findings = []
        details["config_errors"] = config_errors
        details["code"] = "MANDATORY_DISABLED" if mandatory else config_errors[0]["code"]
        extra["code"] = details["code"]
        return finish()

    # 1. Validator (optional dependency, mandatory for schema checks).
    validator, validator_version, validator_error = load_validator()
    extra["validator"] = {"name": "jsonschema", "version": validator_version,
                          "available": validator is not None}
    if validator_error is not None:
        incompletes.append(validator_error.code + ": " + validator_error.message)
        details["code"] = validator_error.code
        return finish()

    # 2. Read the manifest before schema checks so its SHA is always recorded.
    try:
        manifest_data, manifest_sha = _read_json(manifest, "MANIFEST_MISSING", "corpus manifest")
    except CorpusError as exc:
        incompletes.append(exc.code + ": " + exc.message)
        details["code"] = exc.code
        return finish()
    extra["manifest_sha256"] = manifest_sha

    # 3. Manifest schema (required).
    manifest_schema_path = schema_dir / DEFAULT_SCHEMA_FILES["corpus"]
    try:
        manifest_schema, manifest_schema_sha = load_schema(manifest_schema_path)
    except SchemaError as exc:
        incompletes.append(exc.code + ": " + exc.message)
        details["code"] = exc.code
        return finish()
    extra["schema_sha256"]["corpus"] = manifest_schema_sha
    schema_errors = validate(manifest_data, manifest_schema, validator)
    checks.append({"ok": not schema_errors,
                   "detail": "manifest schema valid" if not schema_errors else "manifest schema errors: %d" % len(schema_errors)})
    if schema_errors:
        findings.extend("manifest schema: " + error for error in schema_errors)

    entries = manifest_data.get("entries") if isinstance(manifest_data, dict) else None
    if not isinstance(entries, list) or not entries:
        findings.append("manifest has no entries")
        entries = []
    details["entries"] = len(entries)

    # 4. Manifest integrity and policy.
    policy = _license_policy(ruleset)
    allowed_licenses = set(policy.get("allowed_licenses", []))
    non_spdx = set(policy.get("non_spdx_licenses", []))
    unknown_allowed = set(policy.get("unknown_license_allowed_redistribution", []))
    allowed_redist = set(policy.get("redistributions", []))
    require_path_when = set(policy.get("require_path_when", []))
    base_dir = Path(manifest).resolve().parent
    seen_ids = set()
    referenced_paths = set()
    license_counts = {}
    license_review = []
    missing_files = []
    checked_files = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            findings.append("entries[%d] is not an object" % index)
            continue
        entry_id = entry.get("id")
        if entry_id in seen_ids:
            findings.append("duplicate entry id %r" % entry_id)
        seen_ids.add(entry_id)
        license_name = entry.get("license")
        redistribution = entry.get("redistribution")
        license_counts[str(license_name)] = license_counts.get(str(license_name), 0) + 1
        if redistribution not in allowed_redist:
            findings.append("%s: invalid redistribution %r" % (entry_id, redistribution))
        if license_name not in allowed_licenses:
            if license_name == "unknown" and redistribution in unknown_allowed:
                license_review.append({"id": entry_id, "reason": "unknown license allowed only for local-only redistribution"})
            else:
                findings.append("%s: license %r is not allowed for redistribution %r" % (
                    entry_id, license_name, redistribution))
        elif license_name in non_spdx:
            license_review.append({"id": entry_id, "reason": "non-SPDX license %r requires reviewed notice text" % license_name})
        rel = entry.get("path")
        if not rel:
            if redistribution in require_path_when:
                findings.append("%s: redistribution %r requires a path" % (entry_id, redistribution))
            continue
        absolute = Path(rel)
        if not absolute.is_absolute():
            absolute = base_dir / rel
        try:
            referenced_paths.add(absolute.resolve())
        except OSError:
            pass
        if not absolute.is_file():
            missing_files.append({"id": entry_id, "path": rel})
            findings.append("%s: sample file missing" % entry_id)
            continue
        data = absolute.read_bytes()
        checked_files += 1
        digest = hashlib.sha256(data).hexdigest()
        if entry.get("sha256") != digest:
            findings.append("%s: sha256 does not match the file" % entry_id)
        if entry.get("size") != len(data):
            findings.append("%s: size does not match the file" % entry_id)
    checks.append({"ok": not any("entry" in f or "duplicate" in f or "sample" in f for f in findings),
                   "detail": "%d entries checked; %d files hashed" % (len(entries), checked_files)})
    extra["license_summary"] = {
        "licenses": license_counts,
        "review_required": license_review,
        "non_spdx": sorted(non_spdx),
    }
    details["checked_files"] = checked_files
    details["missing_files"] = len(missing_files)

    # 5. Reverse wild-file check.
    if corpus_root:
        root = Path(corpus_root)
        if not root.is_dir():
            incompletes.append("corpus root is missing or not a directory")
            extra["reverse"] = {"status": "incomplete"}
        else:
            ignore = set(policy.get("ignore_reverse_files", []))
            extras = []
            for candidate_file in sorted(root.rglob("*")):
                if not candidate_file.is_file():
                    continue
                if candidate_file.name in ignore:
                    continue
                if any(part in {".git", "__pycache__"} for part in candidate_file.parts):
                    continue
                if candidate_file.resolve() not in referenced_paths:
                    extras.append(candidate_file.relative_to(root).as_posix())
            extra["reverse"] = {"status": "violated" if extras else "passed", "unreferenced": extras}
            if extras:
                findings.append("unreferenced corpus files: " + ", ".join(extras[:20]))
            checks.append({"ok": not extras,
                           "detail": "reverse wild-file check: %d unreferenced" % len(extras)})
    else:
        checks.append({"ok": True, "detail": "reverse wild-file check not requested (no corpus root)"})

    # 6. Provider descriptor schema, semantics and format coverage.
    provider_formats = set()
    if provider:
        try:
            provider_data, provider_sha = _read_json(provider, "PROVIDER_MISSING", "provider descriptor")
        except CorpusError as exc:
            incompletes.append(exc.code + ": " + exc.message)
            provider_data, provider_sha = None, None
        if provider_data is not None:
            extra["provider_sha256"] = provider_sha
            provider_schema_path = schema_dir / DEFAULT_SCHEMA_FILES["provider"]
            try:
                provider_schema, provider_schema_sha = load_schema(provider_schema_path)
            except SchemaError as exc:
                incompletes.append(exc.code + ": " + exc.message)
                provider_schema = None
            if provider_schema is not None:
                extra["schema_sha256"]["provider"] = provider_schema_sha
                errors = validate(provider_data, provider_schema, validator)
                checks.append({"ok": not errors,
                               "detail": "provider schema valid" if not errors else "provider schema errors: %d" % len(errors)})
                findings.extend("provider schema: " + error for error in errors)
            providers = provider_data.get("providers") if isinstance(provider_data, dict) else None
            if not isinstance(providers, list) or not providers:
                findings.append("provider descriptor has no providers")
                providers = []
            provider_ids = set()
            for provider_entry in providers:
                if not isinstance(provider_entry, dict):
                    findings.append("provider entry is not an object")
                    continue
                provider_id = provider_entry.get("id")
                if provider_id in provider_ids:
                    findings.append("duplicate provider id %r" % provider_id)
                provider_ids.add(provider_id)
                formats = provider_entry.get("formats") or []
                if not isinstance(formats, list):
                    formats = []
                provider_formats.update(formats)
                read = provider_entry.get("read")
                if isinstance(read, dict) and read.get("tier") == "T1":
                    conformance = provider_entry.get("conformance") or {}
                    if not isinstance(conformance, dict) or not conformance.get("corpus"):
                        findings.append("T1 provider %r declares no conformance corpus" % provider_id)
                write = provider_entry.get("write")
                if isinstance(write, dict) and write.get("targets"):
                    if not isinstance(write.get("preserves"), list):
                        findings.append("writer %r declares no preserved features" % provider_id)
                if not isinstance(read, dict):
                    findings.append("provider %r declares no read tier" % provider_id)
            checks.append({"ok": True, "detail": "provider semantics checked: %d providers" % len(providers)})
    else:
        if require_provider:
            incompletes.append("provider descriptor is required but was not supplied")
        else:
            checks.append({"ok": True, "detail": "provider coverage not requested (no provider descriptor)"})
    aliases = ruleset.data.get("format_aliases", {})
    manifest_formats = sorted({e.get("format") for e in entries if isinstance(e, dict) and e.get("format")})
    if provider:
        uncovered = []
        for fmt in manifest_formats:
            mapped = aliases.get(fmt, fmt)
            if fmt not in provider_formats and mapped not in provider_formats:
                uncovered.append(fmt)
                findings.append("format %r is not covered by the provider matrix" % fmt)
        extra["coverage"] = {
            "manifest_formats": len(manifest_formats),
            "provider_formats": len(provider_formats),
            "uncovered": uncovered,
            "provider_only": sorted(provider_formats - set(manifest_formats) - set(aliases.get(f, f) for f in manifest_formats)),
            "aliases_used": {fmt: aliases[fmt] for fmt in manifest_formats
                             if fmt in aliases and fmt not in provider_formats and aliases[fmt] in provider_formats},
        }
        checks.append({"ok": not uncovered,
                       "detail": "provider format coverage: %d uncovered" % len(uncovered)})
    else:
        extra["coverage"] = {"status": "not-run", "reason": "provider descriptor not supplied"}

    # 7. IR protocol checks.
    for ir_path in ir_files or []:
        entry = {"sha256": None, "schema_valid": None, "errors": []}
        try:
            ir_data, ir_sha = _read_json(ir_path, "IR_MISSING", "IR sample")
        except CorpusError as exc:
            entry["errors"].append(exc.code + ": " + exc.message)
            incompletes.append(exc.code + ": " + exc.message)
            extra["ir"].append(entry)
            continue
        entry["sha256"] = ir_sha
        ir_schema_path = schema_dir / DEFAULT_SCHEMA_FILES["ir"]
        try:
            ir_schema, ir_schema_sha = load_schema(ir_schema_path)
        except SchemaError as exc:
            incompletes.append(exc.code + ": " + exc.message)
            entry["errors"].append(exc.code + ": " + exc.message)
            extra["ir"].append(entry)
            continue
        extra["schema_sha256"]["ir"] = ir_schema_sha
        errors = validate(ir_data, ir_schema, validator)
        forbidden = _forbidden_keys(ir_data, {"generated_at", "generated_utc", "timestamp", "uuid"})
        errors.extend("forbidden protocol field %s" % key for key in forbidden)
        entry["schema_valid"] = not errors
        entry["errors"] = errors
        if errors:
            findings.extend("IR: " + error for error in errors)
        extra["ir"].append(entry)
    checks.append({"ok": not any(item.get("errors") for item in extra["ir"]),
                   "detail": "IR samples checked: %d" % len(extra["ir"])})

    # 8. Observed result verdicts (required in full mode; optional otherwise).
    if observed:
        try:
            observed_data, observed_sha = _read_json(observed, "OBSERVED_MISSING", "observed results")
        except CorpusError as exc:
            incompletes.append(exc.code + ": " + exc.message)
            observed_data, observed_sha = None, None
        if observed_data is not None:
            extra["observed_sha256"] = observed_sha
            observed_excluded = set()
            for raw in observed_data.get("excluded", []) or []:
                value = raw.get("format") if isinstance(raw, dict) else raw
                if isinstance(value, str):
                    observed_excluded.add(value)
            evaluation = _evaluate_results(entries, observed_data, provider_formats,
                                           ruleset.data, exclude_formats | observed_excluded)
            findings.extend(evaluation["violations"])
            incompletes.extend(evaluation["incompletes"])
            extra["excluded"] = evaluation["excluded"]
            extra["skipped"] = evaluation["skipped"]
            extra["unavailable"] = evaluation["unavailable"]
            extra["not_run"] = evaluation["not_run"]
            extra["cases"] = evaluation["cases"]
            extra["extra_result_ids"] = evaluation["extra_result_ids"]
            checks.append({"ok": not evaluation["violations"] and not evaluation["incompletes"],
                           "detail": "observed cases: %d passed, %d violated, %d incomplete" % (
                               sum(1 for c in evaluation["cases"] if c["status"] == "passed"),
                               sum(1 for c in evaluation["cases"] if c["status"] == "violated"),
                               sum(1 for c in evaluation["cases"] if c["status"] not in ("passed", "violated")),
                           )})
            checks.append({"ok": not evaluation["violations"] and not evaluation["incompletes"],
                           "detail": "observed results evaluated"})
    else:
        if require_results:
            incompletes.append("RESULTS_MISSING: observed results are required but were not supplied")
        else:
            extra["results"] = {"status": "not-run", "reason": "observed results not supplied"}
            checks.append({"ok": True, "detail": "observed results not requested"})
    if exclude_formats:
        for fmt in sorted(exclude_formats):
            extra["excluded"].append({"format": fmt, "reason": "excluded by --exclude-format"})
        if any(e.get("format") in exclude_formats for e in entries if isinstance(e, dict)):
            incompletes.append("EXCLUDED_FORMATS: required entries were excluded and not executed")

    details["code"] = "RESULTS_MISSING" if any("RESULTS_MISSING" in x for x in incompletes) else None
    return finish()


def error_report(phase, package, repo, code, message, ruleset=None, config=None):
    rule_meta = ruleset.report_metadata() if ruleset is not None else {
        "name": "quirewise-check-ruleset", "version": "unknown", "sha256": "0" * 64,
        "baseline_sha256": None, "rules": 0,
    }
    item = make_item("P16", P16_TITLE, "conditional", "incomplete",
                     findings=["%s: %s" % (code, message)], code=code, executed=False)
    return build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job="corpus", phase=phase,
        package=package, repo=repo, candidate_sha="unbound", base_sha=None,
        ruleset=rule_meta, config=config or {"source": "defaults", "effective_sha256": None},
        environment={"checker": "quirewise_check.corpus"}, items=[item],
    )
