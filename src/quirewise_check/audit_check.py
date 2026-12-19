"""Static structural audit job plus optional observations (P01-P05, P12-P14,
O01, O02).  Native leakage and dead-code checks are separate required jobs."""
from __future__ import annotations

import json
from pathlib import Path

from . import TOOL_NAME, __version__
from . import audit_engine, edit_project, ir_protocol
from .config import config_exit_code, config_findings, report_config, resolve_config
from .leaks import LeakScanError, scan_repo_tree
from .report import (
    EXIT_INCOMPLETE, EXIT_VIOLATED, VERDICT_INCOMPLETE, VERDICT_VIOLATED,
    build_report, make_item, resolve_verdict, sha256_file, write_outputs,
)
from .ruleset import RulesetError, load_ruleset

STATIC_RULES = ["P01", "P02", "P03", "P04", "P05", "P12", "P13", "P14"]


class CheckError(Exception):
    def __init__(self, code, message, severity="incomplete"):
        super().__init__(message)
        self.code = code
        self.message = message
        self.severity = severity


def _git(repo, *args):
    import subprocess
    return subprocess.run(
        ["git", "-C", str(repo), *args], stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=True,
    ).stdout.decode("utf-8", errors="replace").strip()


def classify_failure(failure):
    if failure.startswith("SIZE "):
        return "P01"
    if " PRIVATE " in failure:
        return "P02"
    if failure.startswith("UNDECLARED ") or " UNDECLARED " in failure:
        return "P03"
    if " TYPE " in failure:
        return "P05"
    if (failure.startswith(("BOUNDARY ", "CYCLE ", "MISSING ")) or
            " BOUNDARY " in failure or " CYCLE " in failure or " MISSING " in failure):
        return "P04"
    if any(token in failure for token in (" ESCAPE ", " INLINE-C ", " UTF8 ")):
        return "P01"
    return "P04"


def annotate_transition(failure, ruleset):
    """Attach a reviewable annotation to a known expected transition.

    This never changes the verdict: the finding remains a violation (or a
    regression in baseline mode).  The annotation records the owning cards and
    reminds reviewers to verify zero findings after integration and then remove
    the expectation record.
    """
    for entry in ruleset.data.get("expected_transitions", []):
        if entry.get("status") != "open":
            continue
        for consumer in entry.get("consumers", []):
            if "%s %s -> %s" % (entry["kind"], consumer, entry["header"]) in failure:
                return ("%s [expected transition %s (%s); annotation only, not an exemption; "
                        "verify zero after integration]" % (
                            failure, entry["id"], ",".join(entry.get("owner_cards", [])))), entry["id"]
    return failure, None


def _enrich_failure(failure, state, package):
    text = failure
    locations = []
    repo_state = state.get(package, {})
    for entry in repo_state.get("imports", []):
        if (entry["header"] in failure or
                "%s -> %s" % (entry["domain"], entry["owner"]) in failure):
            locations.append("%s:%s %s" % (entry["path"], entry["line"], entry["header"]))
    if locations:
        text += " [" + "; ".join(sorted(set(locations))[:6]) + "]"
    return text


def _rule_item(ruleset, rule_id, status, findings=None, checks=None, details=None,
               effective=None, code=None, executed=True):
    rule = ruleset.rule(rule_id)
    return make_item(
        rule_id, rule["title"], rule["tier"], status,
        findings=findings, checks=checks, details=details,
        effective=effective, coverage=rule.get("coverage"),
        code=code, executed=executed,
    )


def _optional_item(ruleset, check_name, value, status, findings=None, checks=None,
                   details=None, code=None, executed=True):
    definition = ruleset.optional_checks[check_name]
    rule = ruleset.rule(definition["rule"])
    return make_item(
        rule["id"], rule["title"], "optional", status,
        findings=findings, checks=checks, details=details,
        effective={"option": check_name, "value": value},
        code=code, executed=executed,
    )


def check_performance(ruleset, value, path):
    """O01: validate a caller-supplied performance observation report."""
    if value == "off":
        return _optional_item(ruleset, "performance-observation", value, "off",
                              details={"reason": "disabled by effective configuration"},
                              executed=False)
    if not path:
        return _optional_item(ruleset, "performance-observation", value, "incomplete",
                              details={"reason": "performance report not supplied"},
                              code="OPTIONAL_INPUT_MISSING", executed=False)
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        return _optional_item(ruleset, "performance-observation", value, "incomplete",
                              details={"reason": "performance report unreadable: %s" % exc},
                              code="OPTIONAL_INPUT_INVALID", executed=False)
    thresholds = ruleset.optional_checks["performance-observation"]["thresholds"]
    findings = []
    for key in ("candidate_sha", "p95_ms", "peak_bytes", "sample_count"):
        if key not in data:
            findings.append("performance report missing %s" % key)
    if "candidate_sha" in data and (not isinstance(data["candidate_sha"], str) or len(data["candidate_sha"]) != 40):
        findings.append("performance report candidate_sha is not a full 40-hex commit")
    if isinstance(data.get("p95_ms"), (int, float)) and data["p95_ms"] > thresholds["p95_ms"]:
        findings.append("p95_ms %s exceeds threshold %s" % (data["p95_ms"], thresholds["p95_ms"]))
    if isinstance(data.get("peak_bytes"), (int, float)) and data["peak_bytes"] > thresholds["peak_bytes"]:
        findings.append("peak_bytes %s exceeds threshold %s" % (data["peak_bytes"], thresholds["peak_bytes"]))
    if isinstance(data.get("sample_count"), int) and data["sample_count"] < 1:
        findings.append("sample_count must be at least 1")
    details = {
        "report_sha256": sha256_file(path),
        "thresholds": thresholds,
        "measured": {k: data.get(k) for k in ("p95_ms", "peak_bytes", "sample_count")},
    }
    if not findings:
        return _optional_item(ruleset, "performance-observation", value, "passed", details=details)
    status = "warn" if value == "warn" else "violated"
    return _optional_item(ruleset, "performance-observation", value, status,
                          findings=findings, details=details)


def check_extended_samples(ruleset, value, path):
    """O02: validate an extended sample manifest relative to the manifest dir."""
    if value == "off":
        return _optional_item(ruleset, "extended-samples", value, "off",
                              details={"reason": "disabled by effective configuration"},
                              executed=False)
    if not path:
        return _optional_item(ruleset, "extended-samples", value, "incomplete",
                              details={"reason": "extended sample manifest not supplied"},
                              code="OPTIONAL_INPUT_MISSING", executed=False)
    manifest_path = Path(path)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return _optional_item(ruleset, "extended-samples", value, "incomplete",
                              details={"reason": "extended sample manifest unreadable: %s" % exc},
                              code="OPTIONAL_INPUT_INVALID", executed=False)
    root = manifest_path.resolve().parent
    entries = manifest.get("entries") if isinstance(manifest, dict) else None
    findings = []
    if not isinstance(entries, list) or not entries:
        findings.append("extended sample manifest has no entries")
        entries = []
    seen = set()
    checked = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            findings.append("entry[%d] is not an object" % index)
            continue
        for key in ("id", "path", "sha256", "size"):
            if key not in entry:
                findings.append("entry[%d] missing %s" % (index, key))
        entry_id = entry.get("id")
        if entry_id in seen:
            findings.append("duplicate extended sample id %r" % entry_id)
        seen.add(entry_id)
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel:
            continue
        absolute = Path(rel)
        if not absolute.is_absolute():
            absolute = root / rel
        if not absolute.is_file():
            findings.append("%s: extended sample file missing" % entry_id)
            continue
        data = absolute.read_bytes()
        checked += 1
        import hashlib
        if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
            findings.append("%s: sha256 does not match" % entry_id)
        if len(data) != entry.get("size"):
            findings.append("%s: size does not match" % entry_id)
    details = {"manifest_sha256": sha256_file(path), "entries": len(entries), "files_checked": checked}
    if not findings:
        return _optional_item(ruleset, "extended-samples", value, "passed", details=details)
    status = "warn" if value == "warn" else "violated"
    return _optional_item(ruleset, "extended-samples", value, status,
                          findings=findings, details=details)


def _config_error_item(ruleset, errors):
    """Build a single P10/P13 verdict item for invalid caller configuration."""
    mandatory = [e for e in errors if e["severity"] == "violation"]
    unregistered = [e for e in errors if e["code"] == "UNREGISTERED_REPO"]
    findings = ["%s: %s" % (e["code"], e["message"]) for e in errors]
    if mandatory:
        rule_id = "P10"
        status = "violated"
        code = "MANDATORY_DISABLED"
    elif unregistered:
        rule_id = "P13"
        status = "incomplete"
        code = "UNREGISTERED_REPO"
    else:
        rule_id = "P10"
        status = "incomplete"
        code = errors[0]["code"] if errors else "CONFIG_INVALID"
    return [_rule_item(ruleset, rule_id, status, findings=findings, code=code,
                       details={"errors": errors})]


def run_static_job(repo, package, phase, ruleset_path=None, baseline_path=None,
                   config_path=None, candidate="HEAD", base=None,
                   execution_context="public", performance_report=None,
                   extended_samples=None, out_dir=None):
    """Execute the static job and return the report dictionary.

    Fatal trusted-input errors raise CheckError and are converted to an
    incomplete report by the command wrapper.
    """
    ruleset = load_ruleset(ruleset_path, baseline_path)
    repo_path = Path(repo)
    if not repo_path.exists():
        raise CheckError("REPO_MISSING", "repository path does not exist")
    try:
        head_sha = _git(repo_path, "rev-parse", "--verify", "--end-of-options",
                        candidate + "^{commit}")
    except Exception as exc:
        raise CheckError("REVISION_UNREADABLE", "cannot resolve candidate revision: %s" % exc)
    try:
        profile = ruleset.profile(package)
    except RulesetError as exc:
        profile = None
    if profile is None:
        config = {
            "source": "defaults", "file_sha256": None,
            "effective": {"package": package, "phase": phase},
            "effective_sha256": None,
        }
        items = _config_error_item(ruleset, [{"code": "UNREGISTERED_REPO",
                                              "message": "package %r is not registered" % package,
                                              "severity": "incomplete"}])
        env = {"checker": "quirewise_check.audit_check", "execution_context": execution_context}
        return build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="static", phase=phase,
            package=package, repo="quirewise-" + package, candidate_sha=head_sha,
            base_sha=None, ruleset=ruleset.report_metadata(), config=config,
            environment=env, items=items,
        )

    if profile.get("visibility") == "private" and execution_context != "caller-local":
        # Private repositories are checked only in their own execution environment.
        config = resolve_config(config_path, ruleset, package, phase, repo=None)
        config["errors"].append({
            "code": "PRIVATE_REPO_NOT_ALLOWED",
            "message": "private repository %r must be checked caller-locally, not from a public context" % profile["repo"],
            "severity": "incomplete",
        })
        items = _config_error_item(ruleset, config["errors"])
        env = {"checker": "quirewise_check.audit_check", "execution_context": execution_context,
               "private_repo": True}
        return build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="static", phase=phase,
            package=package, repo=profile["repo"], candidate_sha=head_sha,
            base_sha=None, ruleset=ruleset.report_metadata(),
            config=report_config(config), environment=env, items=items,
        )

    config = resolve_config(config_path, ruleset, package, phase, repo=profile["repo"])
    if config["errors"]:
        items = _config_error_item(ruleset, config["errors"])
        env = {
            "checker": "quirewise_check.audit_check",
            "execution_context": execution_context,
            "private_repo": profile.get("visibility") == "private",
        }
        return build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="static", phase=phase,
            package=package, repo=profile["repo"], candidate_sha=head_sha,
            base_sha=None, ruleset=ruleset.report_metadata(),
            config=report_config(config), environment=env, items=items,
        )

    policy = ruleset.policy()
    after = audit_engine.snapshot(repo_path, package, head_sha, policy)
    before_map = dict(ruleset.baseline)
    if base:
        base_state = audit_engine.snapshot(repo_path, package, base, policy)
        before_map[package] = base_state
        base_sha = base_state["sha"]
    else:
        if package not in ruleset.baseline:
            if profile.get("visibility") == "private" or package in ruleset.caller_only:
                raise CheckError("BASELINE_PACKAGE_MISSING",
                                 "package %r has no baseline snapshot; supply --base for caller-only repositories" % package)
            # Registered public repositories onboarded after the reviewed
            # baseline are compared against the baseline peer set; their peer
            # exports come from the reviewed peer-exports snapshot.
            base_sha = None
        else:
            base_sha = ruleset.baseline[package].get("sha")
    after_map = dict(before_map)
    after_map[package] = after
    result = audit_engine.compare(before_map, after_map, policy)
    failures = result["failures"]
    if package == "ir":
        files = ir_protocol.discover(repo_path, after["sha"])
        failures.extend(ir_protocol.check_contract(files, after["exports"], profile["protocol"]))
    edit_contract = profile.get("edit_project")
    edit_errors = []
    if edit_contract:
        edit_files = edit_project.discover(repo_path, after["sha"], edit_contract)
        edit_errors = edit_project.check_contract(edit_files, edit_contract)
    findings_by_rule = {rule_id: [] for rule_id in STATIC_RULES}
    transition_hits = []
    for failure in failures:
        rule_id = classify_failure(failure)
        annotated, transition_id = annotate_transition(failure, ruleset)
        if transition_id:
            transition_hits.append(transition_id)
        findings_by_rule.setdefault(rule_id, []).append(
            _enrich_failure(annotated, after, package))

    items = []
    for rule_id in ("P01", "P02", "P03", "P04", "P05"):
        rule_findings = findings_by_rule.get(rule_id, [])
        status = "violated" if rule_findings else "passed"
        items.append(_rule_item(ruleset, rule_id, status, findings=rule_findings,
                                checks=[{"ok": not rule_findings,
                                         "detail": "0 regressions" if not rule_findings else
                                         "%d regression(s): %s" % (len(rule_findings), rule_findings[0])}],
                                details={"regressions": len(rule_findings),
                                         **({"expected_transitions": sorted(set(transition_hits))}
                                            if rule_id == "P04" and transition_hits else {})}))
    if edit_contract:
        items.append(_rule_item(
            ruleset, "P19", "violated" if edit_errors else "passed",
            findings=edit_errors,
            checks=[{"ok": not edit_errors,
                     "detail": ("edit-project contract matches the reviewed lock" if not edit_errors
                                else "%d edit-project contract mismatch(es)" % len(edit_errors))}],
            details={"contracts": 1, "contract": edit_contract["name"],
                     "header": edit_contract["header"],
                     "format_version": edit_contract["format"]["version"],
                     "failures": len(edit_errors)},
        ))
    else:
        items.append(_rule_item(
            ruleset, "P19", "passed",
            checks=[{"ok": True, "detail": "no edit-project contract declared for this package"}],
            details={"contracts": 0},
        ))

    # P12: public tree scan.
    if config["flags"]["public_context"]:
        try:
            leak = scan_repo_tree(repo_path, head_sha, ruleset)
        except LeakScanError as exc:
            items.append(_rule_item(ruleset, "P12", "incomplete", findings=[exc.code],
                                    checks=[{"ok": False, "detail": exc.message}],
                                    code=exc.code, executed=False))
        else:
            findings = ["%s:%s %s" % (f["path"], f["line"], f["pattern"]) for f in leak["findings"]]
            items.append(_rule_item(
                ruleset, "P12", "violated" if findings else "passed",
                findings=findings,
                checks=[{"ok": not findings,
                         "detail": "%d tracked files scanned" % len(leak["scanned"]["files"])}],
                details={"files_scanned": len(leak["scanned"]["files"]),
                         "skipped_binary": len(leak["scanned"]["skipped_binary"]),
                         "skipped_large": len(leak["scanned"]["skipped_large"])},
            ))
    else:
        items.append(_rule_item(ruleset, "P12", "not-applicable", executed=False,
                                details={"reason": "private repository; public tree scan not applicable"}))

    # P13: registration and coverage.
    items.append(_rule_item(ruleset, "P13", "passed",
                            checks=[{"ok": True, "detail": "package %s registered as %s/%s" % (
                                package, profile.get("product_type"), profile.get("visibility"))}],
                            details={"product_type": profile.get("product_type"),
                                     "visibility": profile.get("visibility"),
                                     "has_native_code": bool(profile.get("has_native_code"))}))

    # P14: baseline integrity (the ruleset loader has already verified the set).
    baseline_keys = sorted(ruleset.baseline)
    items.append(_rule_item(
        ruleset, "P14", "passed",
        checks=[{"ok": True, "detail": "baseline covers %d registered public packages; no automatic refresh" % len(baseline_keys)}],
        details={"baseline_sha256": ruleset.baseline_sha256,
                 "baseline_packages": len(baseline_keys)},
    ))

    # Optional checks (only registered optional rules may be configured).
    optional = config["optional"]
    items.append(check_performance(ruleset, optional.get("performance-observation", "off"),
                                   performance_report))
    items.append(check_extended_samples(ruleset, optional.get("extended-samples", "off"),
                                        extended_samples))

    env = {
        "checker": "quirewise_check.audit_check",
        "execution_context": execution_context,
        "git_objects_only": True,
        "base_source": "explicit" if base else "baseline",
        "private_repo": profile.get("visibility") == "private",
        "config_source": config["source"],
    }
    extra = {
        "audit": {
            "files": after["files"],
            "failures": failures,
            "resolved": result["resolved"],
            "over_limit": sorted(
                path for path, values in after["large"].items()
                if values[0] > ruleset.limits["lines"] or values[1] > ruleset.limits["bytes"]
            ),
            "debt_keys": len(result["debt"]),
            "edges": result["edges"],
        },
    }
    if package == "ir":
        extra["audit"]["protocol"] = profile["protocol"]
    if edit_contract:
        extra["audit"]["edit_project"] = {
            "name": edit_contract["name"],
            "format_version": edit_contract["format"]["version"],
            "api": list(edit_contract["api"]),
            "cmake_option": edit_contract["cmake_option"],
            "target": edit_contract["target"],
        }
    return build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job="static", phase=phase,
        package=package, repo=profile["repo"], candidate_sha=after["sha"],
        base_sha=base_sha, ruleset=ruleset.report_metadata(),
        config=report_config(config), environment=env, items=items, extra=extra,
    )


def run_workspace_job(workspace, ref="HEAD", fetch=False, ruleset_path=None,
                      baseline_path=None, out_dir=None, snapshot_path=None):
    """Original combined-workspace comparison, preserved for the public scan."""
    import subprocess
    from .report import canonical_sha256
    ruleset = load_ruleset(ruleset_path, baseline_path)
    policy = ruleset.policy()
    root = Path(workspace)
    packages = sorted(ruleset.baseline)
    after = {}
    revisions = {}
    failures_errors = []
    for name in packages:
        path = root / ("quirewise-" + name)
        if fetch:
            if not (path / ".git").exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                proc = subprocess.run(
                    ["git", "clone", "--quiet", "--depth=1", "--no-checkout", "--branch=main",
                     "https://github.com/Quirewise/%s.git" % path.name, str(path)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if proc.returncode:
                    failures_errors.append("%s: fetch failed" % name)
                    continue
        if not (path / ".git").exists():
            failures_errors.append("%s: missing checkout" % name)
            continue
        try:
            after[name] = audit_engine.snapshot(path, name, ref, policy)
            revisions[name] = after[name]["sha"]
        except Exception as exc:
            failures_errors.append("%s: %s" % (name, exc))
    for name in packages:
        after.setdefault(name, ruleset.baseline[name])
    result = audit_engine.compare(ruleset.baseline, after, policy)
    if snapshot_path:
        Path(snapshot_path).write_text(
            json.dumps(after, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return None
    # P12: scan every public repository snapshot in scope, not only the summary graph.
    leak_findings = []
    leak_incomplete = []
    leak_scanned = 0
    leak_packages = 0
    for name in packages:
        if name not in revisions:
            continue
        profile = ruleset.repositories.get(name, {})
        if not profile.get("public_context"):
            continue
        repo_path = root / ("quirewise-" + name)
        try:
            leak = scan_repo_tree(repo_path, revisions[name], ruleset)
        except LeakScanError as exc:
            leak_incomplete.append("%s: %s" % (name, exc.code))
            continue
        leak_packages += 1
        leak_scanned += len(leak["scanned"]["files"])
        for finding in leak["findings"]:
            leak_findings.append("%s/%s:%s %s" % (
                name, finding["path"], finding["line"], finding["pattern"]))
    findings_by_rule = {rule_id: [] for rule_id in ("P01", "P02", "P03", "P04", "P05")}
    for failure in result["failures"]:
        annotated, _transition_id = annotate_transition(failure, ruleset)
        findings_by_rule.setdefault(classify_failure(failure), []).append(annotated)
    items = []
    for rule_id in ("P01", "P02", "P03", "P04", "P05"):
        rule_findings = findings_by_rule.get(rule_id, [])
        items.append(_rule_item(ruleset, rule_id, "violated" if rule_findings else "passed",
                                findings=rule_findings,
                                checks=[{"ok": not rule_findings,
                                         "detail": "%d regressions" % len(rule_findings)}],
                                details={"regressions": len(rule_findings)}))
    if leak_incomplete:
        p12_status = "incomplete"
    elif leak_findings:
        p12_status = "violated"
    else:
        p12_status = "passed"
    items.append(_rule_item(
        ruleset, "P12", p12_status, findings=leak_findings + leak_incomplete,
        checks=[{"ok": p12_status == "passed",
                 "detail": "%d public repositories scanned (%d tracked text files); %d finding(s)" % (
                     leak_packages, leak_scanned, len(leak_findings))}],
        details={"packages_scanned": leak_packages, "files_scanned": leak_scanned,
                 "findings": len(leak_findings)},
        code="LEAK_SCAN_INCOMPLETE" if leak_incomplete else None,
        executed=bool(leak_packages) or bool(leak_incomplete)))
    items.append(_rule_item(ruleset, "P13", "passed",
                            checks=[{"ok": True, "detail": "%d registered repositories in scope" % len(packages)}]))
    items.append(_rule_item(ruleset, "P14", "passed",
                            checks=[{"ok": True, "detail": "baseline covers all registered public packages"}],
                            details={"baseline_sha256": ruleset.baseline_sha256}))
    if failures_errors:
        items.append(make_item("P13", "Workspace completeness", "mandatory", "incomplete",
                               findings=failures_errors[:50],
                               checks=[{"ok": False, "detail": "workspace checkpoints incomplete"}],
                               code="WORKSPACE_INCOMPLETE", executed=False))
    base_sha = canonical_sha256({name: ruleset.baseline[name].get("sha") for name in packages})
    extra = {
        "revisions": revisions,
        "scope": packages,
        "failures": result["failures"],
        "resolved": result["resolved"],
        "files": sum(after[name]["files"] for name in packages),
        "debt_keys": len(result["debt"]),
        "leak_scan": {"packages": leak_packages, "files": leak_scanned,
                      "findings": len(leak_findings), "incomplete": leak_incomplete},
    }
    return build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job="workspace", phase="merge",
        package="workspace", repo="quirewise-workspace",
        candidate_sha=canonical_sha256(revisions) if revisions else "unbound",
        base_sha=base_sha, ruleset=ruleset.report_metadata(),
        config={"source": "defaults", "effective": {"mode": "workspace"},
                "effective_sha256": canonical_sha256({"mode": "workspace", "ref": ref})},
        environment={"checker": "quirewise_check.audit_check", "mode": "workspace",
                     "git_objects_only": True},
        items=items, extra=extra,
    )


def error_report(job, phase, package, repo, candidate_sha, code, message, ruleset=None,
                 base_sha=None, config=None):
    """Minimal fail-closed report for fatal input or checker errors."""
    rule_meta = ruleset.report_metadata() if ruleset is not None else {
        "name": "quirewise-check-ruleset", "version": "unknown", "sha256": "0" * 64,
        "baseline_sha256": None, "rules": 0,
    }
    item = make_item("P10" if job == "static" else "P17", "Check completion",
                     "mandatory", "incomplete", findings=["%s: %s" % (code, message)],
                     code=code, executed=False)
    verdict, exit_code, reasons = resolve_verdict([item])
    report = build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job=job, phase=phase,
        package=package, repo=repo, candidate_sha=candidate_sha, base_sha=base_sha,
        ruleset=rule_meta, config=config or {"source": "defaults", "effective_sha256": None},
        environment={"checker": "quirewise_check.audit_check"}, items=[item],
    )
    report["verdict"] = verdict
    report["exit_code"] = exit_code
    report["decision_reasons"] = reasons
    return report
