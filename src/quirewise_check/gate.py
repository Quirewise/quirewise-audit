"""D05 enforcement: planning, required-job aggregation, release and dependency
binding, public artefact leak checks and optional-check isolation."""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from . import TOOL_NAME, __version__
from .config import config_exit_code, config_findings, report_config, resolve_config
from .leaks import LeakScanError, scan_path
from .paths import DEFAULT_RULESET, TOOL_ROOT
from .report import (
    EXIT_INCOMPLETE, EXIT_PASSED, EXIT_VIOLATED, VERDICT_INCOMPLETE,
    VERDICT_PASSED, VERDICT_VIOLATED, build_report, canonical_sha256,
    make_item, resolve_verdict, sha256_bytes, sha256_file, write_outputs,
)
from .ruleset import RulesetError, load_ruleset

ORG_VAR = "QUIREWISE_CHECK_SHA"
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")


class GateError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=True,
    ).stdout


def _git_text(repo, *args):
    return _git(repo, *args).decode("utf-8", errors="replace").strip()


def _read_json(path, code, label):
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        raise GateError(code, "%s is missing" % label)
    except OSError as exc:
        raise GateError(code, "%s is unreadable" % label)
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise GateError(code, "%s is not valid UTF-8 JSON: %s" % (label, exc))
    return data, sha256_bytes(raw)


def _read_org_env(path, variable=ORG_VAR):
    if path:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except FileNotFoundError:
            raise GateError("ORG_ENV_MISSING", "organisation environment fixture is missing")
        except OSError:
            raise GateError("ORG_ENV_MISSING", "organisation environment fixture is unreadable")
        values = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
        if variable not in values:
            raise GateError("ORG_VAR_MISSING", "required organisation variable %s is missing" % variable)
        return values[variable]
    value = os.environ.get(variable)
    if not value:
        raise GateError("ORG_VAR_MISSING", "required organisation variable %s is missing" % variable)
    return value


def run_plan(package, phase, config_path=None, ruleset_path=None, baseline_path=None,
             repo=None, out_dir=None):
    """Resolve trusted profile, effective configuration and required jobs."""
    ruleset = load_ruleset(ruleset_path, baseline_path)
    config = resolve_config(config_path, ruleset, package, phase, repo=repo)
    plan = {
        "schema_version": "1.0",
        "tool": {"name": TOOL_NAME, "version": __version__},
        "ruleset": ruleset.report_metadata(),
        "phase": phase,
        "package": package,
        "repo": config["profile"].get("repo"),
        "profile": config["profile"],
        "flags": config["flags"],
        "optional": config["optional"],
        "dependencies": config["dependencies"],
        "artifacts": config["artifacts"],
        "config": report_config(config),
        "gate_rules": ruleset.gate_rules(phase),
        "required_jobs": [],
        "errors": config["errors"],
        "verdict": VERDICT_PASSED,
        "exit_code": EXIT_PASSED,
    }
    if config["errors"]:
        code = config_exit_code(config)
        plan["exit_code"] = code
        plan["verdict"] = (VERDICT_VIOLATED if code == EXIT_VIOLATED else
                           VERDICT_INCOMPLETE if code == EXIT_INCOMPLETE else VERDICT_PASSED)
        plan["decision_reasons"] = [e["code"] for e in config["errors"]]
    else:
        plan["required_jobs"] = ruleset.required_jobs(phase, config["profile"], config["flags"])
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "plan.json").write_text(json.dumps(plan, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return plan


def _validate_trusted_pin(org_env, tool_repo, ruleset, experiment_fixture):
    """Verify the organisation variable, fixed tool checkout and committed ruleset."""
    issues = []
    details = {"variable": ORG_VAR, "tool_commit": None, "ruleset_from_tool_commit": False}
    try:
        pin = _read_org_env(org_env)
    except GateError as exc:
        issues.append((exc.code, exc.message))
        return details, issues
    details["org_value"] = pin
    if not FULL_SHA.fullmatch(pin):
        issues.append(("ORG_VAR_INVALID", "%s must be a full 40-hex commit, got %r" % (ORG_VAR, pin)))
        return details, issues
    if not tool_repo:
        issues.append(("TOOL_UNREACHABLE", "trusted tool checkout path was not provided"))
        return details, issues
    tool_path = Path(tool_repo)
    if not tool_path.exists() or not (tool_path / ".git").exists():
        issues.append(("TOOL_UNREACHABLE", "trusted tool checkout is missing or not a git worktree"))
        return details, issues
    try:
        head = _git_text(tool_path, "rev-parse", "HEAD")
    except Exception:
        issues.append(("TOOL_UNREACHABLE", "cannot read trusted tool checkout HEAD"))
        return details, issues
    details["checkout_head"] = head
    if head != pin:
        issues.append(("ORG_VAR_MISMATCH",
                       "tool checkout HEAD %s does not match %s=%s" % (head[:12], ORG_VAR, pin[:12])))
    if not experiment_fixture:
        try:
            dirty = _git_text(tool_path, "status", "--porcelain")
        except Exception:
            dirty = ""
        if dirty:
            issues.append(("TOOL_WORKTREE_DIRTY", "trusted tool worktree has uncommitted changes"))
    try:
        committed_ruleset = _git(tool_path, "show", "%s:src/quirewise_check/data/ruleset.json" % pin)
        committed_sha = sha256_bytes(committed_ruleset.replace(b"\r\n", b"\n"))
        if committed_sha != ruleset.sha256:
            issues.append(("RULESET_NOT_FROM_TOOL_COMMIT",
                           "loaded ruleset SHA does not match ruleset.json at the pinned commit"))
        else:
            details["ruleset_from_tool_commit"] = True
            details["committed_ruleset_sha256"] = committed_sha
    except Exception:
        issues.append(("RULESET_NOT_FROM_TOOL_COMMIT", "pinned commit does not contain the ruleset file"))
    if ruleset.data.get("peer_exports"):
        try:
            _rel = ruleset.data["peer_exports"]
            committed_peer = _git(tool_path, "show", "%s:src/quirewise_check/data/%s" % (pin, _rel))
            committed_peer_sha = sha256_bytes(committed_peer.replace(b"\r\n", b"\n"))
            if committed_peer_sha != ruleset.peer_exports_sha256:
                issues.append(("PEER_EXPORTS_NOT_FROM_TOOL_COMMIT",
                               "loaded peer exports snapshot SHA does not match the pinned commit"))
            else:
                details["peer_exports_from_tool_commit"] = True
                details["committed_peer_exports_sha256"] = committed_peer_sha
        except Exception:
            issues.append(("PEER_EXPORTS_NOT_FROM_TOOL_COMMIT",
                           "pinned commit does not contain the peer exports snapshot"))
    try:
        init_text = _git(tool_path, "show", "%s:src/quirewise_check/__init__.py" % pin).decode("utf-8", errors="replace")
        match = re.search(r'__version__\s*=\s*"([^"]+)"', init_text)
        if not match or match.group(1) != __version__:
            issues.append(("TOOL_VERSION_MISMATCH",
                           "pinned tool version does not match the running tool version"))
        else:
            details["pinned_tool_version"] = match.group(1)
    except Exception:
        issues.append(("TOOL_VERSION_MISMATCH", "pinned commit does not contain the tool version"))
    return details, issues


def _is_simulated(report):
    if report.get("simulation") is True:
        return True
    env = report.get("environment") or {}
    return bool(env.get("simulation") is True or env.get("simulated") is True)


def _status_of_item(item):
    return item.get("status") if isinstance(item, dict) else None


def _verify_job_report(report, job_name, ruleset, config, package, phase, candidate,
                       experiment_fixture, profile):
    """Return (job_status, findings, details) for one required job report."""
    incomplete = []
    violated = []
    details = {"job": job_name}
    required_rules = ruleset.job_rules(job_name)
    optional_rules = {name: definition["rule"] for name, definition in ruleset.optional_checks.items()
                      if phase in definition.get("phases", ruleset.phases)}
    # Identity binding.
    expected = {
        "job": job_name,
        "package": package,
        "repo": config["profile"].get("repo"),
        "phase": phase,
        "candidate_sha": candidate,
        "ruleset": ruleset.sha256,
        "tool": (TOOL_NAME, __version__),
        "config": config["effective_sha256"],
    }
    if report.get("job") != expected["job"]:
        incomplete.append(("REPORT_JOB_MISMATCH", "%s: report job is %r" % (job_name, report.get("job"))))
    if report.get("package") != expected["package"]:
        incomplete.append(("REPORT_PACKAGE_MISMATCH", "%s: report package is %r" % (job_name, report.get("package"))))
    if report.get("repo") != expected["repo"]:
        incomplete.append(("REPORT_REPO_MISMATCH", "%s: report repo is %r" % (job_name, report.get("repo"))))
    if report.get("phase") != expected["phase"]:
        incomplete.append(("REPORT_PHASE_MISMATCH", "%s: report phase is %r" % (job_name, report.get("phase"))))
    if report.get("candidate_sha") != expected["candidate_sha"]:
        incomplete.append(("CANDIDATE_MISMATCH",
                           "%s: report is bound to candidate %r, expected %r" % (
                               job_name, report.get("candidate_sha"), expected["candidate_sha"])))
    rule_meta = report.get("ruleset") or {}
    if rule_meta.get("sha256") != expected["ruleset"]:
        incomplete.append(("RULESET_SHA_MISMATCH",
                           "%s: report ruleset SHA %r does not match trusted %r" % (
                               job_name, rule_meta.get("sha256"), expected["ruleset"])))
    if rule_meta.get("peer_exports_sha256") != ruleset.peer_exports_sha256:
        incomplete.append(("PEER_EXPORTS_MISMATCH",
                           "%s: report peer-exports snapshot SHA does not match the trusted snapshot" % job_name))
    tool = report.get("tool") or {}
    if tool.get("name") != expected["tool"][0] or tool.get("version") != expected["tool"][1]:
        incomplete.append(("TOOL_VERSION_MISMATCH",
                           "%s: report tool %r/%r does not match trusted %s/%s" % (
                               job_name, tool.get("name"), tool.get("version"),
                               expected["tool"][0], expected["tool"][1])))
    report_config_info = report.get("config") or {}
    if report_config_info.get("effective_sha256") != expected["config"]:
        incomplete.append(("CONFIG_MISMATCH",
                           "%s: report effective configuration does not match the gate configuration" % job_name))
    if _is_simulated(report) and not experiment_fixture:
        incomplete.append(("SIMULATED_EVIDENCE_REJECTED",
                           "%s: simulated job report rejected outside an explicit local fixture run" % job_name))

    items = report.get("items")
    if not isinstance(items, list) or not items:
        incomplete.append(("EMPTY_RESULT", "%s: report has no item results" % job_name))
        details["status"] = "incomplete"
        return "incomplete", ["%s: %s" % (code, msg) for code, msg in incomplete + violated], details
    by_id = {item.get("id"): item for item in items if isinstance(item, dict)}
    details["required_rules"] = required_rules
    for rule_id in required_rules:
        item = by_id.get(rule_id)
        if item is None:
            incomplete.append(("MISSING_REQUIRED_RULE", "%s: required rule %s is missing from the report" % (job_name, rule_id)))
            continue
        status = _status_of_item(item)
        if status == "passed":
            continue
        if rule_id == "P12" and not config["flags"]["public_context"] and status == "not-applicable":
            continue
        if status == "violated":
            violated.append(("RULE_VIOLATED", "%s: required rule %s violated" % (job_name, rule_id)))
        elif status in {"incomplete", "skipped", "not-run", "error"}:
            incomplete.append(("RULE_INCOMPLETE", "%s: required rule %s status is %r" % (job_name, rule_id, status)))
        else:
            incomplete.append(("MANDATORY_RULE_NOT_PASSED",
                               "%s: mandatory rule %s cannot be %r" % (job_name, rule_id, status)))

    # Optional checks: exactly the effective optional configuration may be used.
    for option_name, option_rule in optional_rules.items():
        expected_value = config["optional"].get(option_name, ruleset.optional_checks[option_name]["default"])
        item = by_id.get(option_rule)
        if item is None:
            if job_name == "static":
                incomplete.append(("OPTIONAL_NOT_RECORDED",
                                   "%s: optional check %s is not recorded in the report" % (job_name, option_name)))
            continue
        status = _status_of_item(item)
        if expected_value == "off":
            if status != "off":
                incomplete.append(("OPTIONAL_MISMATCH",
                                   "%s: optional check %s configured off but report status is %r" % (job_name, option_name, status)))
        elif expected_value == "warn":
            if status not in {"passed", "warn"}:
                if status in {"incomplete", "skipped", "not-run", "error"}:
                    incomplete.append(("OPTIONAL_INCOMPLETE",
                                       "%s: optional check %s status is %r" % (job_name, option_name, status)))
                else:
                    incomplete.append(("OPTIONAL_MISMATCH",
                                       "%s: optional check %s configured warn but report status is %r" % (job_name, option_name, status)))
        else:  # error
            if status == "violated":
                violated.append(("OPTIONAL_VIOLATED", "%s: optional check %s failed as configured" % (job_name, option_name)))
            elif status in {"passed"}:
                pass
            elif status in {"incomplete", "skipped", "not-run", "error"}:
                incomplete.append(("OPTIONAL_INCOMPLETE",
                                   "%s: optional check %s status is %r" % (job_name, option_name, status)))
            else:
                incomplete.append(("OPTIONAL_MISMATCH",
                                   "%s: optional check %s configured error but report status is %r" % (job_name, option_name, status)))

    # Empty-check detection: every rule item must carry at least one check or detail.
    for item in items:
        if isinstance(item, dict) and item.get("status") == "passed":
            if not item.get("checks") and not item.get("details"):
                incomplete.append(("EMPTY_RESULT",
                                   "%s: rule %s passed without any recorded check" % (job_name, item.get("id"))))

    # Recompute the job's own verdict from its items and require consistency.
    try:
        verdict, exit_code, _ = resolve_verdict(items)
    except Exception:
        verdict, exit_code = VERDICT_INCOMPLETE, EXIT_INCOMPLETE
    if report.get("verdict") != verdict or report.get("exit_code") != exit_code:
        incomplete.append(("REPORT_TAMPERED",
                           "%s: report verdict/exit code is inconsistent with its own item results" % job_name))
    details["report_verdict"] = report.get("verdict")
    details["report_exit_code"] = report.get("exit_code")
    details["item_count"] = len(items)
    if incomplete:
        details["status"] = "incomplete"
        return "incomplete", ["%s: %s" % (code, msg) for code, msg in incomplete + violated], details
    if violated:
        details["status"] = "violated"
        return "violated", ["%s: %s" % (code, msg) for code, msg in violated], details
    details["status"] = "passed"
    return "passed", [], details


def _load_report_file(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise GateError("REPORT_MISSING", "job report is missing")
    except OSError:
        raise GateError("REPORT_UNREADABLE", "job report is unreadable")
    except Exception as exc:
        raise GateError("REPORT_INVALID", "job report is not valid JSON: %s" % exc)
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        raise GateError("REPORT_INVALID", "job report is not a quirewise-check report")
    return data


def run_gate(package, phase, candidate, base=None, report_paths=None, config_path=None,
             ruleset_path=None, baseline_path=None, org_env=None, tool_repo=None,
             public_artifacts=None, tag_target=None, artifact_manifest=None,
             abi_evidence=None, dependency_reports=None, experiment_fixture=False,
             out_dir=None, repo=None):
    """Aggregate required job reports and contract checks into a final decision."""
    ruleset = load_ruleset(ruleset_path, baseline_path)
    config = resolve_config(config_path, ruleset, package, phase, repo=repo)
    candidate = candidate or ""
    base = base or None
    report_paths = list(report_paths or [])
    dependency_reports = list(dependency_reports or [])
    profile = config["profile"]
    extra = {
        "org": None,
        "trusted_tool": None,
        "required_jobs": [],
        "jobs": [],
        "public_artifacts": None,
        "release": None,
        "dependencies": None,
        "config_errors": config["errors"],
        "experiment_fixture": bool(experiment_fixture),
    }
    findings = []
    incompletes = []
    checks = []
    details = {}

    def finish(items, code=None, detail_extra=None):
        report = build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="gate", phase=phase,
            package=package, repo=profile.get("repo", "quirewise-" + package),
            candidate_sha=candidate or "unbound", base_sha=base,
            ruleset=ruleset.report_metadata(), config=report_config(config),
            environment={"checker": "quirewise_check.gate",
                         "experiment_fixture": bool(experiment_fixture),
                         "simulation": bool(experiment_fixture)},
            items=items, extra=extra,
        )
        if out_dir:
            write_outputs(out_dir, report)
        return report

    # 0. Configuration errors fail closed before any report is trusted.
    if config["errors"]:
        mandatory = [e for e in config["errors"] if e["severity"] == "violation"]
        messages = ["%s: %s" % (e["code"], e["message"]) for e in config["errors"]]
        if mandatory:
            item = make_item("P10", ruleset.rule("P10")["title"], "mandatory", "violated",
                             findings=messages, code="MANDATORY_DISABLED",
                             details={"errors": config["errors"]})
            return finish([item])
        rule_id = "P13" if any(e["code"] == "UNREGISTERED_REPO" for e in config["errors"]) else "P10"
        item = make_item(rule_id, ruleset.rule(rule_id)["title"], "mandatory", "incomplete",
                         findings=messages, code=config["errors"][0]["code"],
                         details={"errors": config["errors"]}, executed=False)
        return finish([item])

    if not FULL_SHA.fullmatch(candidate or ""):
        item = make_item("P17", ruleset.rule("P17")["title"], "mandatory", "incomplete",
                         findings=["CANDIDATE_INVALID: candidate must be a full 40-hex commit"],
                         code="CANDIDATE_INVALID", executed=False)
        return finish([item])

    # 1. Trusted pinning (P11).
    pin_details, pin_issues = _validate_trusted_pin(org_env, tool_repo, ruleset, experiment_fixture)
    extra["org"] = {"variable": ORG_VAR, "value": pin_details.get("org_value")}
    extra["trusted_tool"] = {
        "commit": pin_details.get("org_value"),
        "checkout_head": pin_details.get("checkout_head"),
        "ruleset_from_tool_commit": pin_details.get("ruleset_from_tool_commit"),
        "peer_exports_from_tool_commit": pin_details.get("peer_exports_from_tool_commit"),
        "peer_exports_sha256": ruleset.peer_exports_sha256,
        "pinned_tool_version": pin_details.get("pinned_tool_version"),
    }
    p11 = make_item("P11", ruleset.rule("P11")["title"], "mandatory",
                    "incomplete" if pin_issues else "passed",
                    findings=["%s: %s" % issue for issue in pin_issues],
                    checks=[{"ok": not pin_issues,
                             "detail": "trusted tool and ruleset pin verified" if not pin_issues else
                             "pin verification incomplete"}],
                    details=pin_details, code=pin_issues[0][0] if pin_issues else None,
                    executed=not pin_issues)
    items = [p11]

    # 2. Optional isolation (P10): configuration is valid; effective map recorded.
    items.append(make_item(
        "P10", ruleset.rule("P10")["title"], "mandatory", "passed",
        checks=[{"ok": True, "detail": "only registered optional checks configured; mandatory checks intact"}],
        details={"effective_optional": config["optional"],
                 "mandatory_rules": [r for r in ruleset.rule_summary()
                                     if r["tier"] in {"mandatory", "conditional"} and r["enforced"]]},
    ))

    # 3. Required jobs and report aggregation (P17).
    required_jobs = ruleset.required_jobs(phase, profile, config["flags"])
    extra["required_jobs"] = required_jobs
    reports = []
    for index, path in enumerate(report_paths):
        try:
            reports.append((path, _load_report_file(path)))
        except GateError as exc:
            incompletes.append(("REPORT_UNREADABLE", "%s: %s" % (exc.code, exc.message)))
    by_job = {}
    for path, report in reports:
        name = report.get("job")
        if name in by_job:
            incompletes.append(("DUPLICATE_JOB_REPORT", "duplicate report for job %r" % name))
        else:
            by_job[name] = report
    extra_jobs = sorted(set(by_job) - set(required_jobs))
    extra["extra_jobs"] = extra_jobs
    job_results = []
    job_findings = ["%s: %s" % (code, message) for code, message in incompletes]
    job_incomplete = ["reports"] if incompletes else []
    job_violated = []
    for job_name in required_jobs:
        report = by_job.get(job_name)
        if report is None:
            job_findings.append("MISSING_JOB: required job %s has no report" % job_name)
            job_incomplete.append(job_name)
            job_results.append({"job": job_name, "status": "incomplete", "reason": "missing report"})
            continue
        status, findings_list, job_detail = _verify_job_report(
            report, job_name, ruleset, config, package, phase, candidate,
            experiment_fixture, profile)
        job_detail["report_sha256"] = canonical_sha256(report)
        job_results.append(job_detail)
        if status == "violated":
            job_violated.append(job_name)
            job_findings.extend(findings_list)
        elif status == "incomplete":
            job_incomplete.append(job_name)
            job_findings.extend(findings_list)
        else:
            job_detail["status"] = "passed"
    extra["jobs"] = job_results
    if job_incomplete:
        p17_status = "incomplete"
    elif job_violated:
        p17_status = "violated"
    else:
        p17_status = "passed"
    p17 = make_item("P17", ruleset.rule("P17")["title"], "mandatory", p17_status,
                    findings=job_findings,
                    checks=[{"ok": p17_status == "passed",
                             "detail": "required jobs: %s; failed/not-complete: %s" % (
                                 ", ".join(required_jobs), ", ".join(job_incomplete + job_violated) or "none")}],
                    details={"required_jobs": required_jobs,
                             "job_status": {row["job"]: row.get("status") for row in job_results},
                             "reports_received": sorted(by_job),
                             "extra_jobs": extra_jobs},
                    code=job_findings[0].split(":", 1)[0] if job_findings else None)
    items.append(p17)

    # 4. Public artefact leak check (P12).
    p12_required = bool(config["flags"]["public_artifacts_required"]) or bool(public_artifacts)
    if p12_required:
        if not public_artifacts:
            item = make_item("P12", ruleset.rule("P12")["title"], "mandatory", "incomplete",
                             findings=["MISSING_PUBLIC_ARTIFACTS: public artefact bundle was not supplied"],
                             code="MISSING_PUBLIC_ARTIFACTS", executed=False)
        else:
            try:
                leak = scan_path(public_artifacts, ruleset, apply_excludes=False)
            except LeakScanError as exc:
                item = make_item("P12", ruleset.rule("P12")["title"], "mandatory", "incomplete",
                                 findings=["%s: %s" % (exc.code, exc.message)], code=exc.code,
                                 executed=False)
                extra["public_artifacts"] = {"status": "incomplete", "code": exc.code}
            else:
                leak_findings = ["%s:%s %s" % (f["path"], f["line"], f["pattern"]) for f in leak["findings"]]
                item = make_item(
                    "P12", ruleset.rule("P12")["title"], "mandatory",
                    "violated" if leak_findings else "passed",
                    findings=leak_findings,
                    checks=[{"ok": not leak_findings,
                             "detail": "%d artefact files scanned" % len(leak["scanned"]["files"])}],
                    details={"files_scanned": len(leak["scanned"]["files"]),
                             "skipped_binary": len(leak["scanned"]["skipped_binary"]),
                             "skipped_large": len(leak["scanned"]["skipped_large"])},
                )
                extra["public_artifacts"] = {
                    "status": item["status"],
                    "scanned_files": len(leak["scanned"]["files"]),
                    "findings": len(leak_findings),
                }
    else:
        item = make_item("P12", ruleset.rule("P12")["title"], "mandatory", "not-applicable",
                         details={"reason": "private repository and no public artefact bundle supplied"},
                         executed=False)
    items.append(item)

    # 5. Release contract (P09).
    release_contract = ruleset.data.get("release_contract", {})
    release_types = set(release_contract.get("product_types", []))
    abi_types = set(release_contract.get("abi_required_product_types", []))
    release_required = phase == "release" and (profile.get("product_type") in release_types
                                               or bool(profile.get("release_abi_required")))
    if release_required:
        release_findings = []
        release_incomplete = []
        release_details = {"tag_target": None, "artifact_manifest": None, "abi_evidence": None}
        if not tag_target:
            release_incomplete.append("TAG_TARGET_MISSING: release tag target commit was not supplied")
        elif tag_target != candidate:
            release_findings.append("TAG_TARGET_MISMATCH: tag target %s does not match candidate %s" % (
                tag_target, candidate))
        release_details["tag_target"] = tag_target
        if not artifact_manifest:
            release_incomplete.append("ARTIFACT_MANIFEST_MISSING: release package manifest was not supplied")
        else:
            try:
                manifest_data, manifest_sha = _read_json(artifact_manifest, "ARTIFACT_MANIFEST_MISSING",
                                                         "release artifact manifest")
            except GateError as exc:
                release_incomplete.append("%s: %s" % (exc.code, exc.message))
                manifest_data, manifest_sha = None, None
            if manifest_data is not None:
                artifact_root = Path(artifact_manifest).resolve().parent
                release_details["artifact_manifest_sha256"] = manifest_sha
                if _is_simulated(manifest_data) and not experiment_fixture:
                    release_incomplete.append("SIMULATED_EVIDENCE_REJECTED: simulated package manifest rejected")
                if manifest_data.get("candidate_sha") != candidate:
                    release_findings.append("ARTIFACT_CANDIDATE_MISMATCH: manifest candidate does not match")
                if manifest_data.get("ruleset_sha256") != ruleset.sha256:
                    release_findings.append("ARTIFACT_RULESET_MISMATCH: manifest ruleset does not match trusted ruleset")
                if not manifest_data.get("version"):
                    release_incomplete.append("ARTIFACT_VERSION_MISSING: manifest version is empty")
                artifacts = manifest_data.get("artifacts")
                if not isinstance(artifacts, list) or not artifacts:
                    release_incomplete.append("EMPTY_RESULT: artifact manifest lists no artifacts")
                    artifacts = []
                verified = []
                for index, artifact in enumerate(artifacts):
                    if not isinstance(artifact, dict) or not artifact.get("path") or not artifact.get("sha256"):
                        release_incomplete.append("ARTIFACT_ENTRY_INVALID: artifacts[%d] is incomplete" % index)
                        continue
                    path = Path(artifact["path"])
                    if not path.is_absolute():
                        path = artifact_root / path
                    label = Path(artifact["path"]).name if Path(artifact["path"]).is_absolute() else artifact["path"]
                    if not path.is_file():
                        release_incomplete.append("ARTIFACT_MISSING: %s" % label)
                        continue
                    actual = sha256_file(path)
                    if actual != artifact["sha256"]:
                        release_findings.append("ARTIFACT_HASH_MISMATCH: %s" % label)
                    else:
                        verified.append({"path": label, "sha256": actual})
                release_details["artifacts_verified"] = verified
        abi_required = profile.get("product_type") in abi_types or bool(profile.get("release_abi_required"))
        if abi_required:
            if not abi_evidence:
                release_incomplete.append("ABI_EVIDENCE_MISSING: SDK release requires ABI evidence")
            else:
                try:
                    abi_data, abi_sha = _read_json(abi_evidence, "ABI_EVIDENCE_MISSING", "ABI evidence")
                except GateError as exc:
                    release_incomplete.append("%s: %s" % (exc.code, exc.message))
                    abi_data, abi_sha = None, None
                if abi_data is not None:
                    release_details["abi_evidence_sha256"] = abi_sha
                    if _is_simulated(abi_data) and not experiment_fixture:
                        release_incomplete.append("SIMULATED_EVIDENCE_REJECTED: simulated ABI evidence rejected")
                    if abi_data.get("candidate_sha") != candidate:
                        release_findings.append("ABI_BINDING_MISMATCH: ABI evidence candidate does not match")
                    if abi_data.get("ruleset_sha256") != ruleset.sha256:
                        release_findings.append("ABI_BINDING_MISMATCH: ABI evidence ruleset does not match")
                    exports = abi_data.get("exports") or abi_data.get("export_symbols")
                    if not isinstance(exports, list) or not exports:
                        release_incomplete.append("EMPTY_RESULT: ABI evidence lists no exports")
                    if not abi_data.get("abi_version"):
                        release_incomplete.append("ABI_VERSION_MISSING: ABI evidence has no abi_version")
                    release_details["abi_version"] = abi_data.get("abi_version")
                    release_details["export_count"] = len(exports) if isinstance(exports, list) else 0
        else:
            release_details["abi_evidence"] = "not-applicable"
        if release_incomplete:
            p09_status = "incomplete"
        elif release_findings:
            p09_status = "violated"
        else:
            p09_status = "passed"
        p09 = make_item("P09", ruleset.rule("P09")["title"], "conditional", p09_status,
                        findings=release_findings + release_incomplete,
                        checks=[{"ok": p09_status == "passed",
                                 "detail": "release contract %s" % p09_status}],
                        details=release_details,
                        code=(release_incomplete[0].split(":", 1)[0] if release_incomplete else
                              release_findings[0].split(":", 1)[0] if release_findings else None))
        items.append(p09)
        extra["release"] = {"status": p09_status, **release_details}
    else:
        items.append(make_item("P09", ruleset.rule("P09")["title"], "conditional", "not-applicable",
                               details={"reason": "not a release phase for a release-contract product type"},
                               executed=False))

    # 6. Dependency-upgrade binding (P18).
    if phase == "dependency-upgrade":
        dep_findings = []
        dep_incomplete = []
        dep_details = {"declared": config["dependencies"], "records": []}
        if not config["dependencies"]:
            dep_incomplete.append("NO_DEPENDENCIES_DECLARED: dependency-upgrade phase declares no dependencies")
        dep_reports = []
        for index, path in enumerate(dependency_reports):
            try:
                dep_reports.append(_load_report_file(path))
            except GateError as exc:
                dep_incomplete.append("%s: %s" % (exc.code, exc.message))
        for dep in config["dependencies"]:
            dep_name = dep["package"]
            dep_commit = dep["commit"]
            matching = [report for report in dep_reports
                        if report.get("package") == dep_name and report.get("candidate_sha") == dep_commit]
            other = [report for report in dep_reports
                     if report.get("package") == dep_name and report.get("candidate_sha") != dep_commit]
            record = {"package": dep_name, "commit": dep_commit, "status": "incomplete"}
            if not matching:
                if other:
                    stale = sorted({r.get("candidate_sha") for r in other})
                    dep_incomplete.append("NO_RECORD_FOR_SHA: %s has check records only for other commit(s) %s" % (
                        dep_name, ", ".join(str(s)[:12] for s in stale)))
                    record["reason"] = "stale record for other commit"
                else:
                    dep_incomplete.append("RECHECK_REQUIRED: %s at %s has no check record" % (
                        dep_name, dep_commit[:12]))
                    record["reason"] = "recheck required"
                dep_details["records"].append(record)
                continue
            if len(matching) > 1:
                dep_incomplete.append("DUPLICATE_DEPENDENCY_REPORT: %s at %s has multiple reports" % (
                    dep_name, dep_commit[:12]))
                dep_details["records"].append(record)
                continue
            report = matching[0]
            record["report_sha256"] = canonical_sha256(report)
            if _is_simulated(report) and not experiment_fixture:
                dep_incomplete.append("SIMULATED_EVIDENCE_REJECTED: %s check record is simulated" % dep_name)
                dep_details["records"].append(record)
                continue
            if report.get("job") != "static":
                dep_incomplete.append("DEPENDENCY_RECORD_INVALID: %s record is not a static check report" % dep_name)
                dep_details["records"].append(record)
                continue
            if (report.get("ruleset") or {}).get("sha256") != ruleset.sha256:
                dep_incomplete.append("RULESET_SHA_MISMATCH: %s record uses a different ruleset" % dep_name)
                dep_details["records"].append(record)
                continue
            tool = report.get("tool") or {}
            if tool.get("name") != TOOL_NAME or tool.get("version") != __version__:
                dep_incomplete.append("TOOL_VERSION_MISMATCH: %s record uses a different tool version" % dep_name)
                dep_details["records"].append(record)
                continue
            if report.get("verdict") == "passed" and report.get("exit_code") == 0:
                record["status"] = "passed"
            elif report.get("verdict") == "violated" or report.get("exit_code") == 1:
                record["status"] = "violated"
                dep_findings.append("DEPENDENCY_CHECK_FAILED: %s at %s check failed" % (dep_name, dep_commit[:12]))
            else:
                record["status"] = "incomplete"
                dep_incomplete.append("DEPENDENCY_CHECK_INCOMPLETE: %s at %s check did not complete" % (
                    dep_name, dep_commit[:12]))
            dep_details["records"].append(record)
        if dep_incomplete:
            p18_status = "incomplete"
        elif dep_findings:
            p18_status = "violated"
        else:
            p18_status = "passed"
        p18 = make_item("P18", ruleset.rule("P18")["title"], "conditional", p18_status,
                        findings=dep_findings + dep_incomplete,
                        checks=[{"ok": p18_status == "passed",
                                 "detail": "dependency check records: %s" % p18_status}],
                        details=dep_details,
                        code=(dep_incomplete[0].split(":", 1)[0] if dep_incomplete else
                              dep_findings[0].split(":", 1)[0] if dep_findings else None))
        items.append(p18)
        extra["dependencies"] = {"status": p18_status, **dep_details}
    else:
        items.append(make_item("P18", ruleset.rule("P18")["title"], "conditional", "not-applicable",
                               details={"reason": "not a dependency-upgrade phase"}, executed=False))

    # 7. Registration coverage (P13).
    items.append(make_item("P13", ruleset.rule("P13")["title"], "mandatory", "passed",
                           checks=[{"ok": True, "detail": "package %s registered; required jobs derived from trusted profile" % package}],
                           details={"product_type": profile.get("product_type"),
                                    "visibility": profile.get("visibility"),
                                    "has_native_code": config["flags"]["has_native_code"]}))
    return finish(items)
