"""Unified ``qw-check`` command line entry point."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import TOOL_NAME, __version__
from .report import EXIT_INCOMPLETE, VERDICT_INCOMPLETE, build_report, make_item, redact_paths, write_outputs, write_outputs as _write


def _error_report(job, phase, package, repo, code, message, ruleset=None):
    rule_id = {"check": "P10", "gate": "P17", "corpus": "P16", "capability": "P15",
               "cleanliness": "P07", "runtime": "P08", "leaks": "P12"}.get(job, "P10")
    title = "Check completion"
    rule_meta = ruleset.report_metadata() if ruleset is not None else {
        "name": "quirewise-check-ruleset", "version": "unknown", "sha256": "0" * 64,
        "baseline_sha256": None, "rules": 0,
    }
    item = make_item(rule_id, title, "mandatory", "incomplete",
                     findings=["%s: %s" % (code, redact_paths(message))],
                     code=code, executed=False)
    return build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job=job, phase=phase,
        package=package, repo=repo, candidate_sha="unbound", base_sha=None,
        ruleset=rule_meta,
        config={"source": "defaults", "file_sha256": None,
                "effective": {}, "effective_sha256": None},
        environment={"checker": "quirewise_check.cli"}, items=[item],
    )


def _write_and_print(report, out_dir, json_stdout=False):
    if out_dir:
        write_outputs(out_dir, report)
    if json_stdout:
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    else:
        summary = report.get("summary", {})
        print("%s %s: %s (exit %s) package=%s phase=%s candidate=%s ruleset=%s" % (
            report["tool"]["name"], report["tool"]["version"], report["verdict"],
            report["exit_code"], report["package"], report["phase"],
            str(report.get("candidate_sha"))[:12], report["ruleset"]["sha256"][:12]))
        for item in report.get("items", []):
            if item.get("status") in {"passed", "ok"}:
                continue
            print("  - %s [%s] %s" % (item.get("id"), item.get("status"), item.get("title")))
            for finding in item.get("findings", [])[:12]:
                print("      " + redact_paths(str(finding)))
    return report["exit_code"]


def _load_ruleset_quiet(ruleset_path, baseline_path):
    try:
        from .ruleset import load_ruleset
        return load_ruleset(ruleset_path, baseline_path)
    except Exception:
        return None


def cmd_version(args):
    print("%s %s" % (TOOL_NAME, __version__))
    return 0


def cmd_rules(args):
    from .ruleset import load_ruleset
    ruleset = load_ruleset(args.ruleset, args.baseline)
    summary = {
        "tool": {"name": TOOL_NAME, "version": __version__},
        "ruleset": ruleset.report_metadata(),
        "rules": ruleset.rule_summary(),
        "jobs": {name: {"tier": definition.get("tier"), "rules": definition.get("rules", []),
                        "when": definition.get("when")}
                 for name, definition in ruleset.jobs.items()},
        "required_jobs": ruleset.data.get("required_jobs", {}),
        "optional_checks": ruleset.optional_checks,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    print("%s %s · ruleset %s (%s)" % (TOOL_NAME, __version__, ruleset.sha256[:12], ruleset.version))
    for job, definition in summary["jobs"].items():
        print("job %-12s tier=%-11s rules=%s" % (job, definition["tier"], ",".join(definition["rules"])))
    for row in summary["rules"]:
        print("%-4s %-11s %-9s enforced=%-5s %s" % (
            row["id"], row["tier"], row["checker"], str(row["enforced"]).lower(), row["title"]))
    return 0


def cmd_plan(args):
    from .gate import run_plan
    plan = run_plan(args.package, args.phase, args.config, args.ruleset,
                    args.baseline, args.repo, args.out)
    if args.out is None:
        print(json.dumps(plan, ensure_ascii=False, sort_keys=True))
    else:
        # The workflow consumes plan.json; stdout intentionally stays compact.
        print("%s plan: %s (exit %s) required_jobs=%s" % (
            TOOL_NAME, plan["verdict"], plan["exit_code"], ",".join(plan["required_jobs"]) or "-"))
        for error in plan.get("errors", []):
            print("  - %s: %s" % (error["code"], redact_paths(error["message"])))
    return plan["exit_code"]


def cmd_check(args):
    from .audit_check import CheckError, run_static_job
    from .ruleset import RulesetError
    out = args.out
    try:
        report = run_static_job(
            args.repo, args.package, args.phase, args.ruleset, args.baseline,
            args.config, args.candidate, args.base, args.execution_context,
            args.performance_report, args.extended_samples, out)
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("check", args.phase, args.package,
                               args.repo and ("quirewise-" + args.package), code, message,
                               _load_ruleset_quiet(args.ruleset, args.baseline))
    return _write_and_print(report, out)


def cmd_workspace(args):
    from .audit_check import run_workspace_job
    out = args.out
    try:
        report = run_workspace_job(args.workspace, args.ref, args.fetch, args.ruleset,
                                   args.baseline, out, args.snapshot)
        if report is None:
            print("%s workspace snapshot written" % TOOL_NAME)
            return 0
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("workspace", "merge", "workspace", "quirewise-workspace",
                               code, message, _load_ruleset_quiet(args.ruleset, args.baseline))
    return _write_and_print(report, out)


def cmd_cleanliness(args):
    from .cleanliness import run_cleanliness
    out = args.out
    try:
        report = run_cleanliness(args.package, args.candidate, args.base, out,
                                 args.ruleset, args.baseline, args.config, args.phase,
                                 args.cc)
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("cleanliness", args.phase, args.package,
                               "quirewise-" + args.package, code, message,
                               _load_ruleset_quiet(args.ruleset, args.baseline))
        if out:
            write_outputs(out, report)
    return _write_and_print(report, out)


def cmd_runtime(args):
    from .runtime import run_runtime
    out = args.out
    try:
        report = run_runtime(args.package, args.candidate, out, args.ruleset,
                             args.baseline, args.config, args.phase, args.cc)
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("runtime", args.phase, args.package,
                               "quirewise-" + args.package, code, message,
                               _load_ruleset_quiet(args.ruleset, args.baseline))
        if out:
            write_outputs(out, report)
    return _write_and_print(report, out)


def cmd_corpus(args):
    from .corpus import run_corpus
    out = args.out
    try:
        report = run_corpus(
            args.manifest, args.schema_dir, args.provider, args.ir, args.observed,
            args.ruleset, args.baseline, args.config, args.phase, args.package,
            args.candidate_sha, args.exclude_format, args.corpus_root,
            args.require_results, args.require_provider, out, args.mode)
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("corpus", args.phase, args.package,
                               "quirewise-" + args.package, code, message,
                               _load_ruleset_quiet(args.ruleset, args.baseline))
    return _write_and_print(report, out)


def cmd_capability(args):
    from .capability import run_capability
    out = args.out
    try:
        report = run_capability(
            args.matrix, args.schema, args.schema_dir, args.ruleset, args.baseline,
            args.config, args.phase, args.package, args.candidate_sha,
            args.corpus_manifest, out)
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("capability", args.phase, args.package,
                               "quirewise-" + args.package, code, message,
                               _load_ruleset_quiet(args.ruleset, args.baseline))
    return _write_and_print(report, out)


def cmd_leaks(args):
    from .leaks import LeakScanError, scan_path
    from .ruleset import load_ruleset
    out = args.out
    try:
        ruleset = load_ruleset(args.ruleset, args.baseline)
        scan = scan_path(args.path, ruleset, apply_excludes=args.apply_excludes)
        findings = ["%s:%s %s" % (f["path"], f["line"], f["pattern"]) for f in scan["findings"]]
        item = make_item("P12", ruleset.rule("P12")["title"], "mandatory",
                         "violated" if findings else "passed",
                         findings=findings,
                         checks=[{"ok": not findings,
                                  "detail": "%d files scanned" % len(scan["scanned"]["files"])}],
                         details={"files_scanned": len(scan["scanned"]["files"]),
                                  "skipped_binary": len(scan["scanned"]["skipped_binary"]),
                                  "skipped_large": len(scan["scanned"]["skipped_large"]),
                                  "label": args.label})
        config = {"source": "none", "file_sha256": None,
                  "effective": {"label": args.label}, "effective_sha256": None}
        report = build_report(
            tool_name=TOOL_NAME, tool_version=__version__, job="leaks", phase="merge",
            package=args.package, repo=args.label, candidate_sha="unbound", base_sha=None,
            ruleset=ruleset.report_metadata(), config=config,
            environment={"checker": "quirewise_check.leaks", "apply_excludes": bool(args.apply_excludes)},
            items=[item], extra={"leak_scan": {"scanned": len(scan["scanned"]["files"]),
                                               "skipped_binary": len(scan["scanned"]["skipped_binary"]),
                                               "findings": len(findings)}})
    except Exception as exc:
        code = getattr(exc, "code", "LEAK_SCAN_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("leaks", "merge", args.package, args.label, code, message,
                               _load_ruleset_quiet(args.ruleset, args.baseline))
    return _write_and_print(report, out)


def cmd_gate(args):
    from .gate import run_gate
    out = args.out
    try:
        report = run_gate(
            args.package, args.phase, args.candidate, args.base, args.reports,
            args.config, args.ruleset, args.baseline, args.org_env, args.tool_repo,
            args.public_artifacts, args.tag_target, args.artifact_manifest,
            args.abi_evidence, args.dependency_report, args.experiment_fixture,
            out, args.repo)
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        report = _error_report("gate", args.phase, args.package,
                               args.repo or ("quirewise-" + args.package), code, message,
                               _load_ruleset_quiet(args.ruleset, args.baseline))
        if out:
            write_outputs(out, report)
    return _write_and_print(report, out)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="qw-check",
        description="Quirewise structural, corpus and release gate checks.",
    )
    parser.add_argument("--version", action="version", version="%s %s" % (TOOL_NAME, __version__))
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("version", help="print tool version")
    p.set_defaults(func=cmd_version)

    p = sub.add_parser("rules", help="print rule summary and ruleset SHA")
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_rules)

    p = sub.add_parser("plan", help="resolve trusted profile, optional configuration and required jobs")
    p.add_argument("--package", required=True)
    p.add_argument("--phase", choices=["merge", "release", "dependency-upgrade"], default="merge")
    p.add_argument("--config", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--repo")
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("check", help="run the static audit job")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--phase", choices=["merge", "release", "dependency-upgrade"], default="merge")
    p.add_argument("--candidate", default="HEAD")
    p.add_argument("--base")
    p.add_argument("--config", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--execution-context", choices=["public", "caller-local"], default="public")
    p.add_argument("--performance-report", type=Path)
    p.add_argument("--extended-samples", type=Path)
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("workspace", help="compare combined public checkouts against the reviewed baseline")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--fetch", action="store_true")
    p.add_argument("--snapshot", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_workspace)

    p = sub.add_parser("cleanliness", help="run the dead-code and build-coverage job")
    p.add_argument("--package", required=True)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--phase", choices=["merge", "release", "dependency-upgrade"], default="merge")
    p.add_argument("--config", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--cc", default="clang-18")
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_cleanliness)

    p = sub.add_parser("runtime", help="run the native leak-detection job")
    p.add_argument("--package", required=True)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--phase", choices=["merge", "release", "dependency-upgrade"], default="merge")
    p.add_argument("--config", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--cc", default="gcc")
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_runtime)

    p = sub.add_parser("corpus", help="validate corpus manifest, schemas, protocol outputs and results")
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--schema-dir", type=Path)
    p.add_argument("--provider", type=Path)
    p.add_argument("--ir", type=Path, action="append", default=[])
    p.add_argument("--observed", type=Path)
    p.add_argument("--corpus-root", type=Path)
    p.add_argument("--exclude-format", action="append", default=[])
    p.add_argument("--mode", choices=["artifacts", "full"])
    p.add_argument("--require-results", action="store_true")
    p.add_argument("--require-provider", action="store_true")
    p.add_argument("--package", default="conformance")
    p.add_argument("--phase", choices=["merge", "release", "dependency-upgrade"], default="merge")
    p.add_argument("--candidate-sha")
    p.add_argument("--config", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_corpus)

    p = sub.add_parser("capability", help="validate a capability-matrix artefact")
    p.add_argument("--matrix", type=Path, required=True)
    p.add_argument("--schema", type=Path)
    p.add_argument("--schema-dir", type=Path)
    p.add_argument("--corpus-manifest", type=Path)
    p.add_argument("--package", default="conformance")
    p.add_argument("--phase", choices=["merge", "release", "dependency-upgrade"], default="merge")
    p.add_argument("--candidate-sha")
    p.add_argument("--config", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_capability)

    p = sub.add_parser("leaks", help="scan public trees or artefacts for internal material")
    p.add_argument("--path", type=Path, required=True)
    p.add_argument("--label", default="public-artifacts")
    p.add_argument("--package", default="public-artifacts")
    p.add_argument("--apply-excludes", action="store_true")
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_leaks)

    p = sub.add_parser("gate", help="aggregate required job reports and contract checks")
    p.add_argument("--phase", choices=["merge", "release", "dependency-upgrade"], default="merge")
    p.add_argument("--package", required=True)
    p.add_argument("--candidate", required=True)
    p.add_argument("--base")
    p.add_argument("--reports", nargs="+", default=[])
    p.add_argument("--config", type=Path)
    p.add_argument("--ruleset", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--org-env", type=Path)
    p.add_argument("--tool-repo", type=Path)
    p.add_argument("--public-artifacts", type=Path)
    p.add_argument("--tag-target")
    p.add_argument("--artifact-manifest", type=Path)
    p.add_argument("--abi-evidence", type=Path)
    p.add_argument("--dependency-report", type=Path, action="append", default=[])
    p.add_argument("--experiment-fixture", action="store_true")
    p.add_argument("--repo")
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_gate)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SystemExit:
        raise
    except Exception as exc:
        code = getattr(exc, "code", "CHECKER_ERROR")
        message = redact_paths(getattr(exc, "message", str(exc)))
        print("%s: %s: %s" % (TOOL_NAME, code, message), file=sys.stderr)
        return EXIT_INCOMPLETE


if __name__ == "__main__":
    raise SystemExit(main())
