"""Shared report model, deterministic hashing and exit-code resolution.

Exit codes follow the published gate contract:
  0  passed: every required check executed and passed
  1  violated: at least one rule was violated
  2  incomplete: a required check could not be completed (missing input,
     dependency, environment, report, skipped/timed-out/crashed work, or a
     configuration error).  Incomplete takes precedence over a violation so
     that an unexecuted mandatory check can never be reported as a clean run.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

_ABSOLUTE_PATH_PATTERNS = [
    re.compile(r'''(?i)\b[A-Za-z]:\\[^\s"'<>|]+'''),
    re.compile(r'''\b[A-Za-z]:/[^\s"'<>|]+'''),
    re.compile(r'''/mnt/[a-z]/[^\s"'<>|]*'''),
    re.compile(r'''/(?:home|tmp|var/tmp|workspace|runner)/[^\s"'<>|]*'''),
]


def redact_paths(text):
    """Replace local absolute paths in public messages with a neutral token."""
    if not isinstance(text, str):
        return text
    result = text
    for pattern in _ABSOLUTE_PATH_PATTERNS:
        result = pattern.sub("<path>", result)
    return result


EXIT_PASSED = 0
EXIT_VIOLATED = 1
EXIT_INCOMPLETE = 2

VERDICT_PASSED = "passed"
VERDICT_VIOLATED = "violated"
VERDICT_INCOMPLETE = "incomplete"

ITEM_STATUSES = {
    "passed", "violated", "incomplete", "warn", "off", "not-applicable",
    "skipped", "not-run", "error",
}
INCOMPLETE_STATUSES = {"incomplete", "skipped", "not-run", "error", "unavailable"}
VIOLATION_STATUSES = {"violated"}
NON_BLOCKING_STATUSES = {"passed", "warn", "off", "not-applicable"}


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_sha256(obj):
    return sha256_bytes(canonical_json(obj).encode("utf-8"))


def make_item(rule_id, title, tier, status, findings=None, checks=None,
              details=None, effective=None, coverage=None, code=None,
              executed=True):
    """Build one per-rule/per-contract verdict item."""
    if status not in ITEM_STATUSES:
        raise ValueError("unknown item status: " + status)
    item = {
        "id": rule_id,
        "title": title,
        "tier": tier,
        "status": status,
        "executed": bool(executed),
        "findings": list(findings or []),
        "checks": list(checks or []),
        "details": details if details is not None else {},
    }
    if effective is not None:
        item["effective"] = effective
    if coverage is not None:
        item["coverage"] = coverage
    if code is not None:
        item["code"] = code
    return item


def summarize_items(items):
    summary = {
        "total": len(items),
        "passed": 0,
        "violated": 0,
        "incomplete": 0,
        "warn": 0,
        "off": 0,
        "not_applicable": 0,
        "skipped": 0,
    }
    for item in items:
        status = item.get("status", "incomplete")
        key = status.replace("-", "_")
        if key in summary:
            summary[key] += 1
        elif status in {"not-run", "error", "unavailable"}:
            summary["incomplete"] += 1
    return summary


def resolve_verdict(items, extra_incomplete=False, extra_violated=False):
    """Return (verdict, exit_code, reason_codes).

    Incomplete dominates: a run in which any required item or report could not
    be completed cannot pass, even if another item also found a violation.
    """
    incomplete = list(extra_incomplete if isinstance(extra_incomplete, list) else ())
    violated = list(extra_violated if isinstance(extra_violated, list) else ())
    for item in items:
        status = item.get("status", "incomplete")
        if status in INCOMPLETE_STATUSES:
            incomplete.append(item.get("id", "unknown"))
        elif status in VIOLATION_STATUSES:
            violated.append(item.get("id", "unknown"))
    if incomplete:
        return VERDICT_INCOMPLETE, EXIT_INCOMPLETE, incomplete
    if violated:
        return VERDICT_VIOLATED, EXIT_VIOLATED, violated
    return VERDICT_PASSED, EXIT_PASSED, []


def build_report(*, tool_name, tool_version, job, phase, package, repo,
                 candidate_sha, base_sha, ruleset, config, environment,
                 items, extra=None):
    """Build the common report envelope.

    ``ruleset`` is the small dictionary written into the report (name,
    version, sha256, baseline_sha256, source).  ``environment`` must not
    contain local absolute paths or secrets.
    """
    verdict, exit_code, reasons = resolve_verdict(items)
    summary = summarize_items(items)
    report = {
        "schema_version": "1.0",
        "tool": {
            "name": tool_name,
            "version": tool_version,
            "ruleset_sha256": ruleset["sha256"],
        },
        "job": job,
        "phase": phase,
        "package": package,
        "repo": repo,
        "candidate_sha": candidate_sha,
        "base_sha": base_sha,
        "ruleset": ruleset,
        "config": config,
        "environment": environment,
        "items": items,
        "summary": summary,
        "verdict": verdict,
        "exit_code": exit_code,
        "decision_reasons": reasons,
    }
    if extra:
        for key, value in extra.items():
            report[key] = value
    return report


def safe_relative(path, root):
    """Return a POSIX relative path when possible; never leak an absolute path."""
    try:
        relative = Path(path).resolve().relative_to(Path(root).resolve())
        return relative.as_posix()
    except Exception:
        return Path(path).name


def write_outputs(out_dir, report, extra_lines=None):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "report.json"
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    lines = [
        "## quirewise-check — " + report["verdict"],
        "",
        f"Job `{report['job']}` · phase `{report['phase']}` · package `{report['package']}` · "
        f"candidate `{report['candidate_sha']}` · ruleset `{report['ruleset']['sha256'][:12]}` · "
        f"tool `{report['tool']['name']} {report['tool']['version']}`",
        "",
        f"Exit code {report['exit_code']} · passed {report['summary']['passed']} · "
        f"violated {report['summary']['violated']} · incomplete {report['summary']['incomplete']} · "
        f"warn {report['summary']['warn']} · off {report['summary']['off']} · "
        f"not-applicable {report['summary']['not_applicable']}",
        "",
    ]
    for item in report.get("items", []):
        lines.append(
            f"- {item['status']} · {item['tier']} · `{item['id']}` {item['title']}"
            + (f" — {len(item.get('findings', []))} finding(s)" if item.get("findings") else "")
        )
        for finding in item.get("findings", [])[:20]:
            lines.append(f"  - {finding}")
        for check in item.get("checks", []):
            if not check.get("ok", True):
                lines.append(f"  - check: {check.get('detail', '')}")
    if extra_lines:
        lines.extend(["", *extra_lines])
    summary_path = out / "summary.md"
    summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report_path, summary_path


def load_report(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        raise ValueError("not a quirewise-check report")
    return data
