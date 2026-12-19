"""Shared helpers for the unittest suite (stdlib only)."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from quirewise_check import TOOL_NAME, __version__
from quirewise_check.config import report_config, resolve_config
from quirewise_check.report import build_report, make_item
from quirewise_check.ruleset import load_ruleset

RULESET = load_ruleset()


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def make_tool_repo(root):
    """Create a minimal committed tool repo with the current ruleset and version."""
    root = Path(root)
    (root / "src" / "quirewise_check" / "data").mkdir(parents=True, exist_ok=True)
    source_ruleset = RULESET.path
    (root / "src" / "quirewise_check" / "data" / "ruleset.json").write_bytes(source_ruleset.read_bytes())
    if RULESET.peer_exports_path is not None:
        (root / "src" / "quirewise_check" / "data" / "peer-exports.json").write_bytes(
            RULESET.peer_exports_path.read_bytes())
    (root / "src" / "quirewise_check" / "__init__.py").write_text(
        'TOOL_NAME = "%s"\n__version__ = "%s"\n' % (TOOL_NAME, __version__), encoding="utf-8")
    env = dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
               GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "fixture tool"]):
        subprocess.run(["git", *args], cwd=root, check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True,
                         text=True).stdout.strip()
    return root, sha


def config_for(package, phase="merge", config_path=None, repo=None):
    return resolve_config(config_path, RULESET, package, phase, repo=repo)


def rule_meta():
    return RULESET.report_metadata()


def passed_item(rule_id, checks=True, details=None, status="passed"):
    rule = RULESET.rule(rule_id)
    return make_item(rule_id, rule["title"], rule["tier"], status,
                     checks=[{"ok": True, "detail": "fixture check"}] if checks else [],
                     details=details or ({"fixture": True} if not checks else {}))


def off_item(option_name):
    definition = RULESET.optional_checks[option_name]
    rule = RULESET.rule(definition["rule"])
    return make_item(rule["id"], rule["title"], "optional", "off",
                     details={"reason": "disabled by effective configuration"},
                     effective={"option": option_name, "value": "off"}, executed=False)


def static_report(package, repo, candidate, phase="merge", config_path=None,
                  config_result=None, extra_items=None, base_sha=None, ruleset=None,
                  optional_items=None):
    config = config_result or config_for(package, phase, config_path, repo=repo)
    items = [passed_item(rule_id) for rule_id in RULESET.job_rules("static")]
    if optional_items is None:
        items.extend(off_item(name) for name in RULESET.optional_checks)
    else:
        items.extend(optional_items)
    if extra_items:
        items.extend(extra_items)
    return build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job="static", phase=phase,
        package=package, repo=repo, candidate_sha=candidate, base_sha=base_sha,
        ruleset=rule_meta(), config=report_config(config),
        environment={"checker": "fixture", "git_objects_only": True}, items=items,
    )


def job_report(job, package, repo, candidate, phase="merge", config_path=None,
               config_result=None, status="passed", base_sha=None):
    config = config_result or config_for(package, phase, config_path, repo=repo)
    rule_ids = RULESET.job_rules(job)
    items = [passed_item(rule_id) for rule_id in rule_ids]
    if status == "violated":
        items = [make_item(RULESET.rule(rule_ids[0])["id"], RULESET.rule(rule_ids[0])["title"],
                           RULESET.rule(rule_ids[0])["tier"], "violated",
                           findings=["fixture violation"],
                           checks=[{"ok": False, "detail": "fixture violation"}])
                 for rule_id in rule_ids]
    elif status == "incomplete":
        items = [make_item(RULESET.rule(rule_ids[0])["id"], RULESET.rule(rule_ids[0])["title"],
                           RULESET.rule(rule_ids[0])["tier"], "incomplete",
                           findings=["fixture incomplete"],
                           checks=[{"ok": False, "detail": "fixture incomplete"}], executed=False)]
    return build_report(
        tool_name=TOOL_NAME, tool_version=__version__, job=job, phase=phase,
        package=package, repo=repo, candidate_sha=candidate, base_sha=base_sha,
        ruleset=rule_meta(), config=report_config(config),
        environment={"checker": "fixture"}, items=items,
    )
