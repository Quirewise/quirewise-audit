"""Trusted ruleset, repository registry and baseline loading."""
from __future__ import annotations

import json
from pathlib import Path

from .edit_project import valid_contract as valid_edit_project_contract
from .ir_protocol import HEADERS, valid_contract
from .paths import DEFAULT_BASELINE, DEFAULT_RULESET
from .report import sha256_bytes, sha256_file


class RulesetError(Exception):
    """Incomplete or invalid trusted input; callers map this to exit code 2."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class Ruleset:
    def __init__(self, path, data, raw_sha256, baseline_path, baseline, baseline_sha256,
                 peer_path=None, peer_exports=None, peer_exports_sha256=None):
        self.path = Path(path)
        self.data = data
        self.sha256 = raw_sha256
        self.baseline_path = Path(baseline_path)
        self.baseline = baseline
        self.baseline_sha256 = baseline_sha256
        self.peer_exports_path = Path(peer_path) if peer_path else None
        self.peer_exports_data = peer_exports or {}
        self.peer_exports = {name: entry["exports"] for name, entry in
                             (self.peer_exports_data.get("packages") or {}).items()}
        self.peer_exports_sha256 = peer_exports_sha256
        self.allowed = data["allowed"]
        self.caller_only = data["caller_only"]
        self.rules = {rule["id"]: rule for rule in data.get("rules", [])}
        self.repositories = data.get("repositories", {})
        self.jobs = data.get("jobs", {})
        self.optional_checks = data.get("optional_checks", {})
        self.phases = list(data.get("phases", []))

    # ------------------------------------------------------------------ info
    @property
    def name(self):
        return self.data.get("name", "quirewise-check-ruleset")

    @property
    def version(self):
        return self.data.get("version", "unknown")

    @property
    def limits(self):
        return self.data["limits"]

    def policy(self):
        """Policy dictionary consumed by the structural engine."""
        return {
            "limits": self.data["limits"],
            "aliases": self.data["aliases"],
            "allowed": self.data["allowed"],
            "external": self.data["external"],
            "caller_only": self.data["caller_only"],
            "components": self.data["components"],
            "repositories": self.data["repositories"],
            "peer_exports": self.peer_exports,
            "overage_allowances": self.data.get("overage_allowances", {}),
        }

    def report_metadata(self):
        return {
            "name": self.name,
            "version": self.version,
            "sha256": self.sha256,
            "baseline_sha256": self.baseline_sha256,
            "peer_exports_sha256": self.peer_exports_sha256,
            "rules": len(self.rules),
        }

    def rule_summary(self):
        rows = []
        for rule in self.data.get("rules", []):
            rows.append({
                "id": rule["id"],
                "title": rule["title"],
                "tier": rule["tier"],
                "checker": rule.get("checker"),
                "enforced": bool(rule.get("enforced", True)),
                "coverage": rule.get("coverage", "full"),
                "phases": rule.get("phases", []),
            })
        return rows

    def job_rules(self, job):
        return list(self.jobs.get(job, {}).get("rules", []))

    def rule(self, rule_id):
        try:
            return self.rules[rule_id]
        except KeyError:
            raise RulesetError("UNKNOWN_RULE", "ruleset does not define rule " + rule_id)

    # --------------------------------------------------------------- profiles
    def profile(self, package):
        profile = self.repositories.get(package)
        if profile is None:
            raise RulesetError("UNREGISTERED_REPO",
                               "package %r is not registered in the trusted repository registry" % package)
        return dict(profile)

    def required_jobs(self, phase, profile, config_flags):
        """Determine required jobs from phase, trusted profile and caller flags.

        Caller configuration may request additional conditional checks but can
        never remove a job required by the trusted profile.
        """
        if phase not in self.phases:
            raise RulesetError("UNKNOWN_PHASE", "unknown phase %r" % phase)
        jobs = []
        for job in self.data.get("required_jobs", {}).get(phase, []):
            if job not in jobs:
                jobs.append(job)
        for name, definition in self.jobs.items():
            when = definition.get("when")
            if not when:
                continue
            matched = True
            for key, expected in when.items():
                if key == "has_native_code":
                    actual = profile.get("has_native_code", False)
                elif key == "corpus_required":
                    actual = bool(profile.get("corpus_required", False) or config_flags.get("corpus_required", False))
                elif key == "capability_matrix_required":
                    actual = bool(profile.get("capability_matrix_required", False) or
                                  config_flags.get("capability_matrix_required", False))
                elif key == "phase":
                    actual = phase
                else:
                    actual = profile.get(key)
                if isinstance(expected, list):
                    matched = actual in expected
                else:
                    matched = actual == expected
                if not matched:
                    break
            if matched and name not in jobs:
                jobs.append(name)
        return jobs

    def gate_rules(self, phase):
        rules = list(self.data.get("gate_rules", {}).get("all", []))
        rules.extend(self.data.get("gate_rules", {}).get(phase, []))
        return rules


def _read_json(path, code, label):
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        raise RulesetError(code, "%s is missing" % label)
    except OSError as exc:
        raise RulesetError(code, "%s is unreadable: %s" % (label, exc))
    try:
        normalized = raw.replace(b"\r\n", b"\n")
        data = json.loads(normalized.decode("utf-8"))
    except Exception as exc:
        raise RulesetError(code, "%s is not valid UTF-8 JSON: %s" % (label, exc))
    if not isinstance(data, dict):
        raise RulesetError(code, "%s must be a JSON object" % label)
    # The canonical ruleset/baseline SHA is calculated over LF-normalized
    # bytes so Windows checkouts and Linux blobs agree.
    return data, normalized


def load_ruleset(path=None, baseline=None):
    ruleset_path = Path(path) if path else DEFAULT_RULESET
    data, raw = _read_json(ruleset_path, "RULESET_MISSING", "ruleset")
    ruleset_sha = sha256_bytes(raw)
    baseline_path = Path(baseline) if baseline else DEFAULT_BASELINE
    baseline_data, baseline_raw = _read_json(baseline_path, "BASELINE_MISSING", "baseline")
    baseline_sha = sha256_bytes(baseline_raw)
    validate_ruleset_data(data, baseline_data)
    peer_path = None
    peer_data = {}
    peer_sha = None
    if data.get("peer_exports"):
        peer_path = ruleset_path.parent / data["peer_exports"]
        peer_data, peer_raw = _read_json(peer_path, "PEER_EXPORTS_MISSING", "peer exports snapshot")
        validate_peer_exports(data, peer_data)
        peer_sha = sha256_bytes(peer_raw)
    if "ir" in data["repositories"]:
        ir_exports = peer_data.get("packages", {}).get("ir", {}).get("exports", [])
        if sorted(ir_exports) != list(HEADERS):
            raise RulesetError("PEER_EXPORTS_INVALID", "missing or mismatched standalone IR exports")
    return Ruleset(ruleset_path, data, ruleset_sha, baseline_path, baseline_data, baseline_sha,
                   peer_path, peer_data, peer_sha)


def validate_peer_exports(data, peer_data):
    """Validate the reviewed public exports snapshot for non-baseline repos."""
    if peer_data.get("schema_version") != "1.0":
        raise RulesetError("PEER_EXPORTS_INVALID", "unsupported peer exports schema_version")
    packages = peer_data.get("packages")
    if not isinstance(packages, dict):
        raise RulesetError("PEER_EXPORTS_INVALID", "peer exports packages must be an object")
    registry = data["repositories"]
    eligible = {name for name, profile in registry.items()
                if not profile.get("baseline_package") and profile.get("visibility") == "public"}
    unknown = sorted(set(packages) - eligible)
    if unknown:
        raise RulesetError("PEER_EXPORTS_INVALID",
                           "peer exports contain unregistered or baseline packages: %s" % unknown)
    for name, entry in packages.items():
        if not isinstance(entry, dict):
            raise RulesetError("PEER_EXPORTS_INVALID", "peer entry %s is not an object" % name)
        if entry.get("repo") != registry[name].get("repo"):
            raise RulesetError("PEER_EXPORTS_INVALID", "peer entry %s has wrong repo" % name)
        sha = entry.get("sha")
        if not isinstance(sha, str) or len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha):
            raise RulesetError("PEER_EXPORTS_INVALID", "peer entry %s has non-40-hex sha" % name)
        exports = entry.get("exports")
        if not isinstance(exports, list) or not all(isinstance(item, str) and item.startswith("quirewise/")
                                                    for item in exports):
            raise RulesetError("PEER_EXPORTS_INVALID", "peer entry %s has invalid exports" % name)


def validate_ruleset_data(data, baseline):
    required = ["schema_version", "name", "version", "phases", "limits", "aliases",
                "allowed", "external", "caller_only", "components", "repositories",
                "jobs", "required_jobs", "rules"]
    for key in required:
        if key not in data:
            raise RulesetError("RULESET_INVALID", "ruleset is missing %r" % key)
    if data["schema_version"] != "1.0":
        raise RulesetError("RULESET_INVALID", "unsupported ruleset schema_version")
    phases = data["phases"]
    tiers = {"mandatory", "conditional", "optional"}
    ids = set()
    for rule in data["rules"]:
        if not isinstance(rule, dict) or "id" not in rule:
            raise RulesetError("RULESET_INVALID", "rule without id")
        if rule["id"] in ids:
            raise RulesetError("RULESET_INVALID", "duplicate rule id " + rule["id"])
        ids.add(rule["id"])
        if rule.get("tier") not in tiers:
            raise RulesetError("RULESET_INVALID", "rule %s has invalid tier" % rule["id"])
    for name, definition in data["jobs"].items():
        for rule_id in definition.get("rules", []):
            if rule_id not in ids:
                raise RulesetError("RULESET_INVALID", "job %s references unknown rule %s" % (name, rule_id))
        when = definition.get("when", {})
        if "phase" in when and not isinstance(when["phase"], list):
            raise RulesetError("RULESET_INVALID", "job %s phase condition must be a list" % name)
    for phase in phases:
        for job in data.get("required_jobs", {}).get(phase, []):
            if job not in data["jobs"]:
                raise RulesetError("RULESET_INVALID", "phase %s requires unknown job %s" % (phase, job))
    for name, option in data.get("optional_checks", {}).items():
        if option.get("rule") not in ids:
            raise RulesetError("RULESET_INVALID", "optional check %s references unknown rule" % name)
        if option.get("default") not in {"error", "warn", "off"}:
            raise RulesetError("RULESET_INVALID", "optional check %s has invalid default" % name)
    registry = data["repositories"]
    for pkg in registry:
        if pkg not in data["allowed"] and pkg not in data["caller_only"]:
            raise RulesetError("RULESET_INVALID",
                               "registered package %s is absent from allowed/caller_only" % pkg)
    if "ir" in registry:
        ir = registry["ir"]
        if (data["allowed"].get("ir") != [] or ir.get("has_native_code") is not True
                or ir.get("product_type") != "library" or ir.get("baseline_package") is not False
                or ir.get("public_context") is not True or ir.get("repo") != "quirewise-ir"
                or not valid_contract(ir.get("protocol"))):
            raise RulesetError("RULESET_INVALID", "invalid standalone IR profile or protocol lock")
    baseline_packages = {name for name, profile in registry.items()
                         if profile.get("baseline_package")}
    baseline_keys = set(baseline)
    if baseline_packages != baseline_keys:
        missing = sorted(baseline_packages - baseline_keys)
        extra = sorted(baseline_keys - baseline_packages)
        raise RulesetError(
            "BASELINE_MISMATCH",
            "baseline package set does not match the trusted registry "
            "(missing in baseline: %s; unregistered baseline packages: %s)" % (missing, extra),
        )
    for pkg, profile in registry.items():
        if profile.get("product_type") not in {"library", "cli", "sdk", "corpus",
                                               "integration", "distribution"}:
            raise RulesetError("RULESET_INVALID", "package %s has invalid product_type" % pkg)
        if profile.get("visibility") not in {"public", "private"}:
            raise RulesetError("RULESET_INVALID", "package %s has invalid visibility" % pkg)
        if "corpus_mode" in profile and profile["corpus_mode"] not in {"artifacts", "full"}:
            raise RulesetError("RULESET_INVALID", "package %s has invalid corpus_mode" % pkg)
        if "edit_project" in profile and not valid_edit_project_contract(profile["edit_project"]):
            raise RulesetError("RULESET_INVALID", "package %s has invalid edit_project contract" % pkg)
    allowances = data.get("overage_allowances", {})
    if not isinstance(allowances, dict):
        raise RulesetError("RULESET_INVALID", "overage_allowances must be an object")
    for pkg, paths in allowances.items():
        if pkg not in registry or not isinstance(paths, dict):
            raise RulesetError("RULESET_INVALID", "overage_allowances has invalid package %s" % pkg)
        for path, caps in paths.items():
            if (not isinstance(path, str) or not path or path.startswith("/")
                    or ".." in path.split("/") or "\\" in path):
                raise RulesetError("RULESET_INVALID", "overage_allowances has invalid path in %s" % pkg)
            if (not isinstance(caps, list) or len(caps) != 2
                    or not all(type(value) is int and value >= 0 for value in caps)):
                raise RulesetError("RULESET_INVALID", "overage_allowances has invalid caps for %s/%s" % (pkg, path))
    if "peer_exports" in data and not isinstance(data["peer_exports"], str):
        raise RulesetError("RULESET_INVALID", "peer_exports must be a file name")
    for pkg, decision in (data.get("gate_rules", {}).items()):
        for rule_id in decision:
            if rule_id not in ids:
                raise RulesetError("RULESET_INVALID", "gate rule %s is not defined" % rule_id)
    transitions = data.get("expected_transitions", [])
    if not isinstance(transitions, list):
        raise RulesetError("RULESET_INVALID", "expected_transitions must be a list")
    for entry in transitions:
        if not isinstance(entry, dict):
            raise RulesetError("RULESET_INVALID", "expected transition entry must be an object")
        if entry.get("rule") not in ids:
            raise RulesetError("RULESET_INVALID", "expected transition references unknown rule")
        if entry.get("status") not in {"open", "resolved"}:
            raise RulesetError("RULESET_INVALID", "expected transition status must be open or resolved")
        if entry.get("owner") not in registry:
            raise RulesetError("RULESET_INVALID", "expected transition owner is not registered")
        if not isinstance(entry.get("consumers"), list) or not entry.get("consumers"):
            raise RulesetError("RULESET_INVALID", "expected transition must list consumers")
        if not isinstance(entry.get("owner_cards"), list) or not entry.get("owner_cards"):
            raise RulesetError("RULESET_INVALID", "expected transition must list owner cards")
