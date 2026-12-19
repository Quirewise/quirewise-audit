import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from quirewise_check.gate import run_gate
from quirewise_check.report import build_report, make_item, sha256_file

from helpers import RULESET, job_report, make_tool_repo, off_item, static_report, write_json

CANDIDATE = "1" * 40
BASE = "2" * 40
STATE_DIR = "." + "agent"


class GateTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.tool, self.tool_sha = make_tool_repo(self.tmp / "tool")
        self.org_env = self.tmp / "org.env"
        self.org_env.write_text("QUIREWISE_CHECK_SHA=%s\n" % self.tool_sha, encoding="utf-8")
        self.artifacts = self.tmp / "public-artifacts"
        self.artifacts.mkdir()
        (self.artifacts / "log.txt").write_text("public build log\n", encoding="utf-8")
        self.reports = self.tmp / "reports"
        self.reports.mkdir()
        self.cfg = write_json(self.tmp / "config.json", {
            "schema_version": "1.0",
            "optional": {"performance-observation": "off", "extended-samples": "off"},
        })

    def tearDown(self):
        self._tmp.cleanup()

    def write_report(self, report, name):
        return write_json(self.reports / (name + ".json"), report)

    def base_reports(self, package="types", phase="merge", candidate=CANDIDATE,
                     config_path=None, report_config_override=None):
        config_path = self.cfg if config_path is None else config_path
        repo = "quirewise-" + package
        reports = [
            static_report(package, repo, candidate, phase, config_path=config_path),
            job_report("cleanliness", package, repo, candidate, phase, config_path=config_path),
            job_report("runtime", package, repo, candidate, phase, config_path=config_path),
        ]
        paths = []
        for report in reports:
            paths.append(self.write_report(report, report["job"]))
        return paths

    def gate(self, **kwargs):
        package = kwargs.get("package", "types")
        phase = kwargs.get("phase", "merge")
        config_path = kwargs.get("config_path", self.cfg)
        if "report_paths" not in kwargs:
            kwargs["report_paths"] = self.base_reports(package=package, phase=phase,
                                                       config_path=config_path)
        args = dict(
            package="types", phase="merge", candidate=CANDIDATE, base=BASE,
            config_path=self.cfg, org_env=self.org_env, tool_repo=self.tool,
            public_artifacts=self.artifacts,
        )
        args.update(kwargs)
        return run_gate(**args)

    def test_merge_normal_control_passes(self):
        report = self.gate()
        self.assertEqual(report["exit_code"], 0, report["items"])
        self.assertEqual(report["verdict"], "passed")
        ids = {item["id"]: item["status"] for item in report["items"]}
        self.assertEqual(ids["P11"], "passed")
        self.assertEqual(ids["P17"], "passed")
        self.assertEqual(ids["P12"], "passed")
        self.assertEqual(ids["P09"], "not-applicable")
        self.assertEqual(ids["P18"], "not-applicable")

    def test_missing_report_blocks(self):
        paths = self.base_reports()
        report = self.gate(report_paths=paths[:2])
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("MISSING_JOB", " | ".join(report["items"][2]["findings"]))

    def test_skipped_job_blocks(self):
        paths = self.base_reports()
        skipped = job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge",
                             config_path=self.cfg)
        skipped["items"] = [make_item("P08", RULESET.rule("P08")["title"], "conditional",
                                      "skipped", findings=["skipped by runner"],
                                      checks=[{"ok": False, "detail": "skipped"}], executed=False)]
        skipped["verdict"], skipped["exit_code"] = "incomplete", 2
        paths[2] = self.write_report(skipped, "runtime-skipped")
        report = self.gate(report_paths=paths)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["items"][2]["status"], "incomplete")

    def test_commit_swap_blocks(self):
        other = "3" * 40
        paths = self.base_reports()
        stale = job_report("runtime", "types", "quirewise-types", other, "merge", config_path=self.cfg)
        paths[2] = self.write_report(stale, "runtime-stale")
        report = self.gate(report_paths=paths)
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("CANDIDATE_MISMATCH", " | ".join(report["items"][2]["findings"]))

    def test_wrong_ruleset_sha_blocks(self):
        paths = self.base_reports()
        bad = job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge", config_path=self.cfg)
        bad["ruleset"]["sha256"] = "f" * 64
        paths[2] = self.write_report(bad, "runtime-wrong-rules")
        report = self.gate(report_paths=paths)
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("RULESET_SHA_MISMATCH", " | ".join(report["items"][2]["findings"]))

    def test_forged_same_name_success_blocks(self):
        paths = self.base_reports()
        forged = job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge", config_path=self.cfg)
        forged["items"] = []
        forged["verdict"], forged["exit_code"] = "passed", 0
        paths[2] = self.write_report(forged, "runtime-forged")
        report = self.gate(report_paths=paths)
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("EMPTY_RESULT", " | ".join(report["items"][2]["findings"]))

    def test_tampered_report_blocks(self):
        paths = self.base_reports()
        bad = job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge", config_path=self.cfg)
        bad["items"] = [make_item("P08", RULESET.rule("P08")["title"], "conditional", "violated",
                                  findings=["leak"], checks=[{"ok": False, "detail": "leak"}])]
        bad["verdict"], bad["exit_code"] = "passed", 0  # lie about the verdict
        paths[2] = self.write_report(bad, "runtime-tampered")
        report = self.gate(report_paths=paths)
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("REPORT_TAMPERED", " | ".join(report["items"][2]["findings"]))

    def test_duplicate_job_reports_block(self):
        paths = self.base_reports()
        duplicate = job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge", config_path=self.cfg)
        paths.append(self.write_report(duplicate, "runtime-duplicate"))
        report = self.gate(report_paths=paths)
        self.assertEqual(report["exit_code"], 2)

    def test_job_violation_returns_one(self):
        paths = self.base_reports()
        failed = job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge",
                            config_path=self.cfg, status="violated")
        paths[2] = self.write_report(failed, "runtime-failed")
        report = self.gate(report_paths=paths)
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["items"][2]["status"], "violated")

    def test_simulated_report_requires_experiment_flag(self):
        paths = self.base_reports()
        sim = job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge", config_path=self.cfg)
        sim["simulation"] = True
        paths[2] = self.write_report(sim, "runtime-sim")
        blocked = self.gate(report_paths=paths)
        self.assertEqual(blocked["exit_code"], 2)
        self.assertIn("SIMULATED_EVIDENCE_REJECTED", " | ".join(blocked["items"][2]["findings"]))
        allowed = self.gate(report_paths=paths, experiment_fixture=True)
        self.assertEqual(allowed["exit_code"], 0)

    # ------------------------------------------------------------ optional
    def _optional_gate(self, value, status):
        cfg = write_json(self.tmp / ("opt-%s.json" % value), {
            "schema_version": "1.0",
            "optional": {"performance-observation": value, "extended-samples": "off"},
        })
        if value == "off":
            item = off_item("performance-observation")
        else:
            item = make_item("O01", RULESET.rule("O01")["title"], "optional", status,
                             findings=["p95 exceeds threshold"] if status != "passed" else [],
                             checks=[{"ok": status == "passed", "detail": "performance observation"}],
                             effective={"option": "performance-observation", "value": value})
        reports = [
            static_report("types", "quirewise-types", CANDIDATE, "merge", config_path=cfg,
                          optional_items=[item, off_item("extended-samples")]),
            job_report("cleanliness", "types", "quirewise-types", CANDIDATE, "merge", config_path=cfg),
            job_report("runtime", "types", "quirewise-types", CANDIDATE, "merge", config_path=cfg),
        ]
        paths = [self.write_report(r, r["job"] + "-" + value) for r in reports]
        static = reports[0]
        return static, self.gate(report_paths=paths, config_path=cfg)

    def test_optional_isolation(self):
        off_static, off_report = self._optional_gate("off", "off")
        warn_static, warn_report = self._optional_gate("warn", "warn")
        error_static, error_report = self._optional_gate("error", "violated")
        self.assertEqual(off_report["exit_code"], 0)
        self.assertEqual(warn_report["exit_code"], 0)
        self.assertEqual(error_report["exit_code"], 1)
        mandatory = ["P01", "P02", "P03", "P04", "P05", "P12", "P13", "P14"]
        for rule_id in mandatory:
            off_item_ = next(i for i in off_static["items"] if i["id"] == rule_id)
            warn_item = next(i for i in warn_static["items"] if i["id"] == rule_id)
            err_item = next(i for i in error_static["items"] if i["id"] == rule_id)
            self.assertEqual(off_item_["status"], warn_item["status"])
            self.assertEqual(off_item_["status"], err_item["status"])
        self.assertEqual(error_report["items"][2]["status"], "violated")

    # ------------------------------------------------------------- config
    def test_disabling_mandatory_is_rejected(self):
        cfg = write_json(self.tmp / "bad.json", {"rules": {"P01": "off"}})
        report = self.gate(config_path=cfg)
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["items"][0]["code"], "MANDATORY_DISABLED")

    def test_unknown_option_is_incomplete(self):
        cfg = write_json(self.tmp / "bad2.json", {"optional": {"nope": "off"}})
        report = self.gate(config_path=cfg)
        self.assertEqual(report["exit_code"], 2)

    def test_unregistered_repo_blocks(self):
        report = self.gate(package="unregistered")
        self.assertEqual(report["exit_code"], 2)

    # ---------------------------------------------------------------- pin
    def test_missing_org_var_blocks(self):
        empty = self.tmp / "empty.env"
        empty.write_text("OTHER=value\n", encoding="utf-8")
        report = self.gate(org_env=empty)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["items"][0]["code"], "ORG_VAR_MISSING")

    def test_short_or_floating_org_var_blocks(self):
        env = self.tmp / "short.env"
        env.write_text("QUIREWISE_CHECK_SHA=main\n", encoding="utf-8")
        report = self.gate(org_env=env)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["items"][0]["code"], "ORG_VAR_INVALID")

    def test_wrong_tool_commit_blocks(self):
        env = self.tmp / "wrong.env"
        env.write_text("QUIREWISE_CHECK_SHA=%s\n" % ("a" * 40), encoding="utf-8")
        report = self.gate(org_env=env)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["items"][0]["code"], "ORG_VAR_MISMATCH")

    def test_unreachable_tool_blocks(self):
        report = self.gate(tool_repo=self.tmp / "missing-tool")
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["items"][0]["code"], "TOOL_UNREACHABLE")

    def test_tampered_peer_exports_pin_blocks(self):
        tool2, sha2 = make_tool_repo(self.tmp / "tool-tampered-peer")
        peer_path = tool2 / "src/quirewise_check/data/peer-exports.json"
        peer_path.write_text(peer_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
        import subprocess
        subprocess.run(["git", "add", "."], cwd=tool2, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "tamper peer snapshot"], cwd=tool2, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        sha2 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tool2, check=True,
                              capture_output=True, text=True).stdout.strip()
        env2 = self.tmp / "org2.env"
        env2.write_text("QUIREWISE_CHECK_SHA=%s\n" % sha2, encoding="utf-8")
        report = self.gate(tool_repo=tool2, org_env=env2)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["items"][0]["code"], "PEER_EXPORTS_NOT_FROM_TOOL_COMMIT")

    # ------------------------------------------------------------- leaks
    def test_public_artifact_leak_blocks(self):
        (self.artifacts / "leak.txt").write_text("see " + STATE_DIR + "/plans/x\n", encoding="utf-8")
        report = self.gate()
        self.assertEqual(report["exit_code"], 1)
        p12 = next(item for item in report["items"] if item["id"] == "P12")
        self.assertEqual(p12["status"], "violated")

    def test_missing_public_artifacts_is_incomplete(self):
        report = self.gate(public_artifacts=None)
        self.assertEqual(report["exit_code"], 2)
        p12 = next(item for item in report["items"] if item["id"] == "P12")
        self.assertEqual(p12["status"], "incomplete")

    # ----------------------------------------------------------- release
    def _release_fixtures(self, candidate=CANDIDATE):
        artifact = self.tmp / "package.bin"
        artifact.write_bytes(b"verified package bytes\n")
        digest = sha256_file(artifact)
        manifest = write_json(self.tmp / "release-manifest.json", {
            "schema_version": "1.0",
            "candidate_sha": candidate,
            "ruleset_sha256": RULESET.sha256,
            "version": "1.0.0",
            "license": "MIT",
            "artifacts": [{"path": artifact.name, "sha256": digest}],
        })
        abi = write_json(self.tmp / "abi.json", {
            "candidate_sha": candidate,
            "ruleset_sha256": RULESET.sha256,
            "abi_version": "1.0.0",
            "exports": ["qw_pdf_view_open", "qw_pdf_view_close"],
        })
        return artifact, manifest, abi

    def test_release_normal_control_passes(self):
        artifact, manifest, abi = self._release_fixtures()
        reports = self.base_reports(package="pdf-sdk", phase="release")
        report = self.gate(package="pdf-sdk", phase="release", report_paths=reports,
                           tag_target=CANDIDATE, artifact_manifest=manifest, abi_evidence=abi)
        self.assertEqual(report["exit_code"], 0, report["items"])
        p09 = next(item for item in report["items"] if item["id"] == "P09")
        self.assertEqual(p09["status"], "passed")

    def test_release_package_swap_blocks(self):
        artifact, manifest, abi = self._release_fixtures()
        artifact.write_bytes(b"tampered package bytes\n")
        reports = self.base_reports(package="pdf-sdk", phase="release")
        report = self.gate(package="pdf-sdk", phase="release", report_paths=reports,
                           tag_target=CANDIDATE, artifact_manifest=manifest, abi_evidence=abi)
        self.assertEqual(report["exit_code"], 1)
        self.assertIn("ARTIFACT_HASH_MISMATCH", " | ".join(report["items"][4]["findings"]))

    def test_release_tag_mismatch_blocks(self):
        artifact, manifest, abi = self._release_fixtures()
        reports = self.base_reports(package="pdf-sdk", phase="release")
        report = self.gate(package="pdf-sdk", phase="release", report_paths=reports,
                           tag_target="9" * 40, artifact_manifest=manifest, abi_evidence=abi)
        self.assertEqual(report["exit_code"], 1)
        self.assertIn("TAG_TARGET_MISMATCH", " | ".join(report["items"][4]["findings"]))

    def test_release_missing_abi_is_incomplete(self):
        artifact, manifest, abi = self._release_fixtures()
        reports = self.base_reports(package="pdf-sdk", phase="release")
        report = self.gate(package="pdf-sdk", phase="release", report_paths=reports,
                           tag_target=CANDIDATE, artifact_manifest=manifest)
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("ABI_EVIDENCE_MISSING", " | ".join(report["items"][4]["findings"]))

    # ------------------------------------------------------ dependency
    def _dep_config(self, commit):
        return write_json(self.tmp / "dep-config.json", {
            "schema_version": "1.0",
            "optional": {"performance-observation": "off", "extended-samples": "off"},
            "dependencies": [{"package": "types", "commit": commit}],
        })

    def test_dependency_upgrade_normal_control_passes(self):
        dep_commit = "4" * 40
        cfg = self._dep_config(dep_commit)
        target_reports = self.base_reports(package="pdf-sdk", phase="dependency-upgrade", config_path=cfg)
        dep_report = static_report("types", "quirewise-types", dep_commit, "dependency-upgrade")
        dep_path = self.write_report(dep_report, "dep-types")
        report = self.gate(package="pdf-sdk", phase="dependency-upgrade", report_paths=target_reports,
                           config_path=cfg, dependency_reports=[dep_path])
        self.assertEqual(report["exit_code"], 0, report["items"])
        p18 = next(item for item in report["items"] if item["id"] == "P18")
        self.assertEqual(p18["status"], "passed")

    def test_dependency_stale_green_blocks(self):
        dep_commit = "4" * 40
        cfg = self._dep_config(dep_commit)
        target_reports = self.base_reports(package="pdf-sdk", phase="dependency-upgrade", config_path=cfg)
        stale = static_report("types", "quirewise-types", "5" * 40, "dependency-upgrade")
        dep_path = self.write_report(stale, "dep-stale")
        report = self.gate(package="pdf-sdk", phase="dependency-upgrade", report_paths=target_reports,
                           config_path=cfg, dependency_reports=[dep_path])
        self.assertEqual(report["exit_code"], 2)
        p18 = next(item for item in report["items"] if item["id"] == "P18")
        self.assertIn("NO_RECORD_FOR_SHA", " | ".join(p18["findings"]))

    def test_dependency_missing_record_requires_recheck(self):
        dep_commit = "4" * 40
        cfg = self._dep_config(dep_commit)
        target_reports = self.base_reports(package="pdf-sdk", phase="dependency-upgrade", config_path=cfg)
        report = self.gate(package="pdf-sdk", phase="dependency-upgrade", report_paths=target_reports,
                           config_path=cfg, dependency_reports=[])
        self.assertEqual(report["exit_code"], 2)
        p18 = next(item for item in report["items"] if item["id"] == "P18")
        self.assertIn("RECHECK_REQUIRED", " | ".join(p18["findings"]))


if __name__ == "__main__":
    unittest.main()
