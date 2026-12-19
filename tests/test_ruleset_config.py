import json
import tempfile
import unittest
from pathlib import Path

from quirewise_check.config import config_exit_code, resolve_config
from quirewise_check.gate import run_plan
from quirewise_check.ruleset import load_ruleset

from helpers import RULESET, write_json


class RulesetAndConfig(unittest.TestCase):
    def test_registry_and_baseline_are_consistent(self):
        baseline_packages = {name for name, profile in RULESET.repositories.items()
                             if profile.get("baseline_package")}
        self.assertEqual(baseline_packages, set(RULESET.baseline))
        self.assertEqual(len(RULESET.baseline), 25)
        self.assertIn("pdg", RULESET.repositories)
        self.assertEqual(RULESET.repositories["pdg"]["visibility"], "private")
        self.assertEqual(RULESET.repositories["pdf-sdk"]["product_type"], "sdk")
        self.assertEqual(RULESET.repositories["cli"]["product_type"], "cli")
        self.assertTrue(RULESET.repositories["types"]["has_native_code"])
        self.assertFalse(RULESET.repositories["conformance"]["has_native_code"])
        for name in ("av1", "hevc", "webp", "jxl", "tiff", "heif", "pixel"):
            self.assertIn(name, RULESET.repositories)
            self.assertFalse(RULESET.repositories[name]["baseline_package"])
            self.assertIn(name, RULESET.allowed)
            self.assertIn(name, RULESET.peer_exports)
        sdk = RULESET.repositories["image-sdk"]
        self.assertEqual(sdk["repo"], "quirewise-image-sdk")
        self.assertEqual(sdk["product_type"], "sdk")
        self.assertTrue(sdk["has_native_code"])
        self.assertFalse(sdk["baseline_package"])
        self.assertTrue(sdk["release_abi_required"])
        self.assertEqual(RULESET.allowed["image-sdk"], [])
        self.assertEqual(RULESET.allowed["image_sdk"], ["image", "ir", "pixel"])
        self.assertEqual(RULESET.data["components"]["image-sdk"], {"native": "image_sdk"})
        self.assertIn("image-sdk", RULESET.peer_exports)
        self.assertIn("ir", RULESET.allowed["pdf"])
        self.assertIn("ir", RULESET.allowed["image"])
        self.assertEqual(RULESET.allowed["heif"], ["av1", "hevc"])
        self.assertEqual(RULESET.allowed["pixel"], [])
        self.assertEqual(RULESET.allowed["tiff"], ["ccitt", "deflate", "jpeg", "types"])
        self.assertEqual(RULESET.peer_exports["av1"], ["quirewise/av1/av1.h"])
        self.assertEqual(RULESET.peer_exports["hevc"], ["quirewise/hevc/hevc.h"])
        self.assertIsNotNone(RULESET.peer_exports_sha256)

    def test_required_rules_are_defined(self):
        for job, definition in RULESET.jobs.items():
            for rule_id in definition["rules"]:
                self.assertIn(rule_id, RULESET.rules)
                self.assertEqual(RULESET.rules[rule_id]["tier"] in {"mandatory", "conditional"}, True)
        self.assertFalse(RULESET.rules["P06"]["enforced"])
        self.assertIn("P05", RULESET.job_rules("static"))
        self.assertIn("P19", RULESET.job_rules("static"))
        self.assertEqual(RULESET.rules["P19"]["checker"], "static")

    def test_edit_project_contract_and_overage_allowances(self):
        contract = RULESET.profile("pdf")["edit_project"]
        self.assertEqual(contract["name"], "pdf-edit-project")
        self.assertEqual(contract["header"], "include/quirewise/pdf/pdf_edit.h")
        self.assertEqual(contract["cmake_option"], "QUIREWISE_PDF_BUILD_EDIT")
        self.assertEqual(contract["format"]["magic"], "QWPED3B")
        self.assertEqual(contract["format"]["version"], 1)
        self.assertIn("qw_pdf_edit_save_project", contract["api"])
        self.assertIn("qw_pdf_edit_open_project", contract["api"])
        self.assertIn("pdf/edit_project_bad_magic", contract["error_codes"].values())
        self.assertEqual(RULESET.policy()["overage_allowances"]["image-sdk"]["native/src/qwi_project.c"], [1863, 78374])
        self.assertEqual(RULESET.policy()["overage_allowances"]["pdf"]["src/pdf_edit.c"], [4179, 169761])
        self.assertEqual(RULESET.baseline["image"]["sha"], "1f0f155588a0e5f9db6ee516b5343186c041014c")

    def test_invalid_edit_contract_or_allowance_rejected(self):
        from quirewise_check.ruleset import RulesetError, validate_ruleset_data
        import copy
        for mutate in (
            lambda d: d["repositories"]["pdf"]["edit_project"]["format"].__setitem__("version", 0),
            lambda d: d["repositories"]["pdf"]["edit_project"].__setitem__("api", ["only_one"]),
            lambda d: d["overage_allowances"].__setitem__("image-sdk", {"../escape.c": [1, 1]}),
            lambda d: d["overage_allowances"]["image-sdk"].__setitem__("native/src/qwi_project.c", [1]),
            lambda d: d["overage_allowances"].__setitem__("unregistered", {}),
        ):
            data = copy.deepcopy(RULESET.data)
            mutate(data)
            with self.assertRaises(RulesetError):
                validate_ruleset_data(data, RULESET.baseline)

    def test_image_adapter_dependencies_and_reverse_boundaries(self):
        for dep in ("pixel", "heif", "webp", "jxl", "tiff", "av1", "hevc"):
            self.assertIn(dep, RULESET.allowed["image"], dep)
        for forbidden in ("image", "pdf", "pdf-sdk", "cli", "office", "page"):
            self.assertNotIn(forbidden, RULESET.allowed["pixel"], forbidden)
        self.assertEqual(RULESET.allowed["heif"], ["av1", "hevc"])
        self.assertEqual(RULESET.allowed["av1"], [])
        self.assertEqual(RULESET.allowed["hevc"], [])
        self.assertFalse(RULESET.repositories["pixel"]["baseline_package"])
        self.assertFalse(RULESET.repositories["heif"]["baseline_package"])
        transitions = RULESET.data.get("expected_transitions", [])
        self.assertEqual(transitions, [])

    def test_default_optional_configuration(self):
        result = resolve_config(None, RULESET, "types", "merge")
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["optional"], {"performance-observation": "off", "extended-samples": "off"})
        self.assertTrue(result["flags"]["has_native_code"])
        self.assertTrue(result["flags"]["public_artifacts_required"])
        self.assertEqual(result["flags"]["corpus_mode"], "full")
        self.assertEqual(config_exit_code(result), 0)

    def test_corpus_mode_staged_for_conformance(self):
        default = resolve_config(None, RULESET, "conformance", "merge")
        self.assertEqual(default["errors"], [])
        self.assertEqual(default["flags"]["corpus_mode"], "artifacts")
        with tempfile.TemporaryDirectory() as tmp:
            full = write_json(Path(tmp) / "full.json", {"corpus_mode": "full"})
            result = resolve_config(full, RULESET, "conformance", "merge")
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["flags"]["corpus_mode"], "full")
        # A caller cannot weaken a trusted full mode to artifacts.
        with tempfile.TemporaryDirectory() as tmp:
            weaken = write_json(Path(tmp) / "weak.json", {"corpus_required": True, "corpus_mode": "artifacts"})
            result = resolve_config(weaken, RULESET, "types", "merge")
            self.assertTrue(any(e["code"] == "MANDATORY_DISABLED" for e in result["errors"]), result["errors"])
            self.assertEqual(config_exit_code(result), 1)
        result = resolve_config(None, RULESET, "types", "merge", corpus_mode="artifacts")
        self.assertTrue(any(e["code"] == "CORPUS_MODE_DOWNGRADE" for e in result["errors"]), result["errors"])

    def test_phase_specific_optional_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_json(Path(tmp) / "c.json", {
                "schema_version": "1.0",
                "optional": {"performance-observation": "warn"},
                "phases": {"release": {"optional": {"performance-observation": "error"}}},
            })
            merge = resolve_config(cfg, RULESET, "types", "merge")
            release = resolve_config(cfg, RULESET, "types", "release")
            self.assertEqual(merge["optional"]["performance-observation"], "warn")
            self.assertEqual(release["optional"]["performance-observation"], "error")
            self.assertNotEqual(merge["effective_sha256"], release["effective_sha256"])

    def test_unknown_option_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_json(Path(tmp) / "c.json", {"optional": {"no-such-option": "off"}})
            result = resolve_config(cfg, RULESET, "types", "merge")
            self.assertEqual(result["errors"][0]["code"], "CONFIG_INVALID")
            self.assertEqual(config_exit_code(result), 2)

    def test_disabling_mandatory_is_a_violation(self):
        for config in (
            {"optional": {"P01": "off"}},
            {"rules": {"P02": "off"}},
            {"tier_overrides": {"P01": "warn"}},
        ):
            with tempfile.TemporaryDirectory() as tmp:
                cfg = write_json(Path(tmp) / "c.json", config)
                result = resolve_config(cfg, RULESET, "types", "merge")
                self.assertTrue(any(e["code"] == "MANDATORY_DISABLED" for e in result["errors"]), result["errors"])
                self.assertEqual(config_exit_code(result), 1)

    def test_identity_override_is_a_violation(self):
        for config in (
            {"has_native_code": False},
            {"visibility": "private"},
            {"product_type": "library"},
            {"public_context": False},
        ):
            with tempfile.TemporaryDirectory() as tmp:
                cfg = write_json(Path(tmp) / "c.json", config)
                result = resolve_config(cfg, RULESET, "pdf-sdk", "merge")
                self.assertTrue(any(e["code"] == "MANDATORY_DISABLED" for e in result["errors"]), result["errors"])
                self.assertEqual(config_exit_code(result), 1)

    def test_cannot_disable_trusted_conditional_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_json(Path(tmp) / "c.json", {"corpus_required": False})
            result = resolve_config(cfg, RULESET, "conformance", "merge")
            self.assertTrue(any(e["code"] == "MANDATORY_DISABLED" for e in result["errors"]))
            self.assertEqual(config_exit_code(result), 1)

    def test_caller_may_enable_extra_conditional_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_json(Path(tmp) / "c.json", {"corpus_required": True, "capability_matrix_required": True})
            result = resolve_config(cfg, RULESET, "types", "merge")
            self.assertEqual(result["errors"], [])
            self.assertTrue(result["flags"]["corpus_required"])
            self.assertTrue(result["flags"]["capability_matrix_required"])

    def test_unregistered_package_is_incomplete(self):
        result = resolve_config(None, RULESET, "unregistered", "merge")
        self.assertTrue(any(e["code"] == "UNREGISTERED_REPO" for e in result["errors"]))
        self.assertEqual(config_exit_code(result), 2)

    def test_plan_required_jobs(self):
        plan = run_plan("types", "merge")
        self.assertEqual(plan["required_jobs"], ["static", "cleanliness", "runtime"])
        self.assertEqual(plan["exit_code"], 0)
        sdk_plan = run_plan("image-sdk", "merge")
        self.assertEqual(sdk_plan["required_jobs"], ["static", "cleanliness", "runtime"])
        self.assertEqual(sdk_plan["profile"]["product_type"], "sdk")
        self.assertTrue(sdk_plan["profile"]["release_abi_required"])
        self.assertEqual(sdk_plan["exit_code"], 0)
        plan = run_plan("conformance", "merge")
        self.assertEqual(plan["required_jobs"], ["static", "corpus"])
        self.assertEqual(plan["flags"]["corpus_mode"], "artifacts")
        self.assertEqual(plan["exit_code"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            full = write_json(Path(tmp) / "full.json", {"corpus_mode": "full"})
            plan = run_plan("conformance", "merge", full)
            self.assertEqual(plan["flags"]["corpus_mode"], "full")
            self.assertEqual(plan["exit_code"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = write_json(Path(tmp) / "c.json", {
                "corpus_required": True, "capability_matrix_required": True})
            plan = run_plan("types", "merge", cfg)
            self.assertEqual(plan["required_jobs"], ["static", "cleanliness", "runtime", "corpus", "capability"])
        plan = run_plan("unregistered", "merge")
        self.assertEqual(plan["exit_code"], 2)
        self.assertEqual(plan["required_jobs"], [])

    def test_missing_config_file_is_incomplete(self):
        result = resolve_config("/nonexistent/config.json", RULESET, "types", "merge")
        self.assertEqual(result["errors"][0]["code"], "CONFIG_MISSING")
        self.assertEqual(config_exit_code(result), 2)


if __name__ == "__main__":
    unittest.main()
