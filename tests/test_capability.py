import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from quirewise_check.capability import run_capability

HAS_JSONSCHEMA = importlib.util.find_spec("jsonschema") is not None


def valid_matrix():
    return {
        "schema_version": "1.0",
        "generated_at": "2026-01-01",
        "baseline": {"repo_heads": {"quirewise-types": "a" * 40}, "toolchain": "fixture"},
        "entries": [{
            "format": "txt",
            "owner_repo": "quirewise-types",
            "card": "fixture",
            "probe": {"status": "已实现并实测"},
            "parse": {"status": "已实现并实测"},
            "decode": {"status": "已实现未实测"},
            "encode": {"status": "不支持"},
            "animation": {"status": "不支持"},
            "multipage": {"status": "不支持"},
            "partial_support": {"bit_depth": "8", "subsampling": "N/A",
                                "subsets": "full", "limits": "N/A"},
            "overall_status": "已实现并实测",
            "evidence": {"test_name": "fixture test", "sample_sha256": ["a" * 64],
                         "command": "fixture", "date": "2026-01-01", "exit_code": 0},
        }],
    }


@unittest.skipUnless(HAS_JSONSCHEMA, "jsonschema is required for schema checks")
class CapabilityValidation(unittest.TestCase):
    def run_matrix(self, data, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix.json"
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return run_capability(str(path), **kwargs)

    def test_valid_matrix_passes(self):
        report = self.run_matrix(valid_matrix())
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["verdict"], "passed")

    def test_placeholder_as_supported_is_rejected(self):
        data = valid_matrix()
        data["entries"][0]["encode"] = {"status": "已实现并实测", "placeholder": True}
        report = self.run_matrix(data)
        self.assertEqual(report["exit_code"], 1)

    def test_missing_evidence_is_rejected(self):
        data = valid_matrix()
        data["entries"][0].pop("evidence")
        report = self.run_matrix(data)
        self.assertEqual(report["exit_code"], 1)

    def test_evidence_nonzero_exit_is_rejected(self):
        data = valid_matrix()
        data["entries"][0]["evidence"]["exit_code"] = 1
        report = self.run_matrix(data)
        self.assertEqual(report["exit_code"], 1)

    def test_sample_hash_not_in_manifest_is_rejected(self):
        data = valid_matrix()
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(json.dumps({"schema_version": "1.0", "entries": [
                {"id": "other", "sha256": "b" * 64}]}), encoding="utf-8")
            report = self.run_matrix(data, corpus_manifest=str(manifest))
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["sample_crosscheck"]["status"], "violated")

    def test_sample_hash_in_manifest_passes(self):
        data = valid_matrix()
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(json.dumps({"schema_version": "1.0", "entries": [
                {"id": "txt-01", "sha256": "a" * 64}]}), encoding="utf-8")
            report = self.run_matrix(data, corpus_manifest=str(manifest))
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["sample_crosscheck"]["status"], "passed")

    def test_missing_schema_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = valid_matrix()
            path = Path(tmp) / "matrix.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            report = run_capability(str(path), schema=str(Path(tmp) / "missing.json"))
        self.assertEqual(report["exit_code"], 2)

    def test_missing_validator_is_incomplete(self):
        from quirewise_check.jsonschema_util import SchemaError
        with tempfile.TemporaryDirectory() as tmp:
            data = valid_matrix()
            path = Path(tmp) / "matrix.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with patch("quirewise_check.capability.load_validator",
                       return_value=(None, None, SchemaError("MISSING_VALIDATOR", "absent"))):
                report = run_capability(str(path))
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["items"][0]["code"], "MISSING_VALIDATOR")


if __name__ == "__main__":
    unittest.main()
