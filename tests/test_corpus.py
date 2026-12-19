import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from quirewise_check.corpus import run_corpus

HAS_JSONSCHEMA = importlib.util.find_spec("jsonschema") is not None


def provider_descriptor(confidence=100, duplicate=False, missing_tier=False):
    def make(provider_id):
        read = {"views": ["flow"], "tier": "T1", "quality": "A", "repair": []}
        if missing_tier:
            read.pop("tier")
        return {
            "id": provider_id,
            "version": "1",
            "formats": ["txt"],
            "extensions": [{"extension": ".txt", "format": "txt"}],
            "read": read,
            "write": {"targets": ["txt"], "accepts": ["flow"], "native_views": ["flow"],
                      "preserves": ["text"], "tier": "T1", "quality": "A"},
            "limits": {"max_bytes": 0, "max_pages": 0, "max_blocks": 0,
                       "max_depth": 0, "max_inflate_ratio": 0, "max_memory": 0},
            "magic": [{"format": "txt", "offset": 0, "length": 1,
                       "confidence": confidence, "hex": "00"}],
            "conformance": {"corpus": "conformance/txt", "oracle": ["cmp"],
                            "report": "reports/txt.json"},
        }
    providers = [make("txt")]
    if duplicate:
        providers.append(make("txt"))
    return {"schema_version": "1.0", "providers": providers}


def build_corpus(root, entries, provider=None, observed=None, ir=None):
    root = Path(root)
    (root / "corpus").mkdir(parents=True, exist_ok=True)
    files = {}
    manifest_entries = []
    for entry in entries:
        rel = entry.get("path", "corpus/basic.txt")
        content = entry.pop("content", "hello\n")
        data = content.encode("utf-8") if isinstance(content, str) else content
        if entry.pop("write_file", True):
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            files[entry["id"]] = data
        digest = hashlib.sha256(data).hexdigest()
        base = {
            "id": entry["id"], "url": "", "license": entry.get("license", "CC0-1.0"),
            "sha256": entry.get("sha256", digest), "size": entry.get("size", len(data)),
            "format": entry.get("format", "txt"), "category": entry.get("category", "ci"),
            "pii": entry.get("pii", False), "redistribution": entry.get("redistribution", "redistributable"),
            "acquired_from": entry.get("acquired_from", "synthetic"), "notes": entry.get("notes", "fixture"),
            "path": rel,
        }
        if "expect" in entry:
            base["expect"] = entry["expect"]
        manifest_entries.append(base)
    manifest = {"schema_version": "1.0", "description": "unit fixture", "entries": manifest_entries}
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    provider_path = root / "provider.json"
    provider_path.write_text(json.dumps(provider or provider_descriptor(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    observed_path = root / "observed.json"
    if observed is None:
        observed = {"schema_version": "1.0", "results": [
            {"id": entry["id"], "read": {"status": "ok", "exit_code": 0},
             "repair": None, "conversions": {"txt": {"status": "ok", "exit_code": 0}}}
            for entry in manifest_entries if entry.get("format", "txt") == "txt" and entry.get("expect", {}).get("read_ok", True)
        ]}
    observed_path.write_text(json.dumps(observed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ir_path = root / "ir.json"
    if ir is None:
        ir = {
            "schema_version": "1.0",
            "id": "sha256:" + "a" * 64,
            "source": {"format": "txt", "size": 6},
            "views": {"flow": {"sections": []}},
            "links": [], "warnings": [], "losses": [],
        }
    ir_path.write_text(json.dumps(ir, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest_path, provider_path, observed_path, ir_path


def run(root, manifest, provider, observed, ir, **kwargs):
    return run_corpus(
        str(manifest), schema_dir=None, provider=str(provider), ir_files=[str(ir)],
        observed=str(observed), phase="merge", package="conformance",
        corpus_root=str(Path(root) / "corpus"), mode="full", **kwargs)


@unittest.skipUnless(HAS_JSONSCHEMA, "jsonschema is required for schema checks")
class CorpusValidation(unittest.TestCase):
    def test_valid_corpus_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": ["txt"]}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["verdict"], "passed")
            self.assertEqual(report["exit_code"], 0)

    def test_conformance_default_artifacts_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run_corpus(str(m), schema_dir=None, provider=str(p), ir_files=[str(ir)],
                                observed=None, phase="merge", package="conformance", mode=None)
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["corpus_mode"], "artifacts")
            self.assertEqual(report["config"]["effective"]["corpus_mode"], "artifacts")

    def test_bad_hash_is_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "sha256": "0" * 64,
                        "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)
            self.assertTrue(any("sha256" in f for f in report["items"][0]["findings"]))

    def test_missing_file_is_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "path": "corpus/missing.txt", "write_file": False,
                        "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)
            self.assertTrue(any("sample file missing" in f for f in report["items"][0]["findings"]))

    def test_duplicate_id_is_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}},
                       {"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)
            self.assertTrue(any("duplicate entry id" in f for f in report["items"][0]["findings"]))

    def test_unknown_license_hash_only_is_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "license": "unknown", "redistribution": "hash-only",
                        "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)

    def test_bogus_format_negative_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "bogus-01", "format": "bogusfmt",
                        "expect": {"read_ok": False, "repair_ok": False, "convert_targets": []}}]
            observed = {"schema_version": "1.0", "results": [
                {"id": "bogus-01", "read": {"status": "error", "exit_code": 3, "category": "unsupported"},
                 "repair": None, "conversions": {}}]}
            m, p, o, ir = build_corpus(tmp, entries, observed=observed)
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)
            text = " | ".join(report["items"][0]["findings"])
            self.assertIn("not covered by the provider matrix", text)
            self.assertIn("unsupported", text)

    def test_false_repair_is_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "negative-01", "category": "damaged",
                        "expect": {"read_ok": False, "repair_level": "R1", "repair_ok": True, "convert_targets": []}}]
            observed = {"schema_version": "1.0", "results": [
                {"id": "negative-01", "read": {"status": "error", "exit_code": 4, "category": "format"},
                 "repair": {"status": "error", "exit_code": 4, "category": "format"}, "conversions": {}}]}
            m, p, o, ir = build_corpus(tmp, entries, observed=observed)
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)
            self.assertIn("expected recovery", " | ".join(report["items"][0]["findings"]))

    def test_timeout_and_skipped_are_incomplete(self):
        for status, body in (
            ("timeout", {"status": "timeout"}),
            ("skipped", {"status": "skipped"}),
        ):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp:
                entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
                observed = {"schema_version": "1.0", "results": [
                    {"id": "txt-01", "read": {"status": "ok", "exit_code": 0}, "repair": None,
                     "conversions": {}, "status": status}]}
                m, p, o, ir = build_corpus(tmp, entries, observed=observed)
                report = run(tmp, m, p, o, ir)
                self.assertEqual(report["exit_code"], 2)

    def test_excluded_format_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run(tmp, m, p, o, ir, exclude_formats=["txt"])
            self.assertEqual(report["exit_code"], 2)
            self.assertTrue(report["excluded"])

    def test_missing_schema_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            with tempfile.TemporaryDirectory() as empty:
                report = run_corpus(str(m), schema_dir=empty, provider=str(p), ir_files=[str(ir)],
                                    observed=str(o), phase="merge", package="conformance", mode="full")
            self.assertEqual(report["exit_code"], 2)

    def test_missing_provider_schema_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            schema_dir = Path(tmp) / "schemas"
            schema_dir.mkdir()
            (schema_dir / "corpus-manifest.schema.json").write_bytes(
                (Path(__file__).resolve().parents[1] / "src/quirewise_check/data/schemas/corpus-manifest.schema.json").read_bytes())
            report = run_corpus(str(m), schema_dir=str(schema_dir), provider=str(p), observed=str(o),
                                phase="merge", package="conformance", mode="full")
            self.assertEqual(report["exit_code"], 2)

    def test_provider_schema_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries, provider=provider_descriptor(confidence=101))
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)
            self.assertTrue(any("confidence" in f for f in report["items"][0]["findings"]))

    def test_provider_duplicate_id_is_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries, provider=provider_descriptor(duplicate=True))
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)

    def test_ir_invalid_id_is_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries, ir={
                "schema_version": "1.0", "id": "bad",
                "source": {"format": "txt", "size": 6},
                "views": {"flow": {"sections": []}},
                "links": [], "warnings": [], "losses": []})
            report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 1)

    def test_missing_observed_in_full_mode_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            report = run_corpus(str(m), schema_dir=None, provider=str(p), ir_files=[str(ir)],
                                observed=None, phase="merge", package="conformance", mode="full")
            self.assertEqual(report["exit_code"], 2)

    def test_missing_validator_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = [{"id": "txt-01", "expect": {"read_ok": True, "convert_targets": []}}]
            m, p, o, ir = build_corpus(tmp, entries)
            from quirewise_check.jsonschema_util import SchemaError
            with patch("quirewise_check.corpus.load_validator",
                       return_value=(None, None, SchemaError("MISSING_VALIDATOR", "absent"))):
                report = run(tmp, m, p, o, ir)
            self.assertEqual(report["exit_code"], 2)
            self.assertEqual(report["items"][0]["code"], "MISSING_VALIDATOR")


if __name__ == "__main__":
    unittest.main()
