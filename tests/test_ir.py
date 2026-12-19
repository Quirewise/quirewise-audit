"""Standalone IR must not change the dependency set of the legacy CLI."""
import copy
import hashlib
import struct
import unittest

from quirewise_check import audit_engine, ir_protocol, runtime
from quirewise_check.gate import run_plan
from quirewise_check.paths import DEFAULT_SCHEMA_FILES
from quirewise_check.ruleset import RulesetError, load_ruleset, validate_ruleset_data


class StandaloneIr(unittest.TestCase):
    def setUp(self):
        self.rules = load_ruleset()
        self.policy = self.rules.policy()
        self.contract = dict(self.rules.profile("ir")["protocol"])
        wire = struct.pack("<8sHH", b"QWIRBIN\0", 0, 1) + bytes(28)
        text = b"qwir 0.1;\n"
        self.contract.update(qwir_sha256=hashlib.sha256(text).hexdigest(),
                             qwb_sha256=hashlib.sha256(wire).hexdigest())
        self.files = dict(zip(ir_protocol.FILES, [
            b"project(QuirewiseIr VERSION 0.1.0 LANGUAGES C)\n"
            b"add_library(Quirewise::Ir ALIAS quirewise_ir)\n",
            b'#define QWIR_VERSION_STRING "0.1.0"\n#define QWIR_ABI_VERSION 1u\n'
            b'#define QWIR_VERSION_MAJOR 0\n#define QWIR_VERSION_MINOR 1\n#define QWIR_VERSION_PATCH 0\n',
            b"#define QWIR_BINARY_MAJOR 0u\n#define QWIR_BINARY_MINOR 1u\n",
            text, wire]))

    def test_plan_and_legacy_schema(self):
        plan = run_plan("ir", "merge")
        self.assertEqual(plan["required_jobs"], ["static", "cleanliness", "runtime"])
        self.assertEqual(plan["profile"]["protocol"]["qwb"], "0.1")
        self.assertEqual(DEFAULT_SCHEMA_FILES["ir"], "ir-v1.schema.json")
        self.assertEqual(runtime.dependencies("ir", self.policy), set())
        for package in ("cli", "core", "pdf", "pdf-sdk", "image"):
            if package == "core":
                self.assertNotIn("ir", runtime.dependencies(package, self.policy, runtime.LOCK))
            else:
                # PDF/Image optional dialects and the new public Image SDK make
                # IR a reviewed transitive product dependency for those callers.
                self.assertIn("ir", runtime.dependencies(package, self.policy, runtime.LOCK))
        self.assertIn("ir", runtime.LOCK)
        self.assertIn("image-sdk", runtime.LOCK)
        sdk_deps = runtime.dependencies("image-sdk", self.policy, runtime.LOCK)
        self.assertTrue({"image", "ir", "pixel"} <= sdk_deps)
        self.assertFalse(self.check(self.files))

    def check(self, files):
        return ir_protocol.check_contract(files, self.rules.peer_exports["ir"], self.contract)

    def test_ir_dependency_is_forbidden(self):
        for dependency in ("types", "core", "pdf", "image", "cli", "image-sdk"):
            target = "quirewise_" + dependency.replace("-", "_")
            page = dependency.replace("-", "_")
            src = ("target_link_libraries(quirewise_ir PRIVATE " + target + ")")
            ir = audit_engine.scan("ir", [("CMakeLists.txt", src.encode())], self.policy)
            self.assertIn("BOUNDARY ir -> " + page, audit_engine.graph({"ir": ir}, self.policy)[1])

    def test_missing_files_and_headers(self):
        for name in self.files:
            self.assertTrue(self.check({k: v for k, v in self.files.items() if k != name}))
        self.assertTrue(ir_protocol.check_contract(self.files, [], self.contract))

    def test_reject_protocol_and_abi_drift(self):
        for path, original, changed in [
            ("CMakeLists.txt", b"0.1.0", b"0.2.0"),
            ("include/quirewise/ir/ir.h", b"1u", b"2u"),
            ("include/quirewise/ir/binary.h", b"1u", b"2u"),
            ("tests/vectors/minimal.qwir", b"0.1", b"0.2"),
            ("tests/vectors/minimal.qwb", b"BIN", b"BAD"),
            ("tests/vectors/minimal.qwb", b"\x01", b"\x02"),
        ]:
            with self.subTest(path=path, original=original):
                files = dict(self.files)
                files[path] = files[path].replace(original, changed)
                self.assertTrue(any(e.startswith(("IR_VERSION", "IR_PACKAGE")) for e in self.check(files)))

    def test_reject_changed_payload_and_truncation(self):
        for path in ("tests/vectors/minimal.qwir", "tests/vectors/minimal.qwb"):
            for data in (self.files[path] + b"X", self.files[path][:4]):
                self.assertTrue(any(e.startswith("IR_VECTOR") for e in self.check({**self.files, path: data})))

    def test_reject_incomplete_policy(self):
        for field in self.contract:
            data = copy.deepcopy(self.rules.data)
            del data["repositories"]["ir"]["protocol"][field]
            with self.assertRaises(RulesetError):
                validate_ruleset_data(data, self.rules.baseline)

    def test_require_real_protocol_and_consumer_tests(self):
        with self.assertRaisesRegex(RuntimeError, "quirewise_ir_vector_test"):
            runtime.require_ir_tests(["quirewise_ir_core_test"])
