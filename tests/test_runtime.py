import hashlib
import io
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from quirewise_check import audit_engine
from quirewise_check.ruleset import load_ruleset
from quirewise_check.runtime import (
    FIXTURE_FILES, LOCK, MARKER, check_tests, dependencies, fixture_directory,
    inspect_logs, needs_fixtures, office_source, probe, source_directory,
    source_options, stage_fixtures, stage_source, verdict,
)

RULESET = load_ruleset()
POLICY = RULESET.policy()
PACKAGES, CALLERS = audit_engine.packages(POLICY)
LOCKED = set(PACKAGES) | {"av1", "heif", "hevc", "jxl", "pixel", "tiff", "webp", "ir", "image-sdk"}

try:
    import xml.etree.ElementTree as _ET
    _ET.fromstring("<testsuite/>")
    XML_OK = True
except Exception:
    XML_OK = False

EML = (b"Subject: sample\nContent-Type: multipart/mixed; boundary=\"b\"\n\n"
       b"--b\nContent-Disposition: attachment\n--b--\n")


def hwpx_bytes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as package:
        package.writestr("mimetype", "application/hwp+zip")
        package.writestr("Contents/content.hpf", "<package/>")
    return buffer.getvalue()


HWPX = hwpx_bytes()


class RuntimeAudit(unittest.TestCase):
    def test_closure(self):
        self.assertEqual(set(LOCK), LOCKED)
        for name in CALLERS:
            deps = dependencies(name, POLICY, LOCK)
            self.assertNotIn(name, deps)
            self.assertNotIn("pdg", deps)
            self.assertLessEqual(deps, LOCKED)
        self.assertIn("pdf", dependencies("pdf-sdk", POLICY, LOCK))
        self.assertIn("jbig2", dependencies("pdf-sdk", POLICY, LOCK))
        self.assertIn("page", dependencies("pdg", POLICY, LOCK))
        self.assertNotIn("conformance", LOCK)
        self.assertEqual(dependencies("types", POLICY, LOCK), set())
        for sha in LOCK.values():
            self.assertRegex(sha, "^[0-9a-f]{40}$")

    def test_cli_sdk_boundary(self):
        for edge in ("pdf_view", "pdf_raster"):
            self.assertIn(edge, POLICY["allowed"]["cli"])
        for dep in ("archive", "core", "data", "ebook", "image", "media", "office",
                    "page", "pdf", "pdg", "txt", "vector", "xps"):
            self.assertIn(dep, POLICY["allowed"]["cli"])
        self.assertIn("pdf-sdk", dependencies("cli", POLICY, LOCK))
        self.assertIn("pdf", dependencies("pdf-sdk", POLICY, LOCK))
        for name in ("office", "pdf", "image"):
            self.assertNotIn("pdf-sdk", dependencies(name, POLICY, LOCK))
        root = Path("/tmp/qw/libraries")
        options = source_options(root, sorted(dependencies("cli", POLICY, LOCK)))
        self.assertIn("-DQUIREWISE_PDF_SDK_SOURCE_DIR=%s/quirewise-pdf-sdk" % root, options)

    @unittest.skipUnless(XML_OK, "Python XML parser (pyexpat) unavailable")
    def test_nonempty_junit(self):
        with tempfile.TemporaryDirectory() as root:
            xml = Path(root) / "ctest.xml"
            for body in ["", "<testcase><skipped/></testcase>", '<testcase status="notrun"/>']:
                xml.write_text("<testsuite>" + body + "</testsuite>", encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    check_tests(xml)
            xml.write_text('<testsuite><testcase name="one"/></testsuite>', encoding="utf-8")
            self.assertEqual(check_tests(xml), ["one"])

    def test_diagnostics(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            self.assertEqual(inspect_logs(path), ([], []))
            (path / "lsan.1").write_text("failed to initialize", encoding="utf-8")
            (path / "lsan.2").write_text(MARKER + "\nSUMMARY: LeakSanitizer: 73 byte(s) leaked in 1 allocation(s).",
                                         encoding="utf-8")
            leaks, errors = inspect_logs(path)
            self.assertEqual(errors, ["lsan.1"])
            self.assertEqual((leaks[0]["bytes"], leaks[0]["allocations"]), (73, 1))

    def test_fixture_requirements(self):
        for name in ("office", "cli"):
            self.assertTrue(needs_fixtures(name, POLICY), name)
        for name in ("types", "pdf", "image", "pdf-sdk"):
            self.assertFalse(needs_fixtures(name, POLICY), name)

    def test_fixture_layout(self):
        root = Path("/tmp/qw-libraries")
        self.assertEqual(source_directory("office", Path("/caller"), root), root / "quirewise-office")
        self.assertEqual(source_directory("cli", Path("/caller"), root), Path("/caller"))
        self.assertEqual(fixture_directory(root), root / "quirewise-office")
        self.assertEqual(fixture_directory(root), office_source(root))
        for rel in FIXTURE_FILES:
            self.assertTrue(rel.startswith("tests/fixtures/ci/office/"))

    def test_stage_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "libraries"
            root.mkdir()
            candidate = Path(tmp) / "candidate"
            candidate.mkdir()
            (candidate / "CMakeLists.txt").write_text("project(office)\n", encoding="utf-8")
            (candidate / ".git").mkdir()
            (candidate / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            stage_source("office", candidate, root)
            office = root / "quirewise-office"
            self.assertFalse(office.is_symlink())
            self.assertEqual((office / "CMakeLists.txt").read_text(encoding="utf-8"), "project(office)\n")
            self.assertFalse((office / ".git").exists())
            stage_source("cli", candidate, root)
            self.assertTrue((root / "quirewise-cli").is_symlink())

    def test_stage_fixtures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            office = fixture_directory(root) / "tests/fixtures/ci/office"
            office.mkdir(parents=True)
            (office / "attachments.eml").write_bytes(EML)
            (office / "align.hwpx").write_bytes(HWPX)
            result = {}
            stage_fixtures("cli", root, result)
            self.assertEqual(result["fixtures"]["revision"], LOCK["office"])
            self.assertEqual(result["fixtures"]["missing"], [])
            for rel in FIXTURE_FILES:
                path = fixture_directory(root) / rel
                entry = result["fixtures"]["files"][rel]
                self.assertEqual(entry["path"], str(path))
                self.assertEqual(entry["bytes"], path.stat().st_size)
                self.assertEqual(entry["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertNotIn("fixture_errors", result)

    def test_stage_fixtures_fetches_locked_office(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            calls = []

            def fake_fetch(root, name, lock=None, policy=None):
                calls.append((root, name, LOCK[name]))
                office = fixture_directory(root) / "tests/fixtures/ci/office"
                office.mkdir(parents=True)
                (office / "attachments.eml").write_bytes(EML)
                (office / "align.hwpx").write_bytes(HWPX)

            with patch("quirewise_check.runtime.fetch", fake_fetch):
                result = {}
                stage_fixtures("cli", root, result)
            self.assertEqual(calls, [(root, "office", LOCK["office"])])
            self.assertEqual(result["fixtures"]["revision"], LOCK["office"])

    def test_stage_fixtures_uses_office_caller_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "libraries"
            root.mkdir()
            candidate = Path(tmp) / "office-candidate"
            office = candidate / "tests/fixtures/ci/office"
            office.mkdir(parents=True)
            (office / "attachments.eml").write_bytes(EML)
            (office / "align.hwpx").write_bytes(HWPX)
            (root / "quirewise-office").symlink_to(candidate, target_is_directory=True)
            result = {"revision": "a" * 40}
            with patch("quirewise_check.runtime.fetch", side_effect=AssertionError("must not fetch")):
                stage_fixtures("office", root, result)
            self.assertEqual(result["fixtures"]["revision"], "a" * 40)
            self.assertEqual(result["fixtures"]["missing"], [])

    def test_missing_fixture_is_incomplete(self):
        for rel, problem in (("tests/fixtures/ci/office/align.hwpx", "missing"),
                             ("tests/fixtures/ci/office/attachments.eml", "not a MIME multipart message")):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                office = fixture_directory(root) / "tests/fixtures/ci/office"
                office.mkdir(parents=True)
                (office / "attachments.eml").write_bytes(EML)
                (office / "align.hwpx").write_bytes(HWPX)
                path = office / Path(rel).name
                if problem == "missing":
                    path.unlink()
                else:
                    path.write_text("not a fixture", encoding="utf-8")
                result = {}
                with self.assertRaises(RuntimeError) as caught:
                    stage_fixtures("office", root, result)
                self.assertIn(str(path), str(caught.exception))
                self.assertEqual(result["fixture_errors"], [str(path)])
                self.assertEqual(result["fixtures"]["missing"],
                                 [{"path": str(path), "reason": problem}])
                self.assertEqual(verdict(result, [], []), "incomplete")

    def test_fixture_noop_for_other_callers(self):
        result = {}
        stage_fixtures("pdf", Path("/nonexistent"), result)
        self.assertEqual(result, {})

    def test_fixture_rejects_unregistered_revision(self):
        with patch.dict("quirewise_check.runtime.LOCK", {"office": "not-a-sha"}):
            with self.assertRaises(ValueError):
                stage_fixtures("cli", Path("/nonexistent"), {})

    def test_relative_report_path(self):
        from quirewise_check.runtime import run_runtime
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            out = Path(tmp).resolve().relative_to(Path.cwd()) / "reports"
            with patch("quirewise_check.runtime.audit") as check:
                run_runtime("types", Path.cwd(), out)
            self.assertEqual(check.call_args.args[2], out.resolve())

    def test_verdict(self):
        self.assertEqual(verdict({"ctest_exit": 0}, [], []), "passed")
        self.assertEqual(verdict({"ctest_exit": 8}, [], []), "tests failed")
        self.assertEqual(verdict({"corpus_exit": 1}, [], []), "tests failed")
        self.assertEqual(verdict({"ctest_exit": 0}, [{"log": "lsan.1"}], []), "leaks")
        self.assertEqual(verdict({"ctest_exit": 8}, [{"log": "lsan.1"}], []), "leaks")
        self.assertEqual(verdict({"ctest_exit": 0}, [], ["lsan.1"]), "incomplete")
        self.assertEqual(verdict({"ctest_exit": 8}, [{"log": "lsan.1"}], ["lsan.1"]), "incomplete")
        self.assertEqual(verdict({"ctest_exit": 0, "fixture_errors": ["/p"]}, [], []), "incomplete")
        self.assertEqual(verdict({"error": "boom", "ctest_exit": 0}, [], []), "incomplete")

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc"), "Requires Linux GCC")
    def test_live_detector(self):
        with tempfile.TemporaryDirectory() as root:
            probe("gcc", Path(root))


if __name__ == "__main__":
    unittest.main()
