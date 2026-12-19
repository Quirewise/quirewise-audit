"""Reviewed edit-project contract: wire constants, API and explicit overages."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from quirewise_check import audit_engine, edit_project
from quirewise_check.ruleset import load_ruleset


RULESET = load_ruleset()
CONTRACT = RULESET.profile("pdf")["edit_project"]


def valid_header(contract):
    fmt = contract["format"]
    lines = [
        "#define QW_PDF_EDIT_PROJECT_MAGIC \"%s\"" % fmt["magic"],
        "#define QW_PDF_EDIT_PROJECT_VERSION %du" % fmt["version"],
        "#define QW_PDF_EDIT_PROJECT_HEADER_SIZE %du" % fmt["header_size"],
        "#define QW_PDF_EDIT_PROJECT_FOOTER_SIZE %du" % fmt["footer_size"],
        "#define QW_PDF_EDIT_PROJECT_EVENT_HEADER_SIZE %du" % fmt["event_header_size"],
        "#define QW_PDF_EDIT_PROJECT_ENDIAN_MARKER 0x%08xu" % fmt["endian_marker"],
        "#define QW_PDF_EDIT_PROJECT_MAX_EVENTS %du" % fmt["max_events"],
        "#define QW_PDF_EDIT_PROJECT_MAX_SIZE (1024u * 1024u * 1024u)",
    ]
    for macro, value in sorted(contract["error_codes"].items()):
        lines.append("#define %s \\\n    \"%s\"" % (macro, value))
    lines.extend([
        "typedef int QwPdfEdit;",
        "int %s(const QwPdfEdit *edit, void *out, void *report);" % contract["api"][0],
        "int %s(const unsigned char *data, unsigned long size, void *out);" % contract["api"][1],
        "",
    ])
    return "\n".join(lines).encode("utf-8")


def valid_cmake(contract):
    return (
        "cmake_minimum_required(VERSION 3.21)\n"
        "option(%s\n  \"optional edit model\" OFF)\n"
        "add_library(quirewise_pdf_edit INTERFACE)\n"
        "add_library(%s ALIAS quirewise_pdf_edit)\n"
        % (contract["cmake_option"], contract["target"])
    ).encode("utf-8")


class EditProjectContract(unittest.TestCase):
    def test_real_pdf_candidate_matches_reviewed_contract(self):
        repo = Path(__file__).resolve().parents[3] / "libraries/quirewise-pdf"
        if not (repo / ".git").exists():
            self.skipTest("workspace PDF checkout is not available")
        files = edit_project.discover(repo, "HEAD", CONTRACT)
        self.assertEqual(edit_project.check_contract(files, CONTRACT), [])

    def test_valid_fixture_and_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "include/quirewise/pdf").mkdir(parents=True)
            (root / CONTRACT["header"]).write_bytes(valid_header(CONTRACT))
            (root / "CMakeLists.txt").write_bytes(valid_cmake(CONTRACT))
            env = dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                       GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")
            for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "fixture"]):
                subprocess.run(["git", *args], cwd=root, check=True, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            files = edit_project.discover(root, "HEAD", CONTRACT)
            self.assertEqual(edit_project.check_contract(files, CONTRACT), [])

    def test_format_api_error_and_cmake_drift_rejected(self):
        files = {"CMakeLists.txt": valid_cmake(CONTRACT), CONTRACT["header"]: valid_header(CONTRACT)}
        cases = [
            ("magic", b'"QWPED3B"', b'"BADMAGIC"', "EDIT_PROJECT_FORMAT QW_PDF_EDIT_PROJECT_MAGIC"),
            ("version", b"VERSION 1u", b"VERSION 2u", "EDIT_PROJECT_FORMAT QW_PDF_EDIT_PROJECT_VERSION"),
            ("header", b"HEADER_SIZE 80u", b"HEADER_SIZE 96u", "EDIT_PROJECT_FORMAT QW_PDF_EDIT_PROJECT_HEADER_SIZE"),
            ("max", b"MAX_EVENTS 1000000u", b"MAX_EVENTS 1000001u", "EDIT_PROJECT_FORMAT QW_PDF_EDIT_PROJECT_MAX_EVENTS"),
            ("error", b'"pdf/edit_project_corrupt"', b'"pdf/edit_project_changed"', "EDIT_PROJECT_ERROR_CODE QW_PDF_EDIT_PROJECT_ERROR_CORRUPT"),
            ("api", b"qw_pdf_edit_open_project", b"qw_pdf_edit_open_other", "EDIT_PROJECT_API qw_pdf_edit_open_project"),
        ]
        for label, old, new, expected in cases:
            with self.subTest(label=label):
                changed = dict(files)
                self.assertIn(old, changed[CONTRACT["header"]])
                changed[CONTRACT["header"]] = changed[CONTRACT["header"]].replace(old, new)
                self.assertIn(expected, edit_project.check_contract(changed, CONTRACT))

        cmake_on = dict(files)
        cmake_on["CMakeLists.txt"] = cmake_on["CMakeLists.txt"].replace(b"OFF", b"ON")
        self.assertIn("EDIT_PROJECT_CMAKE_OPTION " + CONTRACT["cmake_option"],
                      edit_project.check_contract(cmake_on, CONTRACT))
        cmake_no_target = dict(files)
        cmake_no_target["CMakeLists.txt"] = cmake_no_target["CMakeLists.txt"].replace(
            CONTRACT["target"].encode(), b"Quirewise::Other")
        self.assertIn("EDIT_PROJECT_CMAKE_TARGET " + CONTRACT["target"],
                      edit_project.check_contract(cmake_no_target, CONTRACT))
        self.assertIn("EDIT_PROJECT_MISSING " + CONTRACT["header"],
                      edit_project.check_contract({"CMakeLists.txt": files["CMakeLists.txt"]}, CONTRACT))

    def test_reviewed_overage_is_bounded(self):
        policy = RULESET.policy()
        empty = {"issues": {}, "domains": {}}
        before = {"image-sdk": empty}
        at_cap = {"image-sdk": {**empty, "large": {"native/src/qwi_project.c": [1863, 78374]}}}
        self.assertEqual(audit_engine.compare(before, at_cap, policy)["failures"], [])
        over = {"image-sdk": {**empty, "large": {"native/src/qwi_project.c": [1864, 78374]}}}
        failures = audit_engine.compare(before, over, policy)["failures"]
        self.assertIn("SIZE image-sdk/native/src/qwi_project.c 1864 lines > 1863", failures)
        pdf_at = {"pdf": {**empty, "large": {"src/pdf_edit.c": [4179, 169761]}}}
        self.assertEqual(audit_engine.compare({"pdf": empty}, pdf_at, policy)["failures"], [])
        unlisted = {"image-sdk": {**empty, "large": {"native/src/new_huge.c": [1501, 10]}}}
        self.assertTrue(audit_engine.compare(before, unlisted, policy)["failures"])


if __name__ == "__main__":
    unittest.main()
