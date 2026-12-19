import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from quirewise_check import cli
from quirewise_check.leaks import scan_path, scan_repo_tree

from helpers import RULESET

STATE_DIR = "." + "agent"
WINDOWS_PATH = "C:" + "\\" + "Users" + "\\" + "demo" + "\\" + "notes.txt"
MARKER = "\u4ec5\u9650\u672c\u673a"  # internal planning marker, written via escapes in source


class LeakChecks(unittest.TestCase):
    def test_clean_directory_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "README.md").write_text("public notes only\n", encoding="utf-8")
            result = scan_path(tmp, RULESET)
            self.assertEqual(result["verdict"], "passed")
            self.assertEqual(result["findings"], [])

    def test_internal_state_reference_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log.txt"
            path.write_text("see " + STATE_DIR + "/plans/note.md for details\n", encoding="utf-8")
            result = scan_path(tmp, RULESET)
            self.assertEqual(result["verdict"], "violated")
            self.assertEqual(result["findings"][0]["pattern"], "internal-state-path")
            self.assertEqual(result["findings"][0]["path"], "log.txt")
            self.assertNotIn(STATE_DIR, json.dumps(result))

    def test_windows_local_path_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "log.txt").write_text("built at " + WINDOWS_PATH + "\n", encoding="utf-8")
            result = scan_path(tmp, RULESET)
            self.assertEqual(result["verdict"], "violated")
            self.assertIn("local-windows-user-path", [f["pattern"] for f in result["findings"]])

    def test_internal_marker_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "note.md").write_text(MARKER + "\n", encoding="utf-8")
            result = scan_path(tmp, RULESET)
            self.assertEqual(result["verdict"], "violated")
            self.assertIn("internal-planning-marker", [f["pattern"] for f in result["findings"]])

    def test_archive_member_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "bundle.zip"
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("inside.txt", "leaked " + STATE_DIR + " path\n")
            result = scan_path(tmp, RULESET)
            self.assertEqual(result["verdict"], "violated")
            self.assertEqual(result["findings"][0]["path"], "bundle.zip!inside.txt")

    def test_repo_tree_scan_reads_git_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env = {"GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                   "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.invalid",
                   "PATH": __import__("os").environ.get("PATH", "")}
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True, env=env)
            (repo / "ok.txt").write_text("clean\n", encoding="utf-8")
            subprocess.run(["git", "add", "ok.txt"], cwd=repo, check=True, env=env)
            subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.invalid",
                            "commit", "-qm", "clean"], cwd=repo, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            clean = scan_repo_tree(repo, "HEAD", RULESET)
            self.assertEqual(clean["verdict"], "passed")
            (repo / "leak.txt").write_text("see " + STATE_DIR + "/x\n", encoding="utf-8")
            subprocess.run(["git", "add", "leak.txt"], cwd=repo, check=True, env=env)
            subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.invalid",
                            "commit", "-qm", "leak"], cwd=repo, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            dirty = scan_repo_tree(repo, "HEAD", RULESET)
            self.assertEqual(dirty["verdict"], "violated")
            self.assertEqual(dirty["findings"][0]["path"], "leak.txt")

    def test_cli_returns_one_on_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "artifacts").mkdir()
            (root / "artifacts" / "log.txt").write_text("see " + STATE_DIR + "/x\n", encoding="utf-8")
            code = cli.main(["leaks", "--path", str(root / "artifacts"), "--out", str(root / "out")])
            self.assertEqual(code, 1)
            report = json.loads((root / "out" / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["items"][0]["id"], "P12")
            self.assertEqual(report["items"][0]["status"], "violated")

    def test_cli_missing_path_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = cli.main(["leaks", "--path", str(Path(tmp) / "missing"), "--out", str(Path(tmp) / "out")])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
