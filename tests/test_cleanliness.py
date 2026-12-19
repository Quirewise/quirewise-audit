from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import unittest

from quirewise_check.cleanliness import compare, disabled_lines, probe, python_issues, scan
from quirewise_check.ruleset import load_ruleset

RULESET = load_ruleset()
POLICY = RULESET.policy()
from quirewise_check.paths import RUNTIME_LOCK
import json

LOCK = json.loads(RUNTIME_LOCK.read_text(encoding="utf-8"))


class Cleanliness(unittest.TestCase):
    def rules(self, code):
        return [(line, rule) for line, rule, *_ in python_issues(code, "module.py")]

    def test_terminal_branches(self):
        self.assertEqual(self.rules("def f(x):\n if x: return 1\n else: raise ValueError\n x()"),
                         [(4, "py-unreachable")])
        self.assertFalse(self.rules("def f(x):\n if x: return 1\n x()"))
        self.assertFalse(self.rules("def f():\n try: return 1\n finally: cleanup()"))
        for action in ("continue", "break"):
            self.assertEqual(self.rules("for i in xs:\n %s\n f()" % action), [(3, "py-unreachable")])

    def test_literals_and_imports(self):
        self.assertEqual(self.rules("import json as j\nif False: print(j)"), [(2, "py-constant-branch")])
        self.assertEqual(self.rules("from __future__ import annotations\nimport plugin"), [(2, "py-import")])
        self.assertFalse(self.rules("while True: break\nif DEBUG: f()"))
        with self.assertRaises(SyntaxError):
            self.rules("if :")

    def test_public_reexports(self):
        self.assertFalse(self.rules('from api import open_doc, close_doc\n__all__ = ["open_doc"]\n__all__ += ("close_doc",)'))
        self.assertFalse(self.rules("from api import open_doc as open_doc"))
        self.assertEqual(self.rules('import a, b\n__all__ = ["a"]'), [(1, "py-import")])

    def test_directives(self):
        text = '/*\n#if 0\n*/\n"#if 0"\n// #if 0\n#if FEATURE\n#elif 0 // old\n#endif\n#if (0)\n#endif\n#if 0 || X\n#endif'
        self.assertEqual(list(disabled_lines(text)), [7, 9])

    def test_comparison_counts_duplicates(self):
        def item(line, level="gate"):
            return dict(line=line, level=level, rule="r", fingerprint=level)
        old = dict(compiled=[], findings=[item(1)])
        new = dict(compiled=[], findings=[item(3), item(6), item(8, "review")])
        self.assertEqual(compare(old, new), 1)
        self.assertEqual([f["new"] for f in new["findings"]], [False, True, True])

    def test_lost_coverage(self):
        old = dict(compiled=["a.c"], findings=[])
        new = dict(compiled=[], findings=[dict(path="a.c", fingerprint="x", rule="outside-build", level="review")])
        self.assertEqual(compare(old, new), 1)
        self.assertEqual(compare(old, dict(compiled=[], findings=[])), 0)

    @unittest.skipUnless(shutil.which("clang-18") and shutil.which("cmake"), "Requires Clang 18 and CMake")
    def test_live_clang(self):
        probe("clang-18")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "candidate"
            src.mkdir()

            def commit(code):
                (src / "fragment.c").write_text("/* included */\n", encoding="utf-8")
                (src / "unit.c").write_text('#include "fragment.c"\n' + code, encoding="utf-8")
                sp.run(["git", "add", "."], cwd=src, check=True)
                sp.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "fixture"], cwd=src, check=True)
            sp.run(["git", "init", "-q"], cwd=src, check=True)
            (src / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.21)\nproject(test C)\n"
                "add_library(sample STATIC unit.c)\ntarget_compile_definitions(sample PRIVATE ACTIVE=1)\n",
                encoding="utf-8")
            (src / "example.c").write_text("#if 0\n#endif\n", encoding="utf-8")
            commit("int public_api(void) {return ACTIVE;}\n")
            commit("static int orphan(void) {return 1;}\nint public_api(void) {int a;return ACTIVE;return 1;}\n")
            old = scan("types", src, "HEAD~1", root / "base", "clang-18", POLICY, LOCK)
            new = scan("types", src, "HEAD", root / "head", "clang-18", POLICY, LOCK)
            self.assertEqual(new["included"], ["fragment.c"])
            self.assertEqual(compare(old, new), 3)
            self.assertEqual({f["rule"] for f in new["findings"]},
                             {"unreachable-code-return", "unused-variable", "unused-function",
                              "outside-build", "cpp-disabled"})
            commit("int broken(void) {return ;\n")
            with self.assertRaises(RuntimeError):
                scan("types", src, "HEAD", root / "broken", "clang-18", POLICY, LOCK)


if __name__ == "__main__":
    unittest.main()
