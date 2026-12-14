from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from runtime import CALLERS, LOCK, MARKER, PACKAGES, check_tests, dependencies, inspect_logs, probe


class RuntimeAudit(unittest.TestCase):
    def test_closure(self):
        self.assertEqual(set(LOCK), PACKAGES)
        for name in CALLERS:
            deps = dependencies(name)
            self.assertNotIn(name, deps)
            self.assertNotIn('pdg', deps)
            self.assertLessEqual(deps, PACKAGES)
        self.assertIn('pdf', dependencies('pdf-sdk'))
        self.assertIn('jbig2', dependencies('pdf-sdk'))
        self.assertIn('page', dependencies('pdg'))
        self.assertIn('cli', dependencies('conformance'))
        self.assertEqual(dependencies('types'), set())
        for sha in LOCK.values():
            self.assertRegex(sha, '^[0-9a-f]{40}$')

    def test_nonempty_junit(self):
        with tempfile.TemporaryDirectory() as root:
            xml = Path(root) / 'ctest.xml'
            for body in ['', '<testcase><skipped/></testcase>', '<testcase status="notrun"/>']:
                xml.write_text('<testsuite>'+body+'</testsuite>', encoding='utf-8')
                with self.assertRaises(RuntimeError):
                    check_tests(xml)
            xml.write_text('<testsuite><testcase name="one"/></testsuite>', encoding='utf-8')
            self.assertEqual(check_tests(xml), ['one'])

    def test_diagnostics(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            self.assertEqual(inspect_logs(path), ([], []))
            (path/'lsan.1').write_text('failed to initialize', encoding='utf-8')
            (path/'lsan.2').write_text(MARKER+'\nSUMMARY: LeakSanitizer: 73 byte(s) leaked in 1 allocation(s).', encoding='utf-8')
            leaks, errors = inspect_logs(path)
            self.assertEqual(errors, ['lsan.1'])
            self.assertEqual((leaks[0]['bytes'], leaks[0]['allocations']), (73, 1))

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('gcc'), 'Requires Linux GCC')
    def test_live_detector(self):
        with tempfile.TemporaryDirectory() as root:
            probe('gcc', Path(root))
