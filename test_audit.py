import json
import unittest
from engine import HERE, PACKAGES, compare, consumers, graph, scan, links


def repo(name, **sources):
    return scan(name, [(k, v.encode('utf-8')) for k, v in sources.items()])


def size(old, new, path='src/a.c'):
    return compare({'core': repo('core', **{'src/a.c': old})},
                   {'core': repo('core', **{path: new})})['failures']


class Audit(unittest.TestCase):
    def test_limit(self):
        self.assertFalse(size('', 'x\n'*1500))
        self.assertTrue(size('', 'x\n'*1501))
        self.assertTrue(size('', 'x'*98305))

    def test_ratchet(self):
        self.assertFalse(size('x\n'*3000, 'x\n'*2000))
        self.assertTrue(size('x\n'*2000, 'x\n'*2001))
        self.assertTrue(size('x\n'*2000, 'x\n'*2000, 'src/b.h'))

    def test_component_cycle(self):
        r = repo('pdf-sdk', **{'view/src/a.c': '#include <quirewise/pdf_raster/x.h>',
                               'raster/src/b.c': '#include "quirewise/pdf_view/b.h"'})
        errors = graph({'pdf-sdk': r})[1]
        for rule in ['CYCLE', 'BOUNDARY pdf_view', 'UNDECLARED', 'MISSING']:
            self.assertTrue(any(x.startswith(rule) for x in errors), errors)

    def test_cross_repo_removal(self):
        before = {'core': repo('core', **{'src/a.c': '#include "quirewise/types/page.h"',
                                          'CMakeLists.txt': 'target_link_libraries(quirewise_core PUBLIC Quirewise::Types)'}),
                  'types': repo('types', **{'include/quirewise/types/page.h': ''})}
        self.assertEqual(graph(before)[1], {})
        result = compare(before, {**before, 'types': repo('types', **{'src/a.c': ''})})
        self.assertIn('MISSING core -> quirewise/types/page.h (0 -> 1)', result['failures'])

    def test_private_increase(self):
        def state(n):
            return {'office': repo('office', **{'a.c': '#include <quirewise/data/internal/xml.h>\n'*n})}
        self.assertFalse(compare(state(2), state(1))['failures'])
        self.assertTrue(compare(state(1), state(2))['failures'])

    def test_comment_and_path(self):
        r = repo('pdf-sdk', **{'view/src/a.c': '/*\n#include "bad.c"\n*/\n#include "../../render/src/x.h"'})
        self.assertEqual(list(r['issues']), ['ESCAPE view/src/a.c -> ../../render/src/x.h'])

    def test_no_inlining_and_types(self):
        r = repo('core', **{'a.c': '#include "b.c"\ntypedef struct QwError { int x; } QwError;'})
        self.assertEqual(len(r['issues']), 2)

    def test_links(self):
        self.assertEqual(list(links('target_link_libraries(quirewise_core_test Quirewise::Pdf)\n'
                                    'target_link_libraries(quirewise_core\n PUBLIC Quirewise::Types)', 'core')), ['types'])

    def test_transitive_impact(self):
        self.assertEqual(consumers({'a':['b'], 'b':['c'], 'd':[]}, ['c']), ['a', 'b'])

    def test_caller_only(self):
        private = repo('pdg', **{'src/test.c': '#include "quirewise/types/page.h"',
                                 'CMakeLists.txt': 'target_link_libraries(quirewise_pdg PUBLIC Quirewise::Types)'})
        self.assertNotIn('pdg', PACKAGES)
        self.assertFalse(any(k.startswith('BOUNDARY') for k in graph({'pdg': private})[1]))
        cli = repo('cli', **{'src/a.c': '#include "quirewise/pdg/api.h"'})
        self.assertNotIn('MISSING cli -> quirewise/pdg/api.h', graph({'cli': cli})[1])
        self.assertIn('MISSING cli -> quirewise/pdg/api.h', graph({'cli': cli, 'pdg': private})[1])

    def test_cli_sdk_boundary(self):
        sdk = repo('pdf-sdk', **{
            'view/include/quirewise/pdf_view/pdf_view.h': '',
            'raster/include/quirewise/pdf_raster/pdf_raster.h': ''})
        cli = repo('cli', **{
            'src/convert.c': ('#include "quirewise/pdf_raster/pdf_raster.h"\n'
                              '#include "quirewise/pdf_view/pdf_view.h"'),
            'CMakeLists.txt': ('target_link_libraries(quirewise PRIVATE '
                               'Quirewise::PdfView Quirewise::PdfRaster)')})
        edges, issues = graph({'cli': cli, 'pdf-sdk': sdk})
        self.assertEqual(edges['cli'], ['pdf_raster', 'pdf_view'])
        for prefix in ('BOUNDARY cli', 'MISSING cli', 'UNDECLARED cli'):
            self.assertFalse(any(key.startswith(prefix) for key in issues), issues)

    def test_cli_render_and_private_boundaries_stay_forbidden(self):
        sdk = repo('pdf-sdk', **{
            'render/include/quirewise/pdf_render/pdf_render.h': '',
            'view/include/quirewise/pdf_view/pdf_view.h': ''})
        direct = repo('cli', **{
            'src/render.c': '#include "quirewise/pdf_render/pdf_render.h"',
            'CMakeLists.txt': ('target_link_libraries(quirewise PRIVATE '
                               'Quirewise::PdfRender)')})
        _, issues = graph({'cli': direct, 'pdf-sdk': sdk})
        self.assertIn('BOUNDARY cli -> pdf_render', issues)
        self.assertNotIn('MISSING cli -> quirewise/pdf_render/pdf_render.h', issues)

        private = repo('cli', **{
            'src/private.c': '#include "quirewise/pdf/internal/pdf_internal.h"'})
        _, issues = graph({'cli': private})
        self.assertIn('cli PRIVATE cli -> quirewise/pdf/internal/pdf_internal.h', issues)

    def test_locations(self):
        text = '/* first\nsecond */\n#include "quirewise/data/internal/xml.h"'
        value = repo('office', **{'src/read.c': text})
        self.assertEqual(value['imports'][0]['line'], 3)

    def test_baseline(self):
        state = json.loads((HERE/'baseline.json').read_text(encoding='utf-8'))
        self.assertEqual(set(state), PACKAGES)
        self.assertFalse(compare(state, state)['failures'])
        for key in graph(state)[1]:
            self.assertTrue(' PRIVATE ' in key or key.startswith('UNDECLARED '), key)


if __name__ == '__main__':
    unittest.main()
