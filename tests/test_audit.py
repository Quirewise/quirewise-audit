import json
import unittest

from quirewise_check import audit_engine as engine
from quirewise_check.audit_check import annotate_transition
from quirewise_check.ruleset import load_ruleset

RULESET = load_ruleset()
POLICY = RULESET.policy()
PACKAGES, CALLERS = engine.packages(POLICY)


def repo(name, **sources):
    return engine.scan(name, [(k, v.encode("utf-8")) for k, v in sources.items()], POLICY)


def size(old, new, path="src/a.c"):
    return engine.compare({"core": repo("core", **{"src/a.c": old})},
                          {"core": repo("core", **{path: new})}, POLICY)["failures"]


class Audit(unittest.TestCase):
    def test_limit(self):
        self.assertFalse(size("", "x\n" * 1500))
        self.assertTrue(size("", "x\n" * 1501))
        self.assertTrue(size("", "x" * 98305))

    def test_ratchet(self):
        self.assertFalse(size("x\n" * 3000, "x\n" * 2000))
        self.assertTrue(size("x\n" * 2000, "x\n" * 2001))
        self.assertTrue(size("x\n" * 2000, "x\n" * 2000, "src/b.h"))

    def test_component_cycle(self):
        r = repo("pdf-sdk", **{"view/src/a.c": '#include <quirewise/pdf_raster/x.h>',
                               "raster/src/b.c": '#include "quirewise/pdf_view/b.h"'})
        errors = engine.graph({"pdf-sdk": r}, POLICY)[1]
        for rule in ["CYCLE", "BOUNDARY pdf_view", "UNDECLARED", "MISSING"]:
            self.assertTrue(any(x.startswith(rule) for x in errors), errors)

    def test_cross_repo_removal(self):
        before = {
            "core": repo("core", **{"src/a.c": '#include "quirewise/types/page.h"',
                                    "CMakeLists.txt": "target_link_libraries(quirewise_core PUBLIC Quirewise::Types)"}),
            "types": repo("types", **{"include/quirewise/types/page.h": ""}),
        }
        self.assertEqual(engine.graph(before, POLICY)[1], {})
        result = engine.compare(before, {**before, "types": repo("types", **{"src/a.c": ""})}, POLICY)
        self.assertIn("MISSING core -> quirewise/types/page.h (0 -> 1)", result["failures"])

    def test_private_increase(self):
        def state(n):
            return {"office": repo("office", **{"a.c": "#include <quirewise/data/internal/xml.h>\n" * n})}
        self.assertFalse(engine.compare(state(2), state(1), POLICY)["failures"])
        self.assertTrue(engine.compare(state(1), state(2), POLICY)["failures"])

    def test_comment_and_path(self):
        r = repo("pdf-sdk", **{"view/src/a.c": '/*\n#include "bad.c"\n*/\n#include "../../render/src/x.h"'})
        self.assertEqual(list(r["issues"]), ["ESCAPE view/src/a.c -> ../../render/src/x.h"])

    def test_no_inlining_and_types(self):
        r = repo("core", **{"a.c": '#include "b.c"\ntypedef struct QwError { int x; } QwError;'})
        self.assertEqual(len(r["issues"]), 2)

    def test_links(self):
        self.assertEqual(list(engine.links("target_link_libraries(quirewise_core_test Quirewise::Pdf)\n"
                                           "target_link_libraries(quirewise_core\n PUBLIC Quirewise::Types)",
                                           "core", POLICY)), ["types"])
        self.assertEqual(list(engine.links(
            "target_link_libraries(quirewise_heif_static PRIVATE Quirewise::av1 Quirewise::HevcStatic)",
            "heif", POLICY)), ["av1", "hevc"])

    def test_new_repo_peer_exports(self):
        heif = repo("heif", **{
            "src/codec.c": '#include <quirewise/av1/av1.h>\n#include <quirewise/hevc/hevc.h>\n',
            "CMakeLists.txt": "target_link_libraries(quirewise_heif PRIVATE Quirewise::av1 Quirewise::Hevc)",
        })
        before = dict(RULESET.baseline)
        after = {**before, "heif": heif}
        issues = engine.graph(after, POLICY)[1]
        self.assertFalse(any(key.startswith("MISSING heif") for key in issues), issues)
        self.assertFalse(any(key.startswith("BOUNDARY heif") for key in issues), issues)
        # A missing header in a reviewed peer snapshot is still a new failure.
        broken = repo("heif", **{
            "src/codec.c": '#include <quirewise/av1/nope.h>\n',
            "CMakeLists.txt": "target_link_libraries(quirewise_heif PRIVATE Quirewise::av1)",
        })
        failures = engine.compare(before, {**before, "heif": broken}, POLICY)["failures"]
        self.assertIn("MISSING heif -> quirewise/av1/nope.h (0 -> 1)", failures)

    def test_removed_transition_is_not_an_exemption(self):
        failure = "MISSING office -> quirewise/image/internal/image.h (0 -> 1)"
        annotated, transition_id = annotate_transition(failure, RULESET)
        self.assertIsNone(transition_id)
        self.assertEqual(annotated, failure)

    def test_transitive_impact(self):
        self.assertEqual(engine.consumers({"a": ["b"], "b": ["c"], "d": []}, ["c"]), ["a", "b"])

    def test_caller_only(self):
        private = repo("pdg", **{"src/test.c": '#include "quirewise/types/page.h"',
                                 "CMakeLists.txt": "target_link_libraries(quirewise_pdg PUBLIC Quirewise::Types)"})
        self.assertNotIn("pdg", PACKAGES)
        self.assertFalse(any(k.startswith("BOUNDARY") for k in engine.graph({"pdg": private}, POLICY)[1]))
        cli = repo("cli", **{"src/a.c": '#include "quirewise/pdg/api.h"'})
        self.assertNotIn("MISSING cli -> quirewise/pdg/api.h", engine.graph({"cli": cli}, POLICY)[1])
        self.assertIn("MISSING cli -> quirewise/pdg/api.h", engine.graph({"cli": cli, "pdg": private}, POLICY)[1])

    def test_locations(self):
        text = '/* first\nsecond */\n#include "quirewise/data/internal/xml.h"'
        value = repo("office", **{"src/read.c": text})
        self.assertEqual(value["imports"][0]["line"], 3)

    def test_baseline(self):
        state = RULESET.baseline
        self.assertEqual(set(state), PACKAGES)
        self.assertFalse(engine.compare(state, state, POLICY)["failures"])
        for key in engine.graph(state, POLICY)[1]:
            self.assertTrue(" PRIVATE " in key or key.startswith("UNDECLARED "), key)

    def test_cli_sdk_boundary(self):
        sdk = repo("pdf-sdk", **{
            "view/include/quirewise/pdf_view/pdf_view.h": "",
            "raster/include/quirewise/pdf_raster/pdf_raster.h": ""})
        cli = repo("cli", **{
            "src/convert.c": ('#include "quirewise/pdf_raster/pdf_raster.h"\n'
                              '#include "quirewise/pdf_view/pdf_view.h"'),
            "CMakeLists.txt": ("target_link_libraries(quirewise PRIVATE "
                               "Quirewise::PdfView Quirewise::PdfRaster)")})
        edges, issues = engine.graph({"cli": cli, "pdf-sdk": sdk}, POLICY)
        self.assertEqual(edges["cli"], ["pdf_raster", "pdf_view"])
        for prefix in ("BOUNDARY cli", "MISSING cli", "UNDECLARED cli"):
            self.assertFalse(any(key.startswith(prefix) for key in issues), issues)

    def test_cli_render_and_private_boundaries_stay_forbidden(self):
        sdk = repo("pdf-sdk", **{
            "render/include/quirewise/pdf_render/pdf_render.h": "",
            "view/include/quirewise/pdf_view/pdf_view.h": ""})
        direct = repo("cli", **{
            "src/render.c": '#include "quirewise/pdf_render/pdf_render.h"',
            "CMakeLists.txt": ("target_link_libraries(quirewise PRIVATE "
                               "Quirewise::PdfRender)")})
        _, issues = engine.graph({"cli": direct, "pdf-sdk": sdk}, POLICY)
        self.assertIn("BOUNDARY cli -> pdf_render", issues)
        self.assertNotIn("MISSING cli -> quirewise/pdf_render/pdf_render.h", issues)

        private = repo("cli", **{
            "src/private.c": '#include "quirewise/pdf/internal/pdf_internal.h"'})
        _, issues = engine.graph({"cli": private}, POLICY)
        self.assertIn("cli PRIVATE cli -> quirewise/pdf/internal/pdf_internal.h", issues)


if __name__ == "__main__":
    unittest.main()
