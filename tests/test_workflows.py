from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
INTERNAL_TOKEN = "." + "agent"


class WorkflowWiring(unittest.TestCase):
    def read(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_caller_local_context_is_bound_to_the_private_caller(self):
        text = self.read(".github/workflows/audit.yml")
        self.assertIn('context=public', text)
        self.assertIn('if [[ "$GITHUB_REPOSITORY" == "Quirewise/quirewise-pdg" ]]; then', text)
        self.assertIn('context=caller-local', text)
        self.assertIn('--execution-context "$context"', text)

    def test_reusable_workflow_uses_canonical_repo_and_pin(self):
        text = self.read(".github/workflows/audit.yml")
        self.assertIn("workflow_call:", text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertIn("repository: Quirewise/quirewise-check", text)
        self.assertNotIn("repository: Quirewise/quirewise-audit", text)
        self.assertIn("ref: ${{ vars.QUIREWISE_CHECK_SHA }}", text)
        self.assertIn("QUIREWISE_CHECK_SHA must be a full 40-hex commit", text)
        self.assertIn("tool checkout HEAD does not match QUIREWISE_CHECK_SHA", text)
        # The variable must not be interpolated into a reusable workflow uses expression.
        for line in text.splitlines():
            if line.strip().startswith("uses:"):
                self.assertNotIn("vars.QUIREWISE_CHECK_SHA", line)

    def test_dependency_report_channel(self):
        text = self.read(".github/workflows/audit.yml")
        self.assertIn("dependency_artifact:", text)
        self.assertIn("inputs.dependency_artifact != ''", text)
        self.assertIn("--dependency-report", text)
        self.assertIn("path: deps", text)
        self.assertIn("find deps -type f -name '*.json'", text)

    def test_corpus_mode_is_planned_and_forwarded(self):
        text = self.read(".github/workflows/audit.yml")
        self.assertIn("corpus_mode=$(jq -r '.flags.corpus_mode' plan/plan.json)", text)
        self.assertIn("corpus_mode: ${{ steps.plan.outputs.corpus_mode }}", text)
        self.assertIn("CORPUS_MODE: ${{ needs.plan.outputs.corpus_mode }}", text)
        self.assertIn('--mode "$CORPUS_MODE"', text)
        self.assertNotIn("--mode full", text)

    def test_integration_and_verify_use_new_entry(self):
        integration = self.read(".github/workflows/integration.yml")
        self.assertIn("scripts/checkout_integration.py", integration)
        self.assertIn("quirewise_check workspace", integration)
        self.assertIn("quirewise_check corpus", integration)
        self.assertNotIn("audit.py", integration)
        self.assertNotIn("audit_corpus.py", integration)
        verify = self.read(".github/workflows/verify.yml")
        self.assertIn("unittest discover -s tests -v", verify)
        self.assertIn("quirewise_check workspace --workspace public-checkouts --fetch", verify)
        caller = self.read("docs/caller-workflow.yml")
        self.assertIn("Quirewise/quirewise-check/.github/workflows/audit.yml@TOOL_COMMIT", caller)

    def test_public_docs_and_workflows_do_not_reference_internal_state(self):
        for relative in (".github/workflows/audit.yml", ".github/workflows/integration.yml",
                         ".github/workflows/verify.yml", "docs/caller-workflow.yml",
                         "README.md", "RULES.md", "MIGRATION.md"):
            self.assertNotIn(INTERNAL_TOKEN, self.read(relative), relative)


if __name__ == "__main__":
    unittest.main()
