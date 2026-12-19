# Migrating from the former audit entry points

`quirewise-check` replaces the former top-level scripts with one command. Old script entry points and old report layouts are intentionally not kept as compatibility layers.

## Command mapping

| Former entry point | New command | Notes |
| --- | --- | --- |
| `python audit.py --repo ... --package ... --base ...` | `qw-check check --repo ... --package ... --phase merge --candidate ... --base ... --config ... --out ...` | Reads tracked Git objects only; writes `report.json` and `summary.md`. |
| `python audit.py --workspace checkouts [--fetch]` | `qw-check workspace --workspace checkouts [--fetch] --out ...` | Same combined-baseline comparison over the registered public package set, now including a P12 scan of every public repository snapshot in scope. |
| `python audit.py --workspace ... --snapshot candidate.json` | `qw-check workspace --workspace ... --snapshot candidate.json` | Manual baseline proposal helper; never used by the gate. |
| `python cleanliness.py --candidate ... --base ... --package ...` | `qw-check cleanliness --package ... --candidate ... --base ... --config ... --out ...` | Same Clang 18 comparison; missing compiler/configuration/empty analysis returns `2`. |
| `python runtime.py --package ... --candidate ...` | `qw-check runtime --package ... --candidate ... --config ... --out ...` | Same Linux GCC/LeakSanitizer checks; leak reports and test failures return `1`; missing environment/fixtures return `2`. |
| conformance `tools/audit_corpus.py` | `qw-check corpus --manifest ... --schema-dir ... --mode full` | Manifest schema/integrity/license policy plus provider/IR/observed checks in `full`; `--mode artifacts` is the staged subset when assets are not yet migrated. The effective mode comes from the trusted profile/caller configuration. |
| — | `qw-check plan --package ... --phase ... --config ...` | Resolves trusted profile, effective optional configuration and required jobs. |
| — | `qw-check gate --phase ... --package ... --candidate ... --reports ...` | Aggregate required job reports and contract checks into the single required conclusion. |
| — | `qw-check capability --matrix ...` | Capability-matrix artefact validation. |
| — | `qw-check leaks --path ...` | Public tree/artefact internal-material scan. |

`reports/` is no longer the default output path; callers always pass `--out` and upload the report directory as the caller's own artifact. `audit.json`, `cleanliness.json` and `runtime.json` are replaced by the unified `report.json`; job-specific evidence remains in `report.items[].details` and top-level keys such as `audit`, `cleanliness`, `runtime`, `cases`, `release`, `dependencies`.

## Behavioural differences callers must expect

- **Exit codes**: `2` (`incomplete`) is now distinct from `1` (`violated`). Missing inputs, missing environment, skipped/excluded/not-run cases, stale evidence and configuration errors return `2`. CI must accept only `0`.
- **Rule and tool identity**: reports record `tool.version`, `ruleset.sha256`, `ruleset.baseline_sha256`, `candidate_sha`, `base_sha` and the effective configuration hash.
- **Mandatory/conditional/optional model**: universal mandatory rules cannot be configured; conditional rules follow the trusted repository profile and phase; only registered optional checks may be `error`, `warn` or `off`. Unknown options and attempts to disable mandatory checks fail: the former is `2`, the latter is `1` (`MANDATORY_DISABLED`).
- **Baseline**: `baseline.json` is unchanged data with its own recorded SHA and is never refreshed automatically. Workspace snapshot proposals remain a manual review command.
- **Standalone repositories and peer exports**: repositories created after the baseline (`av1`, `hevc`, `webp`, `jxl`, `tiff`, `heif`, `pixel`, `ir`, `image-sdk`) are registered callers with `baseline_package: false`; they are not added to the historical baseline. `image-sdk` is a public native SDK whose `native/` component maps to domain `image_sdk` and depends on `image`, `ir`, `pixel`; IR is now pinned as its transitive dependency. Cross-repository header checks against non-baseline peers use the reviewed `peer-exports.json` snapshot (SHA bound by the gate); refresh it with `scripts/refresh_peer_exports.py --root ... --root ... [--package ...]` when public peer headers change. `peer-exports.json` now includes `quirewise/image_sdk/qwi.h`; the Image baseline was explicitly reviewed to record the new optional `quirewise/image/image_ir.h` export.
- **Corpus mode**: trusted profiles default to `full`; The public corpus uses the CLI lock, owner manifests and Core schemas in artifacts mode.
Callers may tighten `artifacts` to `full`; weakening `full` is an error. The workflow forwards the mode resolved by `plan`.
- **`--base` and threshold changes**: with an explicit `--base` the per-path size ceiling is `max(threshold, base size, reviewed overage allowance)`, so tightening a threshold does not fail unchanged historical files. Use baseline mode (no `--base`) or a reviewed baseline refresh to evaluate the whole tree against the new threshold. `overage_allowances` records explicit caps for reviewed new-product/edit-project files; unlisted large files and growth beyond a cap still fail.
- **Workspace P12**: `workspace` now reports P12 per-repository findings; a green workspace run therefore also requires public trees to be clean. Known documentation paths in the workspace repository must be remediated by their owners before the daily workspace job can pass.
- **Expected transitions**: temporary cross-repository migration differences are recorded in `ruleset.json` under `expected_transitions` and annotated in findings without changing the verdict. The current Image private-header transition (I02/I03) must be re-verified to zero and removed after integration; it is not a permanent exemption.
- **New static rules**: P11/P12/P13/P14/P17 are part of the gate. P12 scans public tracked trees and public artefacts for local-only internal references and local paths; P13 rejects unregistered packages; P17 verifies required job reports instead of trusting job names.
- **Edit-project lock (P19)**: the PDF profile declares an `edit_project` contract for the D3B `QWPED3B` version-1 project wire format, its two public save/open APIs, `QUIREWISE_PDF_BUILD_EDIT` default-OFF option, `Quirewise::PdfEdit` target and stable `pdf/edit_project_*` error macros. Static checks read the header/CMake from Git objects and fail on drift until the reviewed ruleset lock is updated together; packages without a contract pass with `contracts: 0`.
- **Optional dialect dependencies**: `image` and `pdf` may link `ir` for their optional QWIR dialect targets; `audit_engine` recognizes `_ir`/`_edit` target variants and ignores self-links. IR remains a leaf and cannot depend on any product.
- **P05 coverage**: the former duplicate-shared-type check is retained. Broader handwritten-declaration and include-guard checks are catalogued but not claimed as enforced in this release.
- **P06**: installed-header/CMake-package/dynamic-export checks are catalogued as deferred; they are not silently treated as passed.
- **Runtime conformance coupling**: the leak job still stages the historical conformance fixtures needed by the Office extras test and the old corpus runner for the integration packages. This dependency should be removed from the leak runner once Office fixtures and CLI corpus locks are migrated to their owning repositories.
- **Integration workflow**: the former `conformance/tools/audit_corpus.py` step is replaced by `qw-check corpus --mode artifacts`; the former `audit.py --workspace integration` step is replaced by `qw-check workspace`. The integration revision pins live in `src/quirewise_check/data/integration.json` and remain separate from the tool and ruleset versions.

## Caller onboarding

1. Add `.github/qw-check.json` (see `RULES.md` and `docs/qw-check.example.json`). The file is required by the reusable workflow; omit optional checks unless the repository wants them.
2. Set the repository or organisation variable `QUIREWISE_CHECK_SHA` to the reviewed **full 40-hex commit** of the tool repository. Do not use a tag, branch or short SHA. The reusable workflow validates it before checkout and uses it only as a checkout `ref`.
3. Update the caller workflow to call the reusable workflow pinned by full commit, for example `docs/caller-workflow.yml`. The reusable workflow checks out the tool from `Quirewise/quirewise-check`; complete the authorised repository rename and publish the reviewed tool commit before enabling callers (the checkout fails closed if the repository or pin is unavailable). The former caller workflow and the former internal engine pins are replaced by this one entry.
4. Ensure the repository is registered in `ruleset.json` (`repositories`) with its product type, visibility, native-code flag and, for corpus repositories, `corpus_mode`; add non-baseline repositories to `allowed` and refresh `peer-exports.json`. Its phase configuration enables any conditional checks it needs. Unregistered repositories produce `2`, not a skip.
5. Configure branch protection so the aggregate `gate` job of the reusable workflow is the required check. The aggregate verifies every required job; do not require or trust only a same-named individual job.
6. Re-run the repository's first check in merge and release modes before enabling the required check. Historical findings in the reviewed baseline remain visible; new regressions fail.

## Release and dependency-upgrade callers

- **Release**: call the reusable workflow with `phase: release`, `tag_target` set to the commit the release tag points to, `artifact_manifest` pointing to a JSON manifest with `candidate_sha`, `ruleset_sha256`, `version`, and an `artifacts` list of `{path, sha256}` entries, and (for SDK products) `abi_evidence` pointing to JSON with `candidate_sha`, `ruleset_sha256`, `abi_version` and a non-empty `exports` list. The gate rejects a tag/candidate mismatch, ruleset mismatch and any artifact whose bytes do not match the manifest. Successful release jobs must receive only the verified artifact set.
- **Dependency upgrade**: set `phase: dependency-upgrade` and declare `dependencies` in `.github/qw-check.json`. Run `qw-check check` on each exact dependency commit and publish those reports as an artifact, then call the reusable workflow with `dependency_artifact: qw-check-dependencies` (the gate job downloads it and passes every JSON report as `--dependency-report`). The CLI accepts the same reports directly via repeated `--dependency-report`. A report for a different commit is rejected as stale (`NO_RECORD_FOR_SHA`); a missing record is `RECHECK_REQUIRED`; the workflow never invents or reuses a green record.
- **Corpus / capability repositories**: set `corpus_required` / `capability_matrix_required` and fill the matching `artifacts` paths (`corpus_manifest`, `provider_descriptor`, `schema_dir`, `observed_results`, `corpus_root`, `capability_matrix`). The corpus job runs in the mode resolved by `plan` (`full` by default, `artifacts` only where the trusted profile is staged); a missing artifact or schema in `full` mode is `2`.

## Tool self-reproduction

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
./qw-check rules
./qw-check version
```

Run tests both with and without `jsonschema` installed: without it the schema checks must return `2` and the schema-only tests skip; with it all schema tests run. On Linux with Clang 18 and GCC/LSan, the environment-gated `cleanliness` and `runtime` live tests also run.
