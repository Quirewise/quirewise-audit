# quirewise-check rules

The reviewed ruleset is `src/quirewise_check/data/ruleset.json`. Its canonical SHA-256 is calculated over LF-normalized bytes and is recorded as `ruleset.sha256` in every report and release manifest. The baseline snapshot (`src/quirewise_check/data/baseline.json`) is data with its own recorded SHA; it is never refreshed automatically.

## Rule catalogue

| Rule | Tier | Checker | Enforced | Summary |
| --- | --- | --- | --- | --- |
| P01 | mandatory | static | yes | Read tracked Git objects only; UTF-8 and supported modes; 800-line reporting threshold, 1,500-line / 96 KiB hard limits; historical overages may only shrink per path and metric; new or moved paths use the standard limits. With an explicit `--base` the per-path ceiling is `max(threshold, base size)`, so a pure threshold tightening only affects new, moved or grown files; baseline mode (no `--base`) or a reviewed baseline refresh evaluates the whole tree against the new threshold. |
| P02 | mandatory | static | yes | Cross-repository/cross-component private headers (`internal/`, `private/`, `src/`); new pairs or increased counts fail; historical pairs may only decrease; tests are excluded. |
| P03 | mandatory | static | yes | Every cross-domain include must be directly declared by a CMake link on the same domain target; transitive PUBLIC links do not count. |
| P04 | mandatory | static | yes | Reviewed dependency matrix; no cycles, forbidden directions, directory escapes, inline C inclusion or missing headers used by consumers; lower-level codec repositories must not depend on Image/PDF/SDK/CLI; feature libraries must not depend on products. |
| P05 | mandatory | static | yes (partial coverage) | Duplicate definitions of the existing shared report/status types fail. Handwritten cross-repository prototypes and include-guard collisions are catalogued as follow-up coverage and are not claimed as enforced by this release. |
| P06 | conditional | release-contract | no | Reserved for future installed-header/CMake-package/dynamic-export release verification. Catalogue-only in this release. |
| P07 | conditional | cleanliness | yes | Clang 18 diagnostics on tracked C units; new unreachable code, unused functions/variables/labels/values and lost build coverage fail; literal disabled branches and Python review items are reported separately. |
| P08 | conditional | runtime | yes | Linux GCC LeakSanitizer build and CTest run with clean and intentional-leak positive controls; leaks fail; missing detector/fixtures/test or failed build is incomplete. |
| P09 | conditional | release-contract | yes | Release checks tag target, trusted ruleset SHA, package manifest hashes and SDK ABI evidence; package substitution or binding mismatch cannot pass. |
| P10 | mandatory | gate | yes | Mandatory/conditional checks cannot be disabled or downgraded; only registered optional checks may be `error`, `warn` or `off`; unknown options and empty results are errors; effective optional configuration is recorded. |
| P11 | mandatory | gate | yes | Full-SHA organisation pin `QUIREWISE_CHECK_SHA`, fixed repository checkout, tool commit and ruleset binding, tool version match; missing/overridden/unreachable pins fail. |
| P12 | mandatory | static + gate | yes | Public trees, logs, packages and caches must not contain references to the local-only internal workspace, local absolute paths or internal planning markers; per-repository findings remain in the caller's run. `workspace` scans every public repository snapshot in scope and reports aggregate P12 findings/incompleteness, so a workspace pass is not independent of public-tree cleanliness. |
| P13 | mandatory | static + gate | yes | Every managed repository, including new and private packages, must be registered with product type, visibility, native-code profile and (for corpus repositories) corpus mode; unknown packages are incomplete, never skipped. Non-baseline repositories are registered callers and use the reviewed peer-exports snapshot for cross-repository header checks. |
| P14 | mandatory | static | yes | Reviewed baseline is data with a recorded SHA; baseline package set must cover the registered public packages; no automatic baseline refresh. |
| P15 | conditional | capability | yes | Capability-matrix artefact schema, status vocabulary, evidence completeness, placeholder rules and optional sample-hash cross-check. |
| P16 | conditional | corpus | yes | Generic manifest/protocol/result verification as described below; the effective corpus mode is a trusted-profile default (`full` unless staged) that callers may tighten from `artifacts` to `full`, never weaken. |
| P17 | mandatory | gate | yes | Required job reports for the phase and trusted profile must each be present exactly once and bound to candidate commit, ruleset SHA, tool version and effective configuration, with all required rules passed; skipped, cancelled, missing, duplicate, empty, tampered or same-name substitute evidence cannot pass. |
| P18 | conditional | gate | yes | Dependency-upgrade phase requires each selected dependency commit to have its own passed check report at the exact commit and trusted ruleset; stale green records do not satisfy the check and missing records require a fresh check. |
| O01 | optional | static | yes | Performance observation against registered p95/peak-memory thresholds; configured per repository as `error`, `warn` or `off`. |
| O02 | optional | static | yes | Extended sample manifest validation (existence, size, SHA-256, duplicate ids); configured per repository as `error`, `warn` or `off`. |

`P06` is deliberately listed with `enforced: false`: it is not silently treated as a pass. `P05` advertises its partial coverage explicitly. Rules that are not in `enforced` are not included in the required job rule sets.

## Standalone IR

The independent IR library is outside the historical baseline and the
product dependency locks. Its trusted profile requires native checks and
an empty allowed dependency set. P04 verifies the package and target,
reviewed header set, ABI, text and binary versions and the two tracked
fixture digests. These are source checks. P08 requires the actual codec,
interchange, vector, allocation, transaction, C++ and installation tests.
A missing required test is incomplete. The legacy corpus schema remains
IR v1 JSON. Registration does not authorize distribution.

## Trusted repository profile and phases

The `repositories` table in the ruleset maps each package to:

- `repo`: `quirewise-<package>`
- `product_type`: `library`, `cli`, `sdk`, `corpus`, `integration`, `distribution`
- `visibility`: `public` or `private`
- `has_native_code`: selects the conditional `cleanliness` and `runtime` jobs
- `baseline_package`: whether the package must appear in the baseline snapshot
- `public_context`: whether public-tree/public-artefact checks apply
- optional `corpus_required`, `corpus_mode` (`full` or `artifacts`), `capability_matrix_required`, `release_abi_required`

Caller configuration may not override `product_type`, `has_native_code`, `visibility` or `public_context`; a mismatch is `MANDATORY_DISABLED` (exit `1`). A caller may enable additional conditional checks (`corpus_required`, `capability_matrix_required`, `public_artifacts_required`) but cannot disable ones required by the trusted profile.

Job selection:

- `static` is required in every phase.
- `cleanliness` and `runtime` are required when `has_native_code` is true.
- `corpus` is required when `corpus_required` is true (trusted profile or caller enables it).
- `capability` is required when `capability_matrix_required` is true.
- `P09` release contract is required in `release` phase for `product_types` listed in `release_contract` (SDK and CLI); ABI evidence is additionally required for SDK products.
- `P18` dependency binding is required in `dependency-upgrade` phase.

## Caller configuration

Example `.github/qw-check.json`:

```json
{
  "schema_version": "1.0",
  "repo": "quirewise-types",
  "package": "types",
  "optional": {
    "performance-observation": "off",
    "extended-samples": "warn"
  },
  "phases": {
    "release": {
      "optional": {
        "extended-samples": "error"
      }
    }
  }
}
```

Allowed top-level keys: `schema_version`, `repo`, `package`, `product_type`, `has_native_code`, `visibility`, `public_context`, `corpus_required`, `corpus_mode`, `capability_matrix_required`, `public_artifacts_required`, `optional`, `phases`, `dependencies`, `artifacts`.

- `optional` keys must be registered optional checks; values must be `error`, `warn` or `off`.
- `corpus_mode` must be `artifacts` or `full`; a caller may tighten `artifacts` to `full` but weakening a trusted `full` to `artifacts` is `MANDATORY_DISABLED` (exit `1`), and an explicit `--mode artifacts` downgrade on a full-mode repository is `CORPUS_MODE_DOWNGRADE`.
- `phases.<phase>.optional` overrides the top-level value for that phase; unknown phases are errors.
- `dependencies` is a list of `{"package": ..., "commit": "<40-hex>"}` used in `dependency-upgrade`; the package must be registered.
- `artifacts` names caller-relative inputs used by the workflow: `corpus_manifest`, `provider_descriptor`, `schema_dir`, `corpus_root`, `observed_results`, `capability_matrix`, `ir`, `public_artifacts`, `artifact_manifest`, `abi_evidence`, `artifact_root`.
- Any attempt to configure a mandatory/conditional rule or job id, or to use keys such as `rules`, `rule_overrides`, `tier_overrides`, `disable`, `downgrade`, is rejected (`MANDATORY_DISABLED`, exit `1`). Unknown options and malformed values are `CONFIG_INVALID` (exit `2`).
- Missing configuration file is `CONFIG_MISSING` (exit `2`); when no `--config` is supplied the defaults (all optional checks `off`) apply.

The effective configuration is hashed (`config.effective_sha256`). Every job report records it, and `gate` requires every report's effective configuration hash to equal the gate's own effective configuration; a report generated under different optional settings is not accepted.

## Gate verification

`gate` checks, in order:

1. Caller configuration validity and mandatory/optional isolation (P10).
2. Trusted pinning (P11): repository or organisation variable, fixed tool commit, committed ruleset SHA, tool version, clean checkout outside explicit local fixtures.
3. Required job reports (P17): exact job set, one report per required job, identity binding (job, repository, package, phase, candidate commit, ruleset SHA, tool version, effective configuration), required rules present and passed, optional item states matching the effective configuration, non-empty checks, and report verdict/exit consistency. Missing reports, skipped/incomplete jobs, malformed reports and duplicate report jobs produce `2`; a job whose required rule is violated produces `1`; simultaneous incomplete and violated conditions resolve to `2` but both are listed.
4. Public artefact scan (P12): `public_artifacts_required` (or a supplied bundle); findings are violations.
5. Release contract (P09): tag target equals the candidate commit; artifact manifest candidate/ruleset binding; every artifact exists (missing = incomplete) and matches its recorded SHA-256 (mismatch = violation); SDK ABI evidence must bind to the same candidate and ruleset and declare a non-empty export list and ABI version.
6. Dependency-upgrade binding (P18): for each declared dependency commit, an exact-commit passed check report at the trusted ruleset SHA; reports for other commits produce `NO_RECORD_FOR_SHA`; no report produces `RECHECK_REQUIRED`; failed records produce a violation; incomplete records produce `2`.
7. Repository registration coverage (P13).

Simulated job reports (`"simulation": true`) are rejected by `gate` unless it is invoked with `--experiment-fixture` for an explicitly labelled local experiment. This is a fixture gate, not a production bypass: public CI never passes that flag.

The reusable workflow exposes an optional `dependency_artifact` input (conventionally `qw-check-dependencies`). The gate job downloads it and passes every JSON report under it as `--dependency-report`; dependency-upgrade callers therefore publish exact-commit dependency reports as an artifact. A missing or stale artifact remains `RECHECK_REQUIRED` / `NO_RECORD_FOR_SHA` (`2`); the workflow does not invent or reuse check records.

## Generic corpus verification (P16)

`qw-check corpus` inputs: `--manifest`, `--schema-dir`, optional `--provider`, `--ir` (repeatable), `--observed`, optional `--corpus-root`, `--exclude-format` (repeatable), `--mode artifacts|full`, `--require-results`, `--require-provider`, `--candidate-sha`.

- Schema validation requires `jsonschema`. Missing validator or missing required schema returns `2` before any result is accepted. The manifest schema is always required; IR/provider schemas are required when their inputs are present.
- Manifest checks: JSON Schema; non-empty entries; unique ids; redistribution enum; forbidden license policy; for each path, file existence, SHA-256 and size; optional reverse wild-file check against `--corpus-root` (manifest files and `PROVENANCE.json` are ignored).
- License policy: `allowed_licenses`, `non_spdx_licenses` (recorded for review), `unknown_license_allowed_redistribution`, `redistributions`, `require_path_when`. Unknown licenses outside policy or redistribution conflicts fail.
- Provider checks: JSON Schema; non-empty providers; unique ids; T1 providers declare a conformance corpus; writers with targets declare a `preserves` list; every manifest format must be covered by the provider matrix or an explicit `format_aliases` entry; provider-only formats are listed as coverage information, not failures.
- IR checks: JSON Schema and absence of volatile protocol fields.
- Result verdicts (`--observed`): each manifest entry needs an observed result. Positive read expectations must succeed (`status=ok`, `exit_code=0`); negative read expectations must fail with an error category from `acceptable_negative_categories` and a non-zero exit. `unsupported`, `internal`, `resource`, `crash` and `timeout` are not acceptable negative rejections (unsupported is a violation; internal/resource/crash/timeout are incomplete). Missing category is a violation. Repair expectations follow the same rule: recovered (`repair_ok=true`) must succeed; expected repair rejection must fail with an acceptable category. Conversion targets must have observed successes. Extra observed ids not in the manifest are a violation.
- Observed result format:

```json
{
  "schema_version": "1.0",
  "results": [
    {
      "id": "txt-01",
      "read": {"status": "ok", "exit_code": 0},
      "repair": null,
      "conversions": {"txt": {"status": "ok", "exit_code": 0}}
    },
    {
      "id": "negative-pdf-01",
      "read": {"status": "error", "exit_code": 4, "category": "format"},
      "repair": {"status": "error", "exit_code": 4, "category": "format"},
      "conversions": {}
    }
  ],
  "excluded": [],
  "skipped": [],
  "unavailable": [],
  "not_run": []
}
```

- `excluded`, `skipped`, `unavailable`, `not_run`, timed-out entries and missing results are recorded in the report and keep the check incomplete (`2`). A subset of required entries cannot pass.
- Reports contain input SHA-256 values and coverage summaries, not local absolute paths.

The effective mode is resolved from the trusted profile (`corpus_mode`, default `full`), then caller configuration, then an explicit CLI `--mode`. `full` requires a provider descriptor, observed results and IR/provider schemas; `artifacts` checks the manifest schema, integrity, license policy and reverse files only. The mode is part of the effective configuration hash and is forwarded by the workflow from `plan`; weakening a full mode is an error. The public corpus uses the CLI lock, owner manifests and Core schemas in artifacts mode.

## Peer exports for non-baseline repositories

The reviewed baseline covers the 25 established public repositories. New standalone repositories (`av1`, `hevc`, `webp`, `jxl`, `tiff`, `heif`, `pixel`) are registered callers with `baseline_package: false`; they are not added to the historical baseline. Cross-repository header checks against such a peer use `data/peer-exports.json` (`packages.<name>.{repo, sha, exports}`). The snapshot SHA is recorded as `ruleset.peer_exports_sha256`, verified against the pinned tool commit by `gate`, and compared across every job report. Refresh it after peer public headers change with `scripts/refresh_peer_exports.py --root <libraries>`. Registration must also add the package to `allowed` (and to the snapshot); a missing peer header is a `MISSING` regression.

`image` is allowed to depend on the registered adapter/codec repositories (`pixel`, `heif`, `webp`, `jxl`, `tiff`, `av1`, `hevc`); `heif` may depend only on `av1`/`hevc`, and newer repositories must not reverse-depend on `image`, `pdf`, `pdf-sdk` or `cli`.

### Expected transitions

`expected_transitions` records cross-repository migration differences that are expected while another owner integrates. Each entry names the rule, kind, owner, header, consumers, owning cards and a note. Matching findings receive the annotation `[expected transition <id> (<cards>); annotation only, not an exemption; verify zero after integration]`; their status remains **violated** in baseline mode. In `--base` comparisons, a difference already present in the base is not a regression. The current record is `image-private-header-removal` (`office`/`page`/`vector` include `quirewise/image/internal/image.h` after Image stops exporting it; owner cards I02/I03). After I02/I03 integrate, re-run `image`, `office`, `page` and `vector`, require zero findings, and remove the entry; do not turn it into a permanent exemption.

## Capability matrix (P15)

`qw-check capability --matrix FILE [--schema FILE] [--corpus-manifest FILE]` validates the public capability-matrix schema, the five-state vocabulary, placeholder rules (a placeholder may only be `占位` or `不支持`), evidence completeness for every `已实现并实测` capability or overall status (test name, non-empty sample SHA-256 list, command, date, exit code 0), duplicate format entries, and — when a corpus manifest is supplied — that every claimed sample hash appears in it. Missing validator or schema returns `2`; schema/evidence/policy failures return `1`.

## Public material scan (P12)

`qw-check leaks --path PATH` and the tree/artefact scans used by `check` and `gate` look for:

- references to the local-only internal workspace directory (`internal-state-path`);
- local Windows and mounted-WSL absolute paths;
- internal planning markers.

Text files up to 1 MiB are scanned; zip and tar/tgz members are scanned; binary files are recorded as skipped. The report lists pattern id, relative path and line number only. Findings are `1`; unreadable scan paths or invalid patterns are `2`.
