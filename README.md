# quirewise-check

`quirewise-check` is the Quirewise structural, corpus and release gate tool. It replaces the former `quirewise-audit` entry points with one command, `qw-check`, and one machine-readable report contract. The repository history is preserved; the product command is `qw-check`.

It has three independent identities that are deliberately not coupled:

| Identity | Where it lives | How it is recorded |
| --- | --- | --- |
| Tool version | `src/quirewise_check/__init__.py` | `tool.version` in every report |
| Reviewed ruleset | `src/quirewise_check/data/ruleset.json` | `ruleset.sha256` (SHA-256 of LF-normalized JSON) in every report and in release manifests |
| Peer exports snapshot | `src/quirewise_check/data/peer-exports.json` | `ruleset.peer_exports_sha256`; reviewed public exports for non-baseline repositories |
| Product dependency pins | `src/quirewise_check/data/runtime-lock.json`, `integration.json` | `pins` / `revisions` in job reports; never used as the ruleset identity |

Python 3.9+ and Git are required. There are no mandatory third-party Python packages. Schema-validating checks (`corpus`, `capability`) use the optional `jsonschema` package; when it is absent or a required schema is missing, those checks return exit code `2` (incomplete) instead of silently skipping validation.

## Quick start

```sh
./qw-check version
./qw-check rules --json
./qw-check plan --package types --phase merge --config .github/qw-check.json
./qw-check check --repo ../quirewise-types --package types --phase merge --config .github/qw-check.json --out reports/static
./qw-check cleanliness --package types --candidate ../quirewise-types --base HEAD~1 --out reports/cleanliness
./qw-check runtime --package types --candidate ../quirewise-types --out reports/runtime
./qw-check gate --phase merge --package types --candidate <full-sha> --base <full-sha> \
  --config .github/qw-check.json --reports reports/static/report.json \
  --reports reports/cleanliness/report.json --reports reports/runtime/report.json \
  --org-env /path/to/org.env --tool-repo . --public-artifacts reports --out reports/gate
```

`qw-check` (POSIX) and `qw-check.cmd` (Windows) only put `src/` on `PYTHONPATH` and invoke `python -m quirewise_check`. The module entry point is equivalent:

```sh
PYTHONPATH=src python3 -m quirewise_check <command> ...
```

Test suite:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Install `jsonschema` to exercise the schema-validation tests; without it the schema checks are still available as fail-closed `2` results and the schema-only tests are skipped.

## Standalone IR preview

Use the native library profile for an independent IR checkout.

```sh
./qw-check plan --package ir --phase merge
./qw-check check --package ir --repo ../quirewise-ir --out reports/ir-static
./qw-check cleanliness --package ir --candidate ../quirewise-ir --base HEAD~1 --out reports/ir-clean
./qw-check runtime --package ir --candidate ../quirewise-ir --out reports/ir-runtime
```

The static job reads the candidate Git commit. It checks the QuirewiseIr
package version, Quirewise::Ir target, reviewed headers, ABI, QWIR and QWB
versions and frozen fixture digests under P04. Update these reviewed inputs
together when changing the protocol. Runtime checks require both codecs,
the frozen-vector and interchange tests, memory tests, and installed C and
C++ consumers. IR remains a non-baseline library with no dependencies of its
own, but it is now a reviewed transitive dependency of the optional PDF/Image
dialects and of the public Image SDK, so its commit is pinned in
`runtime-lock.json` and `integration.json`; the reverse direction stays
forbidden.

The corpus command still accepts Core IR v1 JSON with `--ir`. QWIR text and
QWB binary fixtures belong to the standalone native package checks.

## Exit codes and verdicts

Every command returns a machine-readable `report.json` and a short `summary.md`; checks also print one public-safe summary line and limited findings to stdout.

| Exit code | Verdict | Meaning |
| --- | --- | --- |
| `0` | `passed` | Every required check executed and passed. Optional checks configured `off` or `warn` do not block. |
| `1` | `violated` | At least one rule was violated (for example a private header, an undeclared dependency, a missing header, a bad manifest hash, a wrong negative-error class, a leak, a tampered package hash, a failed required job). |
| `2` | `incomplete` | A required check could not be completed: missing report, skipped/cancelled/timed-out/not-run work, missing schema or validator, missing environment or compiler, unreachable tool, missing/invalid organisation pin, stale or mismatched evidence, or invalid configuration. |

Incomplete takes precedence over violated: a run where any required check did not execute cannot be reported as a clean pass, even if another check already found a violation. Reports list both categories so the cause remains visible.

## Check model

The ruleset has three public tiers plus local-only process rules that never enter remote checks:

| Tier | Control | Enforcement |
| --- | --- | --- |
| Universal mandatory | Reviewed public ruleset | Cannot be disabled or downgraded by a repository; P01-P05, P10, P11, P12, P13, P14, P17, P19. |
| Conditional mandatory | Trusted repository profile, product type and phase | Enabled by the registry/ruleset (native code, corpus, capability, SDK release, dependency upgrade). Missing environment or evidence is `2`. |
| Optional | Caller configuration | Only registered optional checks (`performance-observation`, `extended-samples`) may be `error`, `warn` or `off`. The effective configuration is recorded and optional outcomes never change mandatory conclusions. |
| Local-only | Maintainer process | Not part of the remote gate and never inspected by public CI. |

Phases are `merge`, `release` and `dependency-upgrade`. The trusted registry in `ruleset.json` decides repository identity (`product_type`, `visibility`, `has_native_code`, public context). Caller configuration may enable additional conditional checks but can never remove or downgrade a trusted requirement; unknown options, attempts to disable mandatory checks and empty results are errors.

Required jobs for the pilot product (`quirewise-pdf-sdk`, native SDK):

- `merge` / `dependency-upgrade`: `static`, `cleanliness`, `runtime`
- `release`: the same jobs plus the release contract (tag target, package manifest hashes, SDK ABI evidence)
- `dependency-upgrade`: additionally, each declared dependency commit must have its own passed `static` report at the exact commit; a green report for another commit never satisfies the check and a missing record emits `RECHECK_REQUIRED`.
- Corpus repositories depend on the trusted profile's `corpus_mode`: `full` requires manifest schema, provider descriptor, observed results and IR/provider schemas; `artifacts` validates manifest schema/integrity/policy (a staged mode used while assets are being migrated). Callers may tighten `artifacts` to `full`, never the reverse.

`qw-check plan` resolves the trusted profile, effective optional configuration and required job names before any job runs. The reusable workflow in `.github/workflows/audit.yml` uses this plan, runs each required job as its own GitHub Actions job, then runs `qw-check gate` to verify the aggregate.

### Workflow pinning

- Each caller pins the reusable workflow by full 40-hex commit.
- The reusable workflow checks out the tool from the fixed repository `Quirewise/quirewise-check`. Pin each caller to the same reviewed tool revision.
- The reusable workflow validates `QUIREWISE_CHECK_SHA` (an repository or organisation variable carrying the full tool commit) **before** checking out the tool, then checks out the tool from the fixed repository with `ref: ${{ vars.QUIREWISE_CHECK_SHA }}`. The variable is never concatenated into a `uses:` expression.
- The tool checkout HEAD must equal the variable; `gate` re-verifies this and verifies that the loaded ruleset equals `ruleset.json` at the pinned commit, and that the tool version matches the running tool.
- `gate` also verifies that `peer-exports.json` matches the pinned commit and that every job report records the same peer snapshot SHA.
- Dependency-upgrade callers upload an optional artifact (input `dependency_artifact`, conventionally `qw-check-dependencies`) containing check reports for the exact dependency commits. The workflow gate job downloads it and passes every JSON report as `--dependency-report`. A missing artifact or missing exact-commit record returns `RECHECK_REQUIRED` (`2`).
- Missing, short, floating or mismatched pins, an unreachable tool checkout, or a dirty tool worktree (outside an explicit local fixture run) return `2`.
- The actual ruleset SHA is recorded in every report. An old ruleset can be replayed by pinning the corresponding tool commit; re-running old results is never automatic.

## Generic corpus and capability validation

`qw-check corpus` carries the generic verification capabilities that previously lived in the conformance runner/auditor:

- manifest JSON Schema validation; IR v1 and provider-descriptor schema validation when those inputs are supplied;
- manifest integrity: required fields, unique ids, file existence, SHA-256 and size, license/redistribution policy, reverse wild-file check;
- provider semantics: unique provider ids, T1 conformance corpus declarations, writer `preserves` declarations, manifest-to-provider format coverage (with explicit aliases);
- IR protocol assertions: schema, no forbidden volatile fields (`timestamp`, `uuid`, `generated_at`, `generated_utc`);
- observed result verdicts: positive cases must succeed; negative cases must observe an *acceptable rejection category* (a bare non-zero exit is not enough; `unsupported`, missing category, internal errors, crashes or timeouts do not count as the expected rejection);
- skipped, excluded, unavailable, not-run and timed-out cases are recorded explicitly and make the check incomplete; excluded formats cannot pass;
- reports reference inputs by SHA-256, never by local absolute path.

`--mode full` requires manifests schema, provider descriptor, observed results and IR/provider schemas; `--mode artifacts` validates the manifest, policy and schemas only (used while provider/result assets are being migrated). The effective mode comes from the trusted profile default, may be set with `corpus_mode` in caller configuration, and the workflow forwards the planned mode. A missing `jsonschema` installation or missing required schema is always `2`. The public corpus uses the CLI lock, owner manifests and Core schemas in artifacts mode.

## Standalone repositories and peer exports

The baseline snapshot contains the 25 established public repositories. Repositories onboarded after that snapshot (`av1`, `hevc`, `webp`, `jxl`, `tiff`, `heif`, `pixel`, `ir`, and the public SDK `image-sdk`) are registered in the trusted registry with `baseline_package: false`; they do not extend the historical baseline. Their dependency direction is declared in `allowed` (for example `tiff -> ccitt, deflate, jpeg, types`, `heif -> av1, hevc`, optional dialects `image`/`pdf` -> `ir`, and `image-sdk` native component -> `image`, `ir`, `pixel`; the codec, pixel and IR repositories have no reverse dependency on Image, PDF, SDK or CLI). `image-sdk` maps its `native/` component to domain `image_sdk`, and the optional `Quirewise::ImageIr` target aliases to `image` for dependency accounting.

Header checks between a snapshot repository and a non-baseline peer use `peer-exports.json`, a reviewed public exports snapshot keyed by package and commit SHA. If a header used from a peer is absent from that snapshot, the check reports a `MISSING` regression. Refresh the snapshot after peer public headers change:

```sh
PYTHONPATH=src python3 scripts/refresh_peer_exports.py --root ../../libraries --root ../../products
# targeted refresh (preserves the other reviewed entries):
PYTHONPATH=src python3 scripts/refresh_peer_exports.py \
  --root ../../libraries --root ../../products --package image-sdk
```

The snapshot SHA is recorded in every report and bound by the gate to the pinned tool commit. New peer repositories must be registered and added to this snapshot before they can be used as dependencies.

### Edit-project, dialect and reviewed-overage locks

- **P19 edit-project contract**: a package in the trusted registry may declare an `edit_project` lock (`pdf` currently locks `pdf-edit-project`). The static job reads the declared public header and top-level `CMakeLists.txt` from the candidate Git commit and verifies the reviewed API names, opt-in CMake option defaulting to `OFF`, `Quirewise::PdfEdit`-style target alias, wire magic/version/header/footer/event sizes/endian marker/max events/max size and stable error-code macros. Any format/API drift fails until both the code and the reviewed `ruleset.json` lock are updated together. Packages without a declared contract pass P19 with `contracts: 0`; the check never executes the candidate binary.
- **Reviewed overages**: `overage_allowances` records explicit, per-path line/byte caps for the new edit-project and new-product files that intentionally exceed the standard P01 thresholds (for example the PDF edit sources/tests and `image-sdk/native/src/qwi_project.c`). An allowance only raises that path's cap to the reviewed value; unlisted new large files and future growth beyond the cap still fail. The established `baseline.json` remains historical data and is not refreshed automatically; a reviewed per-package baseline refresh (such as adding the `ImageIr` public header to the Image baseline exports) is a separate documented change.
- **Optional IR dialect targets**: `audit_engine` recognizes `<target>_ir`/`<target>_edit` targets and ignores self-links; `image` and `pdf` may link `ir` only in their optional dialect paths. IR itself remains a leaf package.

### Expected transitions (annotations, not exemptions)

Coordinated cross-repository migrations can temporarily produce findings that are expected until another card integrates. `expected_transitions` in the ruleset records such items with their owning cards and a reviewable note. The tool attaches the note to the finding (`[expected transition ...; annotation only, not an exemption; verify zero after integration]`) but **does not change the verdict**: the finding remains a violation in baseline mode. In `--base` comparisons an item already present in the base is not a regression. The current record is `image-private-header-removal` (consumers `office`, `page`, `vector` including `quirewise/image/internal/image.h`, owner cards I02/I03): after I02/I03 integrate, re-run the affected repositories, require zero findings, and remove the record.

`qw-check capability` validates capability-matrix artefacts: schema, status vocabulary (`已实现并实测` / `已实现未实测` / `仅探测` / `不支持` / `占位`), evidence completeness for every implemented-and-tested claim (test name, sample hashes, command, date, exit code 0), placeholder rules and optional sample-hash membership in a corpus manifest. Format-specific pixel/frame assertions remain in the owning repositories.

## Public trees and artefacts

`qw-check check` scans tracked text blobs of public repositories for references to the local-only internal workspace, local absolute paths and internal planning markers. `qw-check leaks` scans a directory or archive (zip/tar) with the same rules; `gate` scans the supplied public artefact bundle (Reports, logs, packages, caches). Findings are reported by pattern id, relative path and line number only; matched text is never copied into a report. The ruleset file itself is the policy definition and is excluded from tree scans. Reports redact local absolute paths from diagnostic messages.

## Known limits

- The structural engine reads tracked Git objects only; it does not evaluate arbitrary CMake or macros and does not inspect uncommitted working-tree changes. Use `--candidate`/`--base` commits.
- With an explicit `--base`, the per-path ceiling is `max(threshold, base file size, reviewed overage allowance)`; tightening a threshold therefore does not flag an unchanged historical file. To evaluate the current tree against a new threshold, run in baseline mode (no `--base`) or refresh the reviewed baseline explicitly after review. GJ01 uses baseline mode for this reason.
- `cleanliness` requires Clang 18 and CMake on Linux (or an equivalent environment). A missing compiler, failed configuration, syntax error or empty analysis is `2`, not a pass.
- `runtime` requires Linux GCC with LeakSanitizer. Missing detector/fixtures, failed build, empty test run or missing required PDF/Office regression is `2`; detected leaks and failing tests are `1`. It does not measure peak memory or out-of-bounds errors.
- Capability and corpus checks validate artefacts and declared evidence, not the format semantics behind them.
- The `workspace` command scans every public repository in scope for P12 internal-material findings and reports them in its P12 item; it is therefore a real per-repository public-tree check, not only a dependency-graph comparison.
- Release ABI evidence is a verified binding artefact supplied by the release pipeline; this tool does not itself build dynamic libraries or prove binary ABI compatibility.
- Organization variables, branch protection, required-check enforcement and Actions execution cannot be verified by local runs. The reusable workflow and local gate implement the intended protocol, but remote configuration must be verified separately.
