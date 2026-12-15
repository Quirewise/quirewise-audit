# Quirewise mechanical audit

The static job checks a proposed change against a public workspace snapshot using Python 3.11+ and Git. It reads Git objects without running the caller’s code. A separate [Linux leak job](RUNTIME.md) builds and runs the caller’s tests in a fresh runner. The [cleanliness job](CLEANLINESS.md) checks dead branches, unused code and loss of build coverage against the target revision. All three jobs have only `contents: read` and inherit no organization secrets.

## Run locally

```sh
python -m unittest -v
python audit.py --repo ../quirewise-pdf-sdk --package pdf-sdk --base origin/main
python audit.py --workspace public-checkouts --fetch
```

The single-repository command scans committed HEAD. Use `--ref` to select another commit. The last command requires a fresh directory. It fetches all 28 registered public main branches in parallel. Omit `--fetch` to scan existing sibling checkouts. A missing repository, unavailable revision, symlink source or empty scan fails the job. Inspect `reports/audit.json` for the precise input revisions, downstream consumers, findings, resolved edges and file measurements. `reports/summary.md` is a short human view. A nonzero exit means regressions or incomplete analysis.

## Policy and evidence

[The initial study](STUDY.md) gives the measured distribution, known exceptions and remediation sequence. [policy.json](policy.json) declares allowed direct dependencies and aliases. The graph unifies direct includes and declared link targets. New cycles, forbidden directions, missing headers used by consumers, private-header growth, undeclared imports, selected duplicate shared types, source inclusion, directory escapes and invalid UTF-8 fail the check. The initial limits are 800 lines for reporting and 1,500 lines or 96 KiB for enforcement. Historical overages can only shrink, independently for each metric. A file moved to a new path gets the normal limits. A `null` reduction value means the path left the warning inventory or disappeared.

Reproduce the reference by checking out the public commits in [baseline.json](baseline.json). To propose a refresh, run `python audit.py --workspace checkouts --snapshot candidate.json`, compare it with the checked-in version and review every new dependency and increase before updating. This explicit maintenance command is never used by the gate. Publish an engine commit first, pin it in `audit.yml`, then pin the reviewed workflow commit in callers. Update both pins after policy changes. Do not use a floating tag for the engine.

The proposed `cli -> pdf_view` and `cli -> pdf_raster` edges let the CLI reach the public PDF SDK for PDF-to-image rasterization. `allowed["cli"]` keeps its previous entries and adds only those two component domains; the runtime closure maps a component domain to its owning repository, so a CLI run also fetches the pinned `pdf-sdk` and exposes `QUIREWISE_PDF_SDK_SOURCE_DIR` to the CLI CMake. Because `add_subdirectory` also registers the embedded SDK's component tests in the CLI CTest list, the CLI build should disable those tests when the caller run is intended to cover only CLI-owned tests. Direct `pdf_render` dependencies and PDF private headers are still forbidden; `test_audit.py` keeps that boundary covered. This policy/runtime change is pending user approval and must ship together with the CLI rasterization change. The release-chain candidate engine also advances `runtime-lock.json` `pdf` to `2a706b6b872fdab31ef80dbc2b989b6050763563` and `image` to `2a3c34121142dd0a7f355fdda22af525e07bc408` so the CLI run uses the repaired dependencies; `pdf-sdk` stays `b95dde70b400ca36f95c88e8ed0169dc50f7feda`, `conformance` stays `e27b1299057fe9b779a83a01b7794df17adecbfc`, and all other pins are unchanged. That candidate lock is not a production default. To roll back, revert the CLI rasterization change and this policy/runtime change together, then restore the previous engine and workflow pins in the order described above. Reverting only the audit side makes the new CLI fail with a boundary error and a missing SDK source directory rather than falling back silently.

The daily workflow also evaluates the combined public main branches so independently merged changes are checked together. Its reference is the last reviewed baseline. PRs use the current target revision for the changed package and the reviewed snapshot for peers. A downstream impact list identifies rebuild candidates. Compilation, ABI validation and runtime compatibility require the separate package and consumer test suites.

## Deployment and triage

All package callers use the same [workflow](.github/workflows/audit.yml) pinned by commit. The [SDK caller](https://github.com/Quirewise/quirewise-pdf-sdk/blob/main/.github/workflows/mechanical-audit.yml) is a minimal example. Each caller owns its own Actions run, job summary and `mechanical-audit` artifact. No secrets are inherited. Caller-only packages are scanned against their own base revision inside their own repository. The central `--fetch` mode only downloads registered public packages. Private source paths, revisions and findings stay in the caller's run.

For a push the base is the previous commit, for a pull request it is the target commit, and for a new branch or manual run it is the merge base with the default branch. A manual run on the default branch inventories the current code. Review the daily public scan to see regressions against the approved snapshot. A green incremental run can still have outstanding findings.

Use `audit.json` to assign follow-up work. `failures` identifies regressions, `over_limit` lists all files exceeding a hard limit, `large` provides measurements, and `locations` gives source locations of relevant imports. `debt` is the whole graph, including reference peers. `scope` identifies the repositories actually scanned. The workflow has no write access and performs no remediation. Requiring the check for merge is a separate repository rule.

The optional [pinned integration exercise](.github/workflows/integration.yml) is a historical test of the original pilot commits in `integration.json`. It does not represent default branch adoption. Use [Audit verification](.github/workflows/verify.yml) for current public default branch results.
