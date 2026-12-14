# Quirewise mechanical audit

The shared workflow checks a proposed change against a public workspace snapshot. Python 3.11+ and Git are sufficient. It reads Git objects, never executes the caller’s code, and needs only `contents: read`. No organization token, write permission or private checkout is needed.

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

The daily workflow also evaluates the combined public main branches so independently merged changes are checked together. Its reference is the last reviewed baseline. PRs use the current target revision for the changed package and the reviewed snapshot for peers. A downstream impact list identifies rebuild candidates. Compilation, ABI validation and runtime compatibility require the separate package and consumer test suites.

## Consumer integration

[Cross-repository integration](.github/workflows/integration.yml) tests the exact 26 public package commits and two supporting main revisions in [integration.json](integration.json). It audits the combined graph, validates the corpus, and builds and tests the PDF SDK against the proposed parser. Run it manually or by changing the lock. Review proposed commit IDs before publishing this lock because this separate workflow compiles and executes the selected sources. It uses a fresh runner without organization secrets. The independent daily audit still reports any regression on the public default branches until the corresponding fix lands.

A caller example is available in the [PDF SDK integration branch](https://github.com/Quirewise/quirewise-pdf-sdk/blob/codex/mechanical-audit/.github/workflows/mechanical-audit.yml). Enable the check in branch rules after adoption to enforce merge protection.
