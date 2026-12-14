# Dead branches and unused code

The `cleanliness` job compares two full scans of the caller. Both use the same Clang 18 installation, Debug configuration with tests enabled and public dependency revisions from `runtime-lock.json`. Distribution builds use the full flavor. Python-only callers skip CMake. This job configures caller CMake code in a disposable runner with read-only repository access and no inherited secrets. Only use the local command with trusted commits.

```sh
python3 cleanliness.py --candidate ../quirewise-types --package types --base HEAD~1
```

## Reading the report

Download `cleanliness` from the caller run. `summary.md` lists locations. `cleanliness.json` records the revisions, CMake unit counts, Python paths, diagnostics and comparison with the base. A zero line number refers to a whole file. Failed collection, syntax errors, a missing compiler control or an empty scan give `incomplete` and fail the job.

| Evidence | Treatment of new findings |
| --- | --- |
| Clang unreachable statements, unused internal functions, variables, labels, local typedefs, unused values and variables assigned but never read in tracked C units | Fail |
| First unreachable statement in a Python suite after return, raise, break, continue or a fully terminating if/else | Fail |
| A previously compiled or included C file drops out of this build | Fail for review of lost coverage |
| Literal `#if 0` or `#elif 0`, Python constant branches and potentially unused top-level imports | Review |
| Header diagnostics, tautological comparisons and C files outside the compilation database | Review |

The job compares counts by path, rule, diagnostic and trimmed source line. Moving an unchanged line within a file preserves its identity. Renames and edits to the flagged line can require fresh review. Historical findings remain visible. The same source location reported by multiple build targets is counted once. A green run can include existing debt or review items.

## Limits

Only tracked `.c` translation units selected by Linux CMake are checked with Clang. The scanner replays compile flags in syntax-only mode and attributes diagnostics to caller files. It skips generated units and dependency sources. Other configurations may select different code. Clang include traces identify `.c` fragments processed via other translation units. The report lists these separately under `included`. The preprocessor inventory covers simple literal zero directives and does not evaluate arbitrary expressions. Python import checks recognize literal `__all__` lists and explicit same-name aliases. They cannot establish side effects, dynamic exports or dynamic use. Review those before deciding on removal.

This check does not determine whole-program reachability of exported symbols, callbacks or plugins. Untested paths and platform-specific branches alone do not establish dead code. All findings remain in the caller. No fixes are applied.
