# Linux runtime leak checks

The `runtime-leaks` job runs independently of the structural audit. It uses GCC standalone LeakSanitizer on an ephemeral Linux runner. Every run checks a clean program, an intentional 73-byte leak and collection of a separate child process report. The controls never enter product results. No leak suppressions or accepted leak baseline are configured.

The current caller revision replaces the matching package. Direct and transitive public dependencies come from `runtime-lock.json`, independently of the historical integration exercise. Update the lock using reviewed public commits when a change requires coordinated package upgrades. The caller-only package is never fetched into public runs. Each private report stays on the caller's Actions run.

| Caller | Execution |
| --- | --- |
| C libraries, CLI and SDK | Package CMake build with pinned dependencies, then registered CTest suite including dependency tests |
| Distribution | Public full-flavor build and CTest |
| Workspace and conformance | Public full-flavor build and CTest, then the public corpus with the instrumented CLI |
| Private package | Its own checkout and tests with public dependencies |

PDF SDK and full builds require the existing repeated open/close test. That test checks handle growth separately from heap leaks. Workspace supplies schemas and conformance supplies the runner and manifest. The runtime job does not measure the Python interpreter's own allocations.

Office's `quirewise_office_extras` test reads `../quirewise-conformance/corpus/ci/office/attachments.eml` and `align.hwpx` relative to the Office source directory. The runner fetches the locked public conformance revision into the disposable workspace beside the Office source for Office itself and every caller whose dependency closure includes Office. Before configuration it checks both files and records the revision, paths, sizes and SHA-256 hashes under `fixtures`. A missing, empty or malformed sample, a missing `quirewise_office_extras` test, or an unregistered conformance revision makes the run `incomplete` and reports the affected paths. The caller checkout is never modified; samples are staged only in the disposable workspace.

The proposed `cli -> pdf_view/pdf_raster` boundary lets the CLI rasterize PDF pages for image targets through the public PDF SDK. A component domain now contributes its owning repository (`pdf-sdk`) to the runtime dependency closure, so a `cli` run fetches the pinned `pdf-sdk` revision from `runtime-lock.json` and passes `-DQUIREWISE_PDF_SDK_SOURCE_DIR=...` to the CLI build. The CLI CMake requires that SDK when `QUIREWISE_WITH_PDF_RASTER` is enabled (the default); when the SDK is embedded as a CLI subdirectory its component tests also register in the CLI CTest list, so the CLI run reports those tests and their leak reports as part of the caller artifact. The CLI build should scope the embedded SDK's tests out when the caller run is intended to cover only CLI-owned tests; otherwise the pinned SDK's own test and leak state is part of the CLI gate. This release-chain candidate engine advances only `pdf` (`2a706b6b872fdab31ef80dbc2b989b6050763563`) and `image` (`2a3c34121142dd0a7f355fdda22af525e07bc408`) in `runtime-lock.json` to reviewed governance candidates; `pdf-sdk` (`b95dde70b400ca36f95c88e8ed0169dc50f7feda`), `conformance` (`e27b1299057fe9b779a83a01b7794df17adecbfc`) and all other pins stay as reviewed. It is pending user approval and is not the default on the audit main branch.

Rollback for this boundary is pair-wise: revert the CLI rasterization commit and this audit policy/runtime change in the same window. Reverting only the audit side would reintroduce `BOUNDARY cli -> pdf_view/pdf_raster` and remove `QUIREWISE_PDF_SDK_SOURCE_DIR`, so the CLI configuration fails explicitly instead of silently falling back. The candidate lock advances also roll back in that window: restore `pdf` to `0d01ca34af94f4dab26d49913fde6a965966c00f` and `image` to `da9d0bb1fd1a7404cbd2a5b5a80278def7f5ce7f`.

Download `runtime-leaks` from the caller run. `runtime.json` records selected revisions, test names, phase, exit codes and diagnostic counts. `ctest.xml` contains per-test results. Each `lsan.*` file contains a process report, including allocation stacks when available. Multiple reports can refer to one cause. A child report fails the check even when the parent returns success. An unavailable detector, build failure, empty test run or missing required PDF regression fails the job as incomplete. A test failure without a leak report remains a test failure. Review results in the caller before assigning work, especially if a dependency appears in the stack.

A pass covers allocations observed on the executed paths at process exit. Still-reachable caches, peak memory, abnormal process exits, unexecuted paths, and general OS resources require separate measurements. This job does not check address bounds or undefined behavior. It never modifies product sources or opens remediation requests.

## Local reproduction

Use a disposable Linux environment with GCC and liblsan, CMake, Make, Python 3.11+, and Git. Choose a fresh output directory. This command builds and executes the selected checkout and locked dependencies.

```sh
python3 -m unittest -v
python3 runtime.py --package types --candidate ../quirewise-types --out /tmp/qw-types-report
```
