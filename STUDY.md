# Public workspace study

## Measurements

The initial snapshot covers 26 public packages plus the workspace and distribution repositories. Each input commit is recorded in `baseline.json`. The 1,208 tracked sources include build scripts, tools, headers, tests and tables. Of those, 97 exceed 800 physical lines, 36 exceed 1,500 and 14 exceed 96 KiB. CRLF is normalized to LF and a final line without a newline counts. The byte ceiling catches dense code and single-line data. Neither metric measures algorithmic complexity.

| Area | Evidence | Recommended boundary and regression evidence |
| --- | --- | --- |
| PDF view | 7,189 lines in one file | Split document lifetime, text, color, images, resources, annotations, shading, navigation and fonts. Keep shared declarations private. Run view leak tests and both rendering goldens. |
| Data XML | 6,504 lines | Separate tokenization, namespace resolution and tree construction. Compare parse trees and errors for malformed inputs. |
| PDF text | 5,452 lines | Separate glyph decoding, positioning and extraction. Compare text, reading order and boxes. |
| JP2 | 5,416 lines | Isolate marker parsing and tile processing. Compare dimensions and decoded samples. |
| Core JSON | 3,712 lines | Separate lexical scanning and IR construction. Assert deterministic round trips. |
| Tables | Charset header 268,038 lines, AV1 tables 6,366 and 4,304 lines | Retain measured ceilings. Establish reproducible generation and byte equality before considering narrow generator exemptions. |

File size is measured on tracked paths, including headers and `.inc` fragments. Moving a large function to an included `.c` file would keep the same compilation boundary and is rejected. Status is evaluated per path and metric. Counting all warnings can be misleading when a single giant file becomes several medium units. Track above-limit files, largest handwritten unit and individual debt reductions separately.

## Cross-domain findings

The initial graph has 18 private includes across 13 component/header pairs. Ebook consumes internals from archive, data and txt. Office and vector consume image and data internals. Page consumes archive and image internals. PDF view and raster access parser internals. Existing exposure is measured per consumer and header so a single relocated include within a component can survive a split. New pairs and increased counts fail. Extract small public interfaces for read-only XML traversal, archive enumeration, image decoding and PDF object access in that order. Migrate one consumer at a time and tighten the baseline after each removal.

One additional finding is directly actionable. `raster/src/pdf_raster.c` calls `qwjbig2_decode` and includes its header, while the raster link declaration omits `Quirewise::Jbig2`. The PDF parser currently supplies this transitively. Declare it directly and check installed CMake package discovery as well as in-tree builds.

A provider header deletion can break another repository without changing the provider dependency graph. The reference stores both exported paths and imported paths. Substituting the proposed repository and resolving every consumer detects such deletions. The transitive reverse graph lists additional rebuild candidates. After coordinated changes, rerun the workspace command with all participating revisions checked out together.

## Limits and follow-up

This is a static union of literal C includes and known CMake targets across configurations. It recognizes the distribution C API library list and the three SDK components. It cannot resolve arbitrary macros, generated headers, arbitrary CMake evaluation, same-path signature changes or runtime calls. Tests, examples and tools count toward size but are excluded from production include rules. Conditional private integrations are external leaves. An observed allowed edge still needs an explicit declaration. The next verification layer should compare configured CMake targets, preprocessor dependencies and exported symbols for each supported build flavor. Keep behavioral tests on independent jobs.
