# Code generation from the specification

> **Status:** planned (build step 2). This document describes the design.

Protocol numbers — tags, enumeration values and mask bits — are never typed by
hand ([decision 0005](decisions/0005-no-hardcoded-protocol-constants.md)).
They are extracted from the OASIS specification and turned into Rust.

## Pipeline

```
OASIS .docx (2.0, 2.1, 3.0)
   │  cargo xtask extract-spec
   ▼
spec/<version>/*.csv         reviewed, committed, one file per table
   │  cargo xtask codegen
   ▼
crates/kmipkit/src/spec/generated/*.rs   committed, never edited by hand
```

- **Extraction** reads the tag table, the enumeration tables and the mask tables
  of each version and writes plain CSV files. CSV keeps every value reviewable
  in a normal diff against the specification.
- **Generation** merges the three versions and writes one Rust enum per concept,
  with a `VersionSet` for every entry.
- Both outputs are committed. CI regenerates them and fails if the result
  differs from what is committed.

## Why CSV in between

- A reviewer can check a value against the specification without reading Rust.
- The same tables will feed the C, Java and Python bindings, so every language
  gets identical constants.
- Corrections to the specification (it has a few typos and contradictions) are
  made explicitly in one place, with a comment, rather than in generator code.

## Rules

- Do not edit files under `generated/`. Change `spec/` or the generator.
- Every manual correction of the specification is listed in
  `spec/corrections.md` with the reason and the section it concerns.
