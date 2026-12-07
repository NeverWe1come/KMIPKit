# Code generation from the specification

Protocol numbers (tags, enumeration values and mask bits) are never typed by
hand ([decision 0005](decisions/0005-no-hardcoded-protocol-constants.md)).
They are extracted from the OASIS specification and turned into Rust.

## Pipeline

```
OASIS .docx (2.0, 2.1, 3.0)
   │  cargo xtask extract-spec <docs-dir>
   ▼
spec/<version>/{tags,enumerations,masks}.csv     committed; copied from the documents
spec/corrections.csv                             committed; written by hand
   │  cargo xtask codegen
   ▼
crates/kmipkit/src/spec/generated/{tags,enumerations,masks}.rs   committed; never edited
```

| Command | When to run it |
|---|---|
| `cargo xtask extract-spec <docs-dir>` | When the specification documents change. Needs the OASIS `.docx` files laid out as `<docs-dir>/<version>/kmip-spec-v<version>.docx`. They are not part of this repository. |
| `cargo xtask codegen` | After changing anything in `spec/` or in the generator. |
| `cargo xtask codegen --check` | Run by CI: fails if the committed generated code is out of date. |

## Step 1: extraction

`crates/xtask/src/extract.rs` reads each specification and copies every
two-column `Name | Value` table from:

- the *Enumerations* chapter: the *Tag Enumeration* table to `tags.csv`, every
  other table to `enumerations.csv` (the `enumeration` column is the section
  title without the word "Enumeration");
- the *Bit Masks* chapter: every table to `masks.csv`.

Rows are copied **as written**, including `(Reserved)`, `(Unused)` and
`Extensions` rows and any typo, so that each CSV can be compared line by line
with the document. Only cosmetic changes are made to values: the `0x` prefix
and spaces are removed, en dashes become `-`, letters are upper-cased.
Superscripts are written with `^` (the document's "GF(2<sup>8</sup>)" becomes
`GF (2^8)`, not the misleading `GF (28)`).

The SHA-256 of each document is recorded in `spec/sources.csv`, so anyone can
check that the tables come from the published files.

Extraction stops with an error if it finds a `Name | Value` table outside the
two chapters or two tables in one section, rather than guessing.

## Step 2: corrections

`spec/corrections.csv` lists every deliberate deviation from the documents:

| Column | Meaning |
|---|---|
| `version`, `table`, `value` | The row being corrected. |
| `document_name` | The name exactly as the document writes it. If the document changes, the correction stops matching and generation fails, so corrections never go stale silently. |
| `corrected_name` | The name used instead. |
| `reason` | Why, with evidence. |

A correction that matches no row is also an error.

## Step 3: generation

`crates/xtask/src/codegen.rs` merges the three versions of each table into one
Rust type ([decision 0004](decisions/0004-generic-enums-with-version-metadata.md)):

- the *Tag* table becomes `enum Tag`, plus `EXTENSION_TAGS` from its
  *Extensions* row;
- every enumeration becomes an `enum` implementing `spec::Enumeration`;
- every mask becomes a `struct` implementing `spec::Mask`, with one constant per
  bit.

Every entry carries a `VersionSet` with the versions whose table lists it.
`(Reserved)`, `(Unused)` and `Extensions` rows are not entries. Each generated
table keeps one line per specification row so that it reads like the document.

Generation fails, instead of guessing, if:

- one value has different names in different versions;
- a value is malformed, or a mask value is not a single bit;
- two names produce the same Rust identifier.

### Identifiers

Specification names become Rust names with fixed rules
(`crates/xtask/src/ident.rs`):

| Name in the specification | Rust |
|---|---|
| `Symmetric Key` | `SymmetricKey` |
| `AES` (all capitals: an acronym) | `Aes` |
| `Re-key` | `ReKey` |
| `SHA3-256` (two numbers in a row) | `Sha3_256` |
| `Polynomial Sharing GF (2^16)` | `PolynomialSharingGf2_16` |
| `MAC Generate` (mask bit) | `MAC_GENERATE` |

A name that cannot follow the rules (only `3DES`, which starts with a digit)
has an explicit entry in `OVERRIDES` in that file.

## Known gaps in the source documents

These are not corrected, because the specification is consistent with itself
on them; they are recorded for the encoding work:

- Some OASIS test vectors use names that the specification does not define:
  `ResultReason=NotAuthorized`, `CryptographicUsageMask=ContentCommitment`,
  `CryptographicAlgorithm=DES3` (the table says `3DES`).
- PKCS#11 function and return-code names used by the PKCS#11 operation are
  defined by the PKCS#11 standard, not by KMIP, and are not in these tables.
- The *Tag Enumeration* table of KMIP 3.0 names tag `0x420192`
  *Derivation Object Link*, while its §4.35.5 says *Derivation Base Object
  Link*. The table name is used.

## Rules

- Do not edit files under `generated/`. Change `spec/` or the generator.
- Do not edit the extracted CSV files by hand either: fix the document's
  mistake in `spec/corrections.csv`, with a reason.
