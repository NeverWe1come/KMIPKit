# 0005. No hand-written protocol constants

**Status:** Accepted · 2026-12-07

## Context

Protocol numbers typed by hand (`0x420094`) are unreadable, easy to get wrong,
and impossible to trace back to the specification. The predecessor had more
than 2,000 of them.

## Decision

- Tags, enumeration values and mask bits exist only in generated code, produced
  from tables extracted from the specification (`docs/codegen.md`).
- All other code uses the generated enums by name (`Tag::UniqueIdentifier`).
- `cargo xtask check`, run in CI, fails on any hexadecimal literal in a KMIP tag
  range (`0x42xxxx`, `0x54xxxx`) outside a `generated` directory. Test data
  may show tags in wire form, so `tests.rs` files and comment lines are exempt
  (integration tests in `crates/kmipkit/tests/` are not scanned). Enumeration
  values and masks cannot be detected reliably by a tool, so reviewers enforce
  the rule for them.

## Consequences

- Every protocol number can be traced to a row in `spec/` and from there to the
  specification.
- Vendor extension tags are not written by hand either: those of the
  vendors in `vendors/` are generated from their tables
  ([decision 0012](0012-vendor-extensions.md)), and an application passes
  in any other at run time.
