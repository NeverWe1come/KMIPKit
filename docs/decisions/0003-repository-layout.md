# 0003. Repository layout

**Status:** Accepted · 2026-12-07

## Context

The project will provide Rust, C, Java and Python interfaces. The layout should
be clear from the first commit and should not need reorganising when other
languages arrive.

## Decision

```
crates/kmipkit      the Rust library (one crate, split into modules)
crates/xtask        repository tooling (cargo xtask ...)
crates/kmipkit-ffi  (future) C ABI
bindings/           (future) java/, python/
spec/               tables extracted from the specification
docs/               developer documentation and these records
```

The library is **one crate** with layered modules, rather than several crates:
it is easier to navigate and avoids keeping crate versions in step.

## Consequences

- All Rust lives under `crates/`, all other languages under `bindings/`.
- `spec/` is language neutral, so generated constants are identical in every
  language.
