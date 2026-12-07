# 0001. Rewrite from the specification

**Status:** Accepted · 2026-12-07

## Context

A previous implementation, KMIPKit (the predecessor of this repository), covers
most of KMIP but grew to about 480,000 lines of Rust and could not be audited
with confidence. A review found:

- generated code produced from an intermediate catalogue, not from the
  specification itself;
- files of 10,000+ lines and each operation implemented three times;
- around 13,000 lines of tests disabled at compile time;
- concrete protocol bugs (for example in Revoke and in default header fields).

## Decision

KMIPKit is written again, using the OASIS specification as the only normative
source. The predecessor is used as a checklist of features and edge cases, not
as code to copy. Any idea taken from it is re-checked against the
specification.

## Consequences

- Slower start, but every line in this repository has been reviewed against the
  specification.
- The predecessor's bug list becomes a set of regression tests to write here.
