# 0004. One type per concept, with version metadata

**Status:** Accepted · 2026-12-07

## Context

KMIP 2.0, 2.1 and 3.0 share most of their tags, values and operations. The
differences are: additions, tags reserved in 3.0, a few tags whose type changes
(*Name*, *Ephemeral*), message-level changes in 3.0, and fields that become
required.

Two models were considered:

1. **Per-version types** (`v2_0::Tag`, `v2_1::Tag`, `v3_0::Tag`, and likewise
   for every request and response).
2. **One type per concept** covering all versions, where each entry records the
   versions in which it exists.

## Decision

Option 2. There is one `Tag` enum, one `ObjectType` enum, one `CreateRequest`,
and so on. Every generated entry carries a `VersionSet`. Encode and decode
functions take the `Version` as an explicit argument. The precise rules for
where each kind of difference lives are in `docs/versioning.md`.

## Consequences

- About a third of the types that option 1 would need, and a bug is fixed in one
  place.
- The high-level API does not expose versions; the client negotiates one and
  reports a clear error when a feature needs another.
- Bindings get one class per concept instead of three parallel hierarchies.
- The cost is discipline: version logic must stay in the places defined by
  `docs/versioning.md`, which reviewers enforce.
