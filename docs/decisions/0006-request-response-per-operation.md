# 0006. One Request and Response type per operation

**Status:** Accepted · 2026-12-07

## Decision

Each KMIP operation has its own file with an `XxxRequest` and an `XxxResponse`
type. Requests implement a common trait:

```rust,ignore
pub trait Operation {
    const OPERATION: spec::Operation;
    type Response;
    fn encode(&self, version: Version) -> Result<Ttlv, Error>;
    fn decode_response(ttlv: &Ttlv, version: Version) -> Result<Self::Response, Error>;
}
```

The fluent API in `client` is a thin layer that builds these request values.

## Rationale

- One file maps to one section of the specification, which makes review easy.
- Rust has no inheritance; a trait gives the shared behaviour, which is the
  idiomatic equivalent of the object-oriented design this mirrors.
- The same structure maps directly to Java (`CreateRequest implements
  Operation<CreateResponse>`) and Python classes in the future bindings.

## Consequences

- Each operation is written exactly once. The predecessor wrote each one three
  times (request enum, client shortcut, `_with_options` variant); that is not
  allowed here.
