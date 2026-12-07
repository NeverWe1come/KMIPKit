# 0007. Synchronous first, I/O-free core

**Status:** Accepted · 2026-12-07

## Decision

The first releases provide a **synchronous** (blocking) API only. An
asynchronous API is planned for later releases.

To make that addition cheap, every layer below `transport` is pure: it turns
values into bytes and bytes into values, and never touches a socket. Only
`transport` and the `client` connection code perform I/O.

## Consequences

- No async runtime is a dependency, and no hidden background thread is used.
- An async client will add an async transport and reuse everything else.
