# 0038. The asynchronous pool can be changed, and takes a transport

**Status:** Accepted · 2026-12-15. Adds to
[0015](0015-async-is-a-second-client.md)

## Context

A synchronous client can be changed once connected (its credentials, vendors,
settings and trace), and can run over a transport of the program. So can the
asynchronous client of Rust. The other languages have no asynchronous client:
they have the asynchronous pool of the C ABI, which could do neither. A
program in C, Java, Python or Go that had to replace the ticket of a *Login*
had to make another pool.

The pool lends no clients in C, so there is nothing smaller to change than
the pool itself.

## Decision

1. **The pool is changed, not its connections.** `aio::Pool` has the methods
   of `aio::Client` that change it, with `&self`. They change what the pool
   says of its connections, and every client gets that when it is lent. There
   is one mechanism for open and new connections, and for what a borrower
   changed: it ends because the next one gets what the pool says.
2. **A request in flight keeps what it had.** A request that still waits for
   a connection gets the change. Nobody waits: a change returns at once, so
   it can be made from a completion function.
3. **The old trace function is free when the requests sent before the change
   have completed.** The C ABI does not tell the program when that is. A
   function called to release it was considered: it is one more thing for
   every binding to keep alive, and a binding already knows which of its
   requests have completed. Keeping the old function until the pool is freed
   is always right.
4. **A pool over a transport has one connection** and cannot open it again,
   as a client over a transport. A pool of several would need a function that
   opens transports, which nobody has asked for.
5. **In C, the answer of a transport is given with an object of its own**,
   `kmip_async_reply`, from any thread and exactly once. It does not depend
   on the pool, so an answer that comes after the call ended, or after the
   pool was freed, is ignored and is never a use after free.
6. **The bytes of a request live only during `exchange`.** If they lived until
   the answer, a call that ran out of time would have to keep them for a
   transport that may never answer.
7. **An exchange has a time limit by default**, the 120 seconds of every
   exchange. `kmip_async_pool_free` waits for the calls in flight, so without
   a limit an answer that never comes would block it for ever.

## Consequences

- The C ABI only grows: `KMIP_ABI_VERSION` is still 1.
- The synchronous `Pool` is as it was: it lends clients in every language, and
  what is changed on one ends with it.
- A call that says it has no limit (a negative `exchange_timeout_ms`) over a
  transport that never answers does block `kmip_async_pool_free`. That is
  what the program asked for.
- A reply that is never given is a leak of the program's.
