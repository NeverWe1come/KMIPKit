# 0011. Secrets are erased from memory with `zeroize`

**Status:** Accepted · 2026-12-07

## Context

A KMIP client receives and sends key material, passwords and plaintext.
Rust frees memory without clearing it, and a hand-written loop of zeros
before the free can be removed by the optimizer. An audit of a key management
library looks for this first.

## Decision

- Depend on the `zeroize` crate, and erase on drop:
  - the fields that hold secrets, through a public wrapper type,
    `Secret<T>`, chosen **by tag** (the list is in
    [`docs/secrets.md`](../secrets.md));
  - every byte string, big integer and string of every `ttlv` tree;
  - the encoded request and response, and the TLS identity's key data.
- `Secret<T>` is ours rather than `zeroize::Zeroizing<T>` in the public API,
  to add two things: `Debug` never prints the value, and `==` is constant
  time. It is a thin wrapper around `Zeroizing`.
- The `Transport` trait still exchanges `Vec<u8>`; the client wraps what it
  receives. A transport written by someone else needs to know nothing.

## Rationale

- **By tag, not by direction.** *Data* is plaintext in an *Encrypt* request
  and ciphertext in its response. Deciding per operation and direction would
  be a table to maintain and get wrong; erasing a ciphertext costs nothing.
- **A wrapper type rather than `Drop` on the structures.** A structure with
  `Drop` cannot have its fields moved out (`response.data` would not
  compile), and a copy of a field would silently be an unprotected `Vec`.
  With `Secret`, the type says what is a secret and a clone is still one.
- **The whole tree.** The tree is where most copies are (every typed value is
  read from one), and it has no way to tell a key from a certificate. Erasing
  everything needs no list; the cost is one pass over memory about to be freed.
- **`zeroize`** is small, has no dependencies of its own in this
  configuration, needs no `unsafe` on our side (`unsafe_code` stays
  forbidden), and is what RustCrypto and rustls use.

## Consequences

- The secret fields changed type: `Vec<u8>` → `Secret<Vec<u8>>`,
  `String` → `Secret<String>`. Code that reads them is unchanged (they
  dereference); code that builds them adds `.into()`; code that moved the
  value out now borrows or copies.
- It is a reduction, not a guarantee. What is still not erased (OpenSSL's
  memory, the JSON and XML parsers, the application's own copies, swap) is
  listed in `docs/secrets.md` and must stay listed there.
- A new field with a secret tag must be declared `SecretByteString`. Nothing
  enforces it but review and that list.
