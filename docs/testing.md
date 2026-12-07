# Testing

Tests must check KMIPKit against something **outside** KMIPKit: the
specification, the official test vectors, or a real server. A test that only
checks that the code agrees with itself is of little value.

## Levels

| Level | What it checks | Where |
|---|---|---|
| Unit tests | Small pieces of logic, edge cases, error paths. | `#[cfg(test)] mod tests` next to the code. |
| OASIS test vectors | Encoding of real KMIP messages from the official test cases. | `crates/kmipkit/tests/` with vectors in `tests/vectors/oasis/` (planned). |
| Transport tests | TLS and HTTPS against an OpenSSL server on localhost. | `crates/kmipkit/tests/` (planned). |
| Interoperability | Real servers (Cosmian KMS, Utimaco ESKM). | Opt-in, needs a configured server (planned). |

## OASIS test vectors

The KMIP Profiles and Test Cases documents ship with several hundred XML files,
each a sequence of request and response messages. They will be used to check:

1. **Round trip:** XML → TTLV → XML and XML → TTLV → JSON → TTLV give the same
   message.
2. **Typed model:** each message decodes into the typed `protocol` model and
   re-encodes to the same TTLV.

Some vectors use placeholders (values that depend on the server) or names that
contradict the specification. Expected differences are listed explicitly in a
manifest file with the reason; a vector is never skipped silently.

## Rules

- Never disable a test with `#[cfg(any())]` or by commenting it out. Use
  `#[ignore = "reason"]`, which stays visible in the test output.
- Test names describe the behaviour: `revoke_rejects_compromise_date_without_reason_in_2_1`.
- A bug fix comes with a test that fails without the fix.
