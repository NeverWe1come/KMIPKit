# OASIS KMIP test vectors

The XML test cases published with the OASIS KMIP *Profiles* and *Test Cases*
documents, copied unchanged. Each file is a `<KMIP>` element containing a
sequence of `<RequestMessage>` and `<ResponseMessage>` elements in the XML
encoding of KMIP Profiles §5.4.

| Folder | Source |
|---|---|
| `2.0/kmip-profiles-v2.0-os/test-cases/` | KMIP Profiles Version 2.0, OASIS Standard |
| `2.0/kmip-testcases-v2.0-cnd02/test-cases/` | KMIP Test Cases Version 2.0, Committee Note Draft 02 |
| `2.1/kmip-profiles-v2.1-os/test-cases/` | KMIP Profiles Version 2.1, OASIS Standard |
| `2.1/kmip-testcases-v2.1-cn01/test-cases/` | KMIP Test Cases Version 2.1, Committee Note 01 |
| `3.0/kmip-profiles-v3.0/test-cases/` | KMIP Profiles Version 3.0, Committee Specification Draft 02 |
| `3.0/kmip-testcases-v3.0-cnd01/test-cases/` | KMIP Test Cases Version 3.0, Committee Note Draft 01 |

The documents are published at <https://docs.oasis-open.org/kmip/>.
Copyright © OASIS Open. All Rights Reserved. Most files carry their own
copyright notice; the KMIP 3.0 drafts do not, and are covered by the same OASIS
copyright and IPR policy (<https://www.oasis-open.org/policies-guidelines/ipr/>).

Values that depend on the server (`$NOW`, `$UNIQUE_IDENTIFIER_0`, ...) are
placeholders; the tests replace them with fixed values. How the vectors are used,
and the list of known deviations, is in
[`docs/testing.md`](../../../docs/testing.md).
