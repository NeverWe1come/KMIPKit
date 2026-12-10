# Every operation and its function

Part of the [C guide](../c-abi.md). KMIP 2.0, 2.1 and 3.0 have 66
operations between them, and the header has the same set of names for each.
For *Create Key Pair*:

| | Name |
|---|---|
| The request, and how it starts | `kmip_create_key_pair_request`, `KMIP_CREATE_KEY_PAIR_REQUEST_INIT` |
| The response | `kmip_create_key_pair_response` |
| Send it and wait | `kmip_create_key_pair(client, &request, &response, &error)` |
| Add it to a batch, and read its result | `kmip_batch_add_create_key_pair`, `kmip_batch_get_create_key_pair` ([batches](batches.md)) |
| Send it without waiting | `kmip_async_create_key_pair` ([the asynchronous pool](pools.md#without-waiting-the-asynchronous-pool)) |
| Its number, for `kmip_send` and the like | `KMIP_OPERATION_CREATE_KEY_PAIR` |

The name is the specification's in lower case, with `_` for a space or a
hyphen: *Re-key Key Pair* is `kmip_re_key_key_pair`. One is irregular:
*PKCS#11* is `kmip_pkcs11` (and `KMIP_PKCS11_REQUEST_INIT`), while its
number is `KMIP_OPERATION_PKCS_11`.

The fields of each request and response, with what each means, are in
[`kmipkit_operations.h`](../../crates/kmipkit-ffi/include/kmipkit_operations.h);
how each kind of field is written is in
[how KMIP looks in C](messages.md#the-fields).

An operation the connection's KMIP version does not have is refused before
anything is sent (`KMIP_STATUS_INVALID_REQUEST`;
[versioning.md](../versioning.md)). An operation the server does not have
is refused by the server (`KMIP_STATUS_SERVER`, with the *Result Reason*
*Operation Not Supported*).

Three operations have a function that fills their request as a shortcut of
the Rust client does: *Create* (`kmip_create_request_set_aes_key`,
`kmip_create_request_set_symmetric_key`), *Create Key Pair*
(`kmip_create_key_pair_request_set_algorithm`) and *Register*
(`kmip_register_request_set_object`). The other shortcuts of Rust are the
fields of the request ([shortcuts](shortcuts.md)).

This page is complete by construction: `cargo test -p kmipkit-ffi` fails
if a `kmip_<operation>` function of the header is missing from the guide.

## Objects: create, store, fetch, retire

| Operation | Function | KMIP |
|---|---|---|
| *Create* | `kmip_create` | all |
| *Create Key Pair* | `kmip_create_key_pair` | all |
| *Register* | `kmip_register` | all |
| *Import* | `kmip_import` | all |
| *Get* | `kmip_get` | all |
| *Export* | `kmip_export` | all |
| *Locate* | `kmip_locate` | all |
| *Check* | `kmip_check` | all |
| *Activate* | `kmip_activate` | all |
| *Revoke* | `kmip_revoke` | all |
| *Deactivate* | `kmip_deactivate` | 3.0 |
| *Destroy* | `kmip_destroy` | all |
| *Obliterate* | `kmip_obliterate` | 3.0 |
| *Archive* | `kmip_archive` | all |
| *Recover* | `kmip_recover` | all |
| *Re-key* | `kmip_re_key` | all |
| *Re-key Key Pair* | `kmip_re_key_key_pair` | all |
| *Derive Key* | `kmip_derive_key` | all |
| *Create Split Key* | `kmip_create_split_key` | all |
| *Join Split Key* | `kmip_join_split_key` | all |
| *Certify* | `kmip_certify` | all |
| *Re-certify* | `kmip_re_certify` | all |
| *Validate* | `kmip_validate` | all |
| *Obtain Lease* | `kmip_obtain_lease` | all |
| *Get Usage Allocation* | `kmip_get_usage_allocation` | all |

Guide: [keys, certificates and attributes](keys.md).

## Attributes

| Operation | Function | KMIP |
|---|---|---|
| *Get Attributes* | `kmip_get_attributes` | all |
| *Get Attribute List* | `kmip_get_attribute_list` | all |
| *Add Attribute* | `kmip_add_attribute` | all |
| *Set Attribute* | `kmip_set_attribute` | all |
| *Modify Attribute* | `kmip_modify_attribute` | all |
| *Adjust Attribute* | `kmip_adjust_attribute` | all |
| *Delete Attribute* | `kmip_delete_attribute` | all |

Guide: [attributes](keys.md#attributes).

## Cryptography

| Operation | Function | KMIP |
|---|---|---|
| *Encrypt* | `kmip_encrypt` | all |
| *Decrypt* | `kmip_decrypt` | all |
| *Sign* | `kmip_sign` | all |
| *Signature Verify* | `kmip_signature_verify` | all |
| *MAC* | `kmip_mac` | all |
| *MAC Verify* | `kmip_mac_verify` | all |
| *Hash* | `kmip_hash` | all |
| *RNG Retrieve* | `kmip_rng_retrieve` | all |
| *RNG Seed* | `kmip_rng_seed` | all |
| *Encapsulate* | `kmip_encapsulate` | 3.0 |
| *Decapsulate* | `kmip_decapsulate` | 3.0 |

Guide: [cryptography on the server](cryptography.md).

## The server, sessions and asynchronous requests

| Operation | Function | KMIP |
|---|---|---|
| *Discover Versions* | `kmip_discover_versions` | all |
| *Query* | `kmip_query` | all |
| *Ping* | `kmip_ping` | 2.1, 3.0 |
| *Log* | `kmip_log` | all |
| *Login* | `kmip_login` | all |
| *Delegated Login* | `kmip_delegated_login` | all |
| *Logout* | `kmip_logout` | all |
| *Create User* | `kmip_create_user` | 3.0 |
| *Create Group* | `kmip_create_group` | 3.0 |
| *Create Credential* | `kmip_create_credential` | 3.0 |
| *Set Defaults* | `kmip_set_defaults` | 2.1, 3.0 |
| *Set Constraints* | `kmip_set_constraints` | 2.1, 3.0 |
| *Get Constraints* | `kmip_get_constraints` | 2.1, 3.0 |
| *Re-Provision* | `kmip_re_provision` | all |
| *Poll* | `kmip_poll` | all |
| *Cancel* | `kmip_cancel` | all |
| *Process* | `kmip_process` | 2.1, 3.0 |
| *Query Asynchronous Requests* | `kmip_query_asynchronous_requests` | 2.1, 3.0 |
| *Set Endpoint Role* | `kmip_set_endpoint_role` | all |
| *PKCS#11* | `kmip_pkcs11` | all |
| *Interop* | `kmip_interop` | all |

Guides: [what the server supports](connecting.md#what-the-server-supports),
[asynchronous operations](batches.md#asynchronous-operations).
`kmip_client_serve` sends *Set Endpoint Role* itself
([answering the server](server-requests.md#answering-on-the-clients-connection)).

## What only a server sends

| Operation | Function | KMIP |
|---|---|---|
| *Put* | `kmip_put` | all |
| *Notify* | `kmip_notify` | all |

A client receives these two ([answering the server](server-requests.md)).
The functions exist because the structures do: the library's own tests use
them to play the server's part.

## Not operations

| | How |
|---|---|
| Several requests in one message | `kmip_batch_new` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `kmip_retire`: *Get Attributes*, *Revoke* if Active, *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#retiring-an-object-kmip_retire)) |
| A request with an *Asynchronous Indicator*, or with fields of a vendor | `kmip_send_with` and a `kmip_call` ([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)) |
| A check or a preview without sending | `kmip_request_validate`, `kmip_request_preview` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| The response as the server wrote it, unread | `kmip_send_raw`, or `kmip_async_send_raw` through an asynchronous pool ([diagnostics](diagnostics.md#the-payload-as-the-server-wrote-it)) |
| An operation of a vendor, which has no structure in the header | Not possible through this header: `kmip_send` takes only the operations above. What a vendor adds *to* a standard operation is sent with `kmip_call.extensions` ([vendors](vendors.md)). |
