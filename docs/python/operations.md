# Every operation

The 66 operations of KMIP 2.0, 2.1 and 3.0, with what Python calls them.
Each is:

- a method of `Client`, which takes the fields of the request as keyword
  arguments plus `call=` ([`Call`](requests.md#more-than-the-fields-call)),
  and returns the response; the operations the Rust client has a
  shortcut for (the list is below) take the arguments of its call first,
  in its order, by position or by name, required as in Rust
  ([shortcuts](shortcuts.md)),
  and each is also a function of `kmipkit.operations` that returns the
  request without sending it (`operations.get_request(key)`);
- a coroutine of `AsyncPool` with the same name and arguments
  (`await pool.get(...)`);
- a method of `Batch` with the same name and arguments, which adds the
  request and returns its `Receipt` ([batches](batches.md));
- a request class and a response class in `kmipkit.operations`, whose
  docstrings say what each field is; `send(request)` sends one built
  beforehand ([requests](requests.md#requests-as-objects)).

The method is the name of the operation in snake case (`import_` has a `_`:
`import` is a keyword of Python).

The 22 operations that have a shortcut of the Rust client, and the
arguments their method takes first: `create(object_type)`,
`create_key_pair(algorithm, length)`, `register(object)`, `locate()`,
`get(unique_identifier)`, `get_attributes(unique_identifier)`,
`activate(unique_identifier)`, `revoke(unique_identifier,
revocation_reason)`, `destroy(unique_identifier)`,
`add_attribute(unique_identifier, new_attribute)`,
`set_attribute(unique_identifier, new_attribute)`,
`modify_attribute(unique_identifier, new_attribute)`,
`delete_attribute(unique_identifier, attribute_reference)`,
`re_key(unique_identifier)`, `re_key_key_pair(private_key_unique_identifier)`,
`certify(unique_identifier)`, `encrypt`, `decrypt`, `sign` and `mac`
`(unique_identifier, data)`, `signature_verify(unique_identifier, data,
signature_data)` and `mac_verify(unique_identifier, data, mac_data)`.
*Create* has two more methods, `create_symmetric_key(algorithm, length)`
and `create_aes_key(length)`. The three of *Create*, `create_key_pair`,
`register`, `re_key`, `certify` and `locate` take `name=` (as Rust's
`.name`), and *Create*, *Create Key Pair* and *Register* `usage=`
([what they fill](shortcuts.md#what-a-shortcut-fills)). Every other
operation is its method with the fields by name. Every field but those arguments is optional in Python and
defaults to "not given" (`None`, or `0` for an enumeration KMIP requires):
what KMIP requires is checked by the library before the
request is sent, in the version of the connection. A request for an
operation the version does not have is refused the same way: the KMIP
column says which versions have it, from the tables of the specification
in `spec/`.

What a server implements is another matter: most implement a part of
these. `client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])`
asks it, and the [verification battery](../../verifications/python/README.md)
tries them.

## Objects: making them

| Operation | Method | Request | Response | KMIP | Gives |
|---|---|---|---|---|---|
| *Create* | `create` | `CreateRequest` | `CreateResponse` | 2.0, 2.1, 3.0 | A symmetric key or secret data, made by the server. |
| *Create Key Pair* | `create_key_pair` | `CreateKeyPairRequest` | `CreateKeyPairResponse` | 2.0, 2.1, 3.0 | A private and a public key. |
| *Register* | `register` | `RegisterRequest` | `RegisterResponse` | 2.0, 2.1, 3.0 | An object the program brings: a key, a certificate, secret data. |
| *Re-key* | `re_key` | `ReKeyRequest` | `ReKeyResponse` | 2.0, 2.1, 3.0 | A new key replacing one, with the same attributes. |
| *Re-key Key Pair* | `re_key_key_pair` | `ReKeyKeyPairRequest` | `ReKeyKeyPairResponse` | 2.0, 2.1, 3.0 | The same for a key pair. |
| *Derive Key* | `derive_key` | `DeriveKeyRequest` | `DeriveKeyResponse` | 2.0, 2.1, 3.0 | A key derived from others. |
| *Certify* | `certify` | `CertifyRequest` | `CertifyResponse` | 2.0, 2.1, 3.0 | A certificate for a public key, or for a certificate request. |
| *Re-certify* | `re_certify` | `ReCertifyRequest` | `ReCertifyResponse` | 2.0, 2.1, 3.0 | A new certificate replacing one. |
| *Create Split Key* | `create_split_key` | `CreateSplitKeyRequest` | `CreateSplitKeyResponse` | 2.0, 2.1, 3.0 | A key split in parts. |
| *Join Split Key* | `join_split_key` | `JoinSplitKeyRequest` | `JoinSplitKeyResponse` | 2.0, 2.1, 3.0 | A key joined from its parts. |
| *Import* | `import_` | `ImportRequest` | `ImportResponse` | 2.0, 2.1, 3.0 | An object with all its attributes, as *Export* gives it. |

## Objects: finding and reading them

| Operation | Method | Request | Response | KMIP | Gives |
|---|---|---|---|---|---|
| *Locate* | `locate` | `LocateRequest` | `LocateResponse` | 2.0, 2.1, 3.0 | The identifiers of the objects that have the attributes given. |
| *Check* | `check` | `CheckRequest` | `CheckResponse` | 2.0, 2.1, 3.0 | Whether an object can be used as the request says. |
| *Get* | `get` | `GetRequest` | `GetResponse` | 2.0, 2.1, 3.0 | The object: a key in the clear or wrapped, a certificate. |
| *Export* | `export` | `ExportRequest` | `ExportResponse` | 2.0, 2.1, 3.0 | The object and all its attributes. |
| *Get Attributes* | `get_attributes` | `GetAttributesRequest` | `GetAttributesResponse` | 2.0, 2.1, 3.0 | Attributes of an object. |
| *Get Attribute List* | `get_attribute_list` | `GetAttributeListRequest` | `GetAttributeListResponse` | 2.0, 2.1, 3.0 | The names of the attributes an object has. |
| *Obtain Lease* | `obtain_lease` | `ObtainLeaseRequest` | `ObtainLeaseResponse` | 2.0, 2.1, 3.0 | How long the client may use an object without asking again. |
| *Get Usage Allocation* | `get_usage_allocation` | `GetUsageAllocationRequest` | `GetUsageAllocationResponse` | 2.0, 2.1, 3.0 | An amount of use of a key. |
| *Validate* | `validate` | `ValidateRequest` | `ValidateResponse` | 2.0, 2.1, 3.0 | Whether a chain of certificates is valid. |

## Objects: changing them

| Operation | Method | Request | Response | KMIP | Gives |
|---|---|---|---|---|---|
| *Add Attribute* | `add_attribute` | `AddAttributeRequest` | `AddAttributeResponse` | 2.0, 2.1, 3.0 | One more attribute. |
| *Set Attribute* | `set_attribute` | `SetAttributeRequest` | `SetAttributeResponse` | 2.0, 2.1, 3.0 | An attribute, added or replaced. |
| *Modify Attribute* | `modify_attribute` | `ModifyAttributeRequest` | `ModifyAttributeResponse` | 2.0, 2.1, 3.0 | An attribute's value changed. |
| *Adjust Attribute* | `adjust_attribute` | `AdjustAttributeRequest` | `AdjustAttributeResponse` | 2.0, 2.1, 3.0 | A number or date attribute moved by an amount. |
| *Delete Attribute* | `delete_attribute` | `DeleteAttributeRequest` | `DeleteAttributeResponse` | 2.0, 2.1, 3.0 | An attribute removed. |
| *Activate* | `activate` | `ActivateRequest` | `ActivateResponse` | 2.0, 2.1, 3.0 | The object usable from now. |
| *Deactivate* | `deactivate` | `DeactivateRequest` | `DeactivateResponse` | 3.0 | The object no longer usable, without saying it was compromised. |
| *Revoke* | `revoke` | `RevokeRequest` | `RevokeResponse` | 2.0, 2.1, 3.0 | The object no longer usable, with the reason. |
| *Destroy* | `destroy` | `DestroyRequest` | `DestroyResponse` | 2.0, 2.1, 3.0 | The object's value destroyed (its attributes may stay). |
| *Obliterate* | `obliterate` | `ObliterateRequest` | `ObliterateResponse` | 3.0 | The object and everything of it removed. |
| *Archive* | `archive` | `ArchiveRequest` | `ArchiveResponse` | 2.0, 2.1, 3.0 | The object moved out of the server's active storage. |
| *Recover* | `recover` | `RecoverRequest` | `RecoverResponse` | 2.0, 2.1, 3.0 | An archived object brought back. |

## Cryptography

| Operation | Method | Request | Response | KMIP | Gives |
|---|---|---|---|---|---|
| *Encrypt* | `encrypt` | `EncryptRequest` | `EncryptResponse` | 2.0, 2.1, 3.0 | Data encrypted with a key on the server. |
| *Decrypt* | `decrypt` | `DecryptRequest` | `DecryptResponse` | 2.0, 2.1, 3.0 | Data decrypted. |
| *Sign* | `sign` | `SignRequest` | `SignResponse` | 2.0, 2.1, 3.0 | A signature of data or of a digest. |
| *Signature Verify* | `signature_verify` | `SignatureVerifyRequest` | `SignatureVerifyResponse` | 2.0, 2.1, 3.0 | Whether a signature is valid. |
| *MAC* | `mac` | `MacRequest` | `MacResponse` | 2.0, 2.1, 3.0 | A MAC of data. |
| *MAC Verify* | `mac_verify` | `MacVerifyRequest` | `MacVerifyResponse` | 2.0, 2.1, 3.0 | Whether a MAC is valid. |
| *Hash* | `hash` | `HashRequest` | `HashResponse` | 2.0, 2.1, 3.0 | A digest of data. |
| *RNG Retrieve* | `rng_retrieve` | `RngRetrieveRequest` | `RngRetrieveResponse` | 2.0, 2.1, 3.0 | Random bytes from the server. |
| *RNG Seed* | `rng_seed` | `RngSeedRequest` | `RngSeedResponse` | 2.0, 2.1, 3.0 | Entropy given to the server. |
| *Encapsulate* | `encapsulate` | `EncapsulateRequest` | `EncapsulateResponse` | 3.0 | A shared secret and its encapsulation (KEM). |
| *Decapsulate* | `decapsulate` | `DecapsulateRequest` | `DecapsulateResponse` | 3.0 | The shared secret from an encapsulation. |

## The server and the session

| Operation | Method | Request | Response | KMIP | Gives |
|---|---|---|---|---|---|
| *Discover Versions* | `discover_versions` | `DiscoverVersionsRequest` | `DiscoverVersionsResponse` | 2.0, 2.1, 3.0 | The KMIP versions the server speaks. |
| *Query* | `query` | `QueryRequest` | `QueryResponse` | 2.0, 2.1, 3.0 | What the server supports: operations, objects, profiles... |
| *Ping* | `ping` | `PingRequest` | `PingResponse` | 2.1, 3.0 | Whether the server answers. |
| *Log* | `log` | `LogRequest` | `LogResponse` | 2.0, 2.1, 3.0 | A message for the server's log. |
| *Login* | `login` | `LoginRequest` | `LoginResponse` | 2.0, 2.1, 3.0 | A ticket for the requests that follow. |
| *Logout* | `logout` | `LogoutRequest` | `LogoutResponse` | 2.0, 2.1, 3.0 | The ticket given up. |
| *Delegated Login* | `delegated_login` | `DelegatedLoginRequest` | `DelegatedLoginResponse` | 2.0, 2.1, 3.0 | A ticket for another user. |
| *Set Defaults* | `set_defaults` | `SetDefaultsRequest` | `SetDefaultsResponse` | 2.1, 3.0 | The defaults of the server's attributes. |
| *Set Constraints* | `set_constraints` | `SetConstraintsRequest` | `SetConstraintsResponse` | 2.1, 3.0 | Constraints on the server's attributes. |
| *Get Constraints* | `get_constraints` | `GetConstraintsRequest` | `GetConstraintsResponse` | 2.1, 3.0 | Those constraints. |
| *Create Group* | `create_group` | `CreateGroupRequest` | `CreateGroupResponse` | 3.0 | A group of users. |
| *Create User* | `create_user` | `CreateUserRequest` | `CreateUserResponse` | 3.0 | A user. |
| *Create Credential* | `create_credential` | `CreateCredentialRequest` | `CreateCredentialResponse` | 3.0 | A credential for a user. |
| *Re-Provision* | `re_provision` | `ReProvisionRequest` | `ReProvisionResponse` | 2.0, 2.1, 3.0 | As the specification defines it. |
| *Interop* | `interop` | `InteropRequest` | `InteropResponse` | 2.0, 2.1, 3.0 | For interoperability tests between implementations. |
| *Process* | `process` | `ProcessRequest` | `ProcessResponse` | 2.1, 3.0 | As the specification defines it; few servers have it. |
| *PKCS#11* | `pkcs11` | `Pkcs11Request` | `Pkcs11Response` | 2.0, 2.1, 3.0 | A PKCS #11 call carried over KMIP. |

## Asynchronous operations

| Operation | Method | Request | Response | KMIP | Gives |
|---|---|---|---|---|---|
| *Poll* | `poll` | `PollRequest` | `PollResponse` | 2.0, 2.1, 3.0 | The answer to a request left pending. |
| *Cancel* | `cancel` | `CancelRequest` | `CancelResponse` | 2.0, 2.1, 3.0 | A pending request given up. |
| *Query Asynchronous Requests* | `query_asynchronous_requests` | `QueryAsynchronousRequestsRequest` | `QueryAsynchronousRequestsResponse` | 2.1, 3.0 | The requests left pending. |

## Sent by the server to the client

| Operation | Method | Request | Response | KMIP | Gives |
|---|---|---|---|---|---|
| *Put* | `put` | `PutRequest` | `PutResponse` | 2.0, 2.1, 3.0 | An object given to the client. |
| *Notify* | `notify` | `NotifyRequest` | `NotifyResponse` | 2.0, 2.1, 3.0 | Attributes of an object changed. |
| *Set Endpoint Role* | `set_endpoint_role` | `SetEndpointRoleRequest` | `SetEndpointRoleResponse` | 2.0, 2.1, 3.0 | The roles of client and server exchanged. |

## Not operations

| | How |
|---|---|
| Several requests in one message | `client.send_batch(batch)` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `client.retire(unique_identifier, reason.to_item())`: *Get Attributes*, *Revoke* if Active, *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#retiring-an-object)) |
| A request built beforehand, with a `Call` (asynchronous indicator, vendor fields, the settings of that request) | `client.send(request, call=...)` ([requests](requests.md#requests-as-objects)) |
| A response the library does not read into a class | `client.send_raw(request)`, `await pool.send_raw(request)` ([diagnostics](diagnostics.md#the-raw-message)) |
| A check or a preview without sending | `client.validate_request(request)`, `client.preview_request(request)` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| Answering what a server sends | `client.serve(handler)`, a listener ([answering the server](server-requests.md)) |
