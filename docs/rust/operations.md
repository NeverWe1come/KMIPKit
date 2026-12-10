# Every operation and its call

Part of the [Rust guide](../rust.md). One line per call of `Client`, with
the arguments it always needs; the comment names the KMIP operation and, in
parentheses, the KMIP versions that have it when they are not all three.
The asynchronous client (`kmipkit::aio::Client`) has the same methods.

Every line returns a `Call`: refine it with its methods and finish with
`.send()?`, which returns the response type named after the operation
(`CreateResponse` for *Create*) in `kmipkit::protocol::operations`. A field
of a request that no method covers is reached with
`.with(|request| request.field = ...)` ([requests](requests.md)). Every
shortcut and refinement is in [shortcuts](shortcuts.md); what each fills,
and how each is written in the other languages, in
[shortcuts.md](../shortcuts.md).

An operation the connection's KMIP version does not have is refused before
anything is sent ([versioning.md](../versioning.md)). An operation the
server does not have is refused by the server.

This page is complete by construction: `cargo xtask doc-examples --check`
compiles it and fails if a call of `Client` is missing from it.

In the fragments, `id`, `key`, `private_key`, `public_key` and
`certificate` are identifiers (`&Identifier`, `&str` or `String`), `data`
and `signature` are bytes, and `object` is a `ManagedObject`.

## Objects: create, store, fetch, retire

```rust
use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::DerivationParameters;
use kmipkit::spec::{CredentialType, CryptographicAlgorithm, DerivationMethod, ObjectType, SplitKeyMethod};

client.create(ObjectType::SymmetricKey);                          // Create
client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);    // Create, a symmetric key
client.create_aes_key(256);                                       // Create, an AES key
client.create_key_pair(CryptographicAlgorithm::Rsa, 2048);        // Create Key Pair
client.register(object.clone());                                  // Register
client.import(&id, object.clone());                               // Import
client.get(&id);                                                  // Get
client.export(&id);                                               // Export
client.locate();                                                  // Locate
client.check(&id);                                                // Check
client.activate(&id);                                             // Activate
client.revoke(&id, reason.clone());                               // Revoke; `reason` is a RevocationReason
client.deactivate(&id);                                           // Deactivate (3.0)
client.destroy(&id);                                              // Destroy
client.retire(&id, reason);                                       // Get Attributes, Revoke if Active, Destroy: not one operation
client.obliterate(&id);                                           // Obliterate (3.0)
client.archive(&id);                                              // Archive
client.recover(&id);                                              // Recover
client.obtain_lease(&id);                                         // Obtain Lease
client.get_usage_allocation(&id, 1000);                           // Get Usage Allocation
client.re_key(&key);                                              // Re-key
client.re_key_key_pair(&private_key);                             // Re-key Key Pair
client.derive_key(                                                // Derive Key
    ObjectType::SymmetricKey,
    &key,
    DerivationMethod::Hmac,
    DerivationParameters::default(),
);
client.create_split_key(5, 3, SplitKeyMethod::Xor);               // Create Split Key: 5 parts, any 3 rebuild it
client.join_split_key(ObjectType::SymmetricKey, [&id]);           // Join Split Key
client.certify(&public_key);                                      // Certify
client.re_certify(&certificate);                                  // Re-certify
client.validate();                                                // Validate
client.re_provision();                                            // Re-Provision
client.create_user();                                             // Create User (3.0)
client.create_group();                                            // Create Group (3.0)
client.create_credential(CredentialType::UsernameAndPassword, object);   // Create Credential (3.0)
```

Guides: [Keys, certificates and attributes](keys.md).

## Attributes

```rust
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::{AdjustmentType, Tag};

client.get_attributes(&id);                                             // Get Attributes
client.get_attribute_list(&id);                                         // Get Attribute List
client.add_attribute(&id, Attribute::Comment("first".into()));          // Add Attribute
client.set_attribute(&id, Attribute::Comment("only".into()));           // Set Attribute
client.modify_attribute(&id, Attribute::Comment("other".into()));       // Modify Attribute
client.delete_attribute(&id, Tag::Comment);                             // Delete Attribute
client.adjust_attribute(&id, Tag::RotateGeneration, AdjustmentType::Increment);   // Adjust Attribute
```

Guide: [Attributes](keys.md#attributes).

## Cryptography

```rust
use kmipkit::protocol::attributes::CryptographicParameters;

client.encrypt(&key, data.clone());                               // Encrypt
client.decrypt(&key, data.clone());                               // Decrypt
client.sign(&private_key, data.clone());                          // Sign
client.signature_verify(&public_key, data.clone(), signature.clone());   // Signature Verify
client.mac(&key, data.clone());                                   // MAC
client.mac_verify(&key, data.clone(), signature);                 // MAC Verify
client.hash(CryptographicParameters::default(), data.clone());    // Hash
client.rng_retrieve(32);                                          // RNG Retrieve
client.rng_seed(data.clone());                                    // RNG Seed
client.encapsulate(&public_key);                                  // Encapsulate (3.0)
client.decapsulate(&private_key, data);                           // Decapsulate (3.0)
```

Guide: [Cryptography on the server](cryptography.md).

## The server, sessions and asynchronous requests

```rust
use kmipkit::spec::{EndpointRole, InteropFunction, QueryFunction};

client.discover_versions();                                       // Discover Versions
client.query([QueryFunction::QueryOperations]);                   // Query
client.ping();                                                    // Ping (2.1, 3.0)
client.log("a message for the server's log");                     // Log
client.login();                                                   // Login
client.delegated_login(rights);                                   // Delegated Login; `rights` is a Rights
client.logout(ticket);                                            // Logout; `ticket` is a Ticket
client.set_defaults(None);                                        // Set Defaults (2.1, 3.0)
client.set_constraints(None);                                     // Set Constraints (2.1, 3.0)
client.get_constraints();                                         // Get Constraints (2.1, 3.0)
client.poll(correlation_value.clone());                           // Poll
client.cancel(correlation_value.clone());                         // Cancel
client.process(correlation_value);                                // Process (2.1, 3.0)
client.query_asynchronous_requests();                             // Query Asynchronous Requests (2.1, 3.0)
client.set_endpoint_role(EndpointRole::Server);                   // Set Endpoint Role
client.pkcs11(0);                                                 // PKCS#11; the number of the function in the profile
client.interop(InteropFunction::Begin, "TC-1");                   // Interop
```

Guides: [what the server supports](connecting.md#what-the-server-supports),
[asynchronous operations](batches.md#asynchronous-operations).
`Client::serve` sends *Set Endpoint Role* itself
([answering the server](server-requests.md#answering-on-the-clients-connection)).

## Not calls

| | How |
|---|---|
| Several requests in one message | `client.batch()` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `client.retire(id, reason)`: *Get Attributes*, *Revoke* if Active, *Destroy*, each in a message of its own ([the life of a key](keys.md#the-life-of-a-key)) |
| *Put* and *Notify*, which only a server sends | `kmipkit::s2c::Handler` ([answering the server](server-requests.md)) |
| A request built by hand, or an operation of a vendor | `client.send(&request)`, with any type that implements `protocol::operations::Operation` ([requests](requests.md#sending-any-request-send)) |
| A check or a preview without sending | `call.validate()`, `call.preview()` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
