# Shortcuts: the short way to write the requests people write most

Every operation of KMIP can be sent from every language as a request with
its fields ([the request form](decisions/0006-request-response-per-operation.md)).
The Rust client also has a short way for each operation, a *call*:

```rust
use kmipkit::spec::CryptographicUsageMask;

let created = client
    .create_aes_key(256)                 // Create, Symmetric Key, AES, 256 bits
    .name("backups")                     // + Name
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?;
```

Each binding has the same shortcuts, written as its language writes such
things ([decision 0028](decisions/0028-shortcuts-in-every-binding.md)):

| Language | The same request | The whole list, with the Rust name of each |
|---|---|---|
| Java | `client.createAesKey(256).name("backups").usage(ENCRYPT \| DECRYPT).send()` | [java/shortcuts.md](java/shortcuts.md) |
| Python | `client.create_aes_key(256, name="backups", usage=ENCRYPT \| DECRYPT)` | [python/shortcuts.md](python/shortcuts.md) |
| Go | `client.CreateAESKey(ctx, 256, kmipkit.WithName("backups"), kmipkit.WithUsage(...))` | [go/shortcuts.md](go/shortcuts.md) |
| C | `kmip_create_request_set_aes_key(&create, attributes, 256, &error)`, then `kmip_attributes_add_name`, `kmip_attributes_add_usage` | [c/shortcuts.md](c/shortcuts.md) |

A shortcut builds the same request the request form builds: what it sends
is the same, and so is everything that can be done with a request (send it,
put it in a batch, send it without waiting, validate it, preview it). The
request form stays, for every field the shortcuts do not cover.

## What the shortcuts fill

These are the defaults: what a shortcut puts in the request that its
arguments do not say. They are the same in every language.

| Shortcut (Rust) | Operation | What it fills besides its arguments |
|---|---|---|
| `create(object_type)` | *Create* | nothing |
| `create_symmetric_key(algorithm, length)` | *Create* | *Object Type* *Symmetric Key*; the attributes *Cryptographic Algorithm* and *Cryptographic Length*, first in the list |
| `create_aes_key(length)` | *Create* | as `create_symmetric_key`, with the algorithm *AES* |
| `create_key_pair(algorithm, length)` | *Create Key Pair* | *Cryptographic Algorithm* and *Cryptographic Length* in the *Common Attributes* (both keys) |
| `register(object)` | *Register* | *Object Type*, read from the object (a *Symmetric Key* object is of type *Symmetric Key*) |
| `.name(text)` | the calls that take attributes | the attribute *Name*, of type *Uninterpreted Text String*; for a key pair, in the common attributes. A *Name* added to a list of attributes without its type (type 0 in C, Go, Java and Python) is the same |
| `.usage(mask)` | *Create*, *Register* | the attribute *Cryptographic Usage Mask* |
| `.usage(private, public)` | *Create Key Pair* | a *Cryptographic Usage Mask* in the *Private Key Attributes* and one in the *Public Key Attributes* |
| `.attribute(tag)` | *Get Attributes* | an *Attribute Reference* to the attribute of that tag; an *Attribute Reference* given instead of the tag is sent as it is ([a tag or an Attribute Reference](#a-tag-or-an-attribute-reference)) |
| `delete_attribute(id, tag)` | *Delete Attribute* | the same, for the attribute to delete |
| `.first_part()`, `.last_part()` | the cryptographic operations | *Init Indicator* true, *Final Indicator* true |

Every other shortcut copies its arguments into the fields of the same
meaning (`encrypt(id, data)` is the *Unique Identifier* and the *Data* of
*Encrypt*; `.iv(bytes)` is its *IV/Counter/Nonce*).

## Every shortcut of the Rust client

The Rust client has a call for each of the 64 operations a client sends.
The bindings have the 24 starts below, the ones programs write most
(marked "all"); for the other operations, and for any field a shortcut does
not cover, they use the request form, which has everything. Rust's calls
for those other operations are in the rustdoc of `kmipkit::Client` and in
[rust/operations.md](rust/operations.md).

### The starts

| Rust | Builds | Bindings |
|---|---|---|
| `create(object_type)` | *Create* of that object type | all |
| `create_symmetric_key(algorithm, length)` | *Create*: see the defaults above | all |
| `create_aes_key(length)` | *Create*: see the defaults above | all |
| `create_key_pair(algorithm, length)` | *Create Key Pair*: see the defaults above | all |
| `register(object)` | *Register* of the object, its type read from it | all |
| `locate()` | *Locate*, with no condition yet | all |
| `get(id)` | *Get* | all |
| `get_attributes(id)` | *Get Attributes*: all of them, or those asked with `.attribute(tag)` (a tag or an *Attribute Reference*) | all |
| `activate(id)` | *Activate* | all |
| `revoke(id, reason)` | *Revoke*, with a *Revocation Reason* | all |
| `destroy(id)` | *Destroy* | all |
| `add_attribute(id, attribute)` | *Add Attribute* | all |
| `set_attribute(id, attribute)` | *Set Attribute* | all |
| `modify_attribute(id, attribute)` | *Modify Attribute* | all |
| `delete_attribute(id, tag)` | *Delete Attribute* of an attribute, by its tag or its *Attribute Reference* | all |
| `re_key(id)` | *Re-key* | all |
| `re_key_key_pair(private_key_id)` | *Re-key Key Pair* | all |
| `certify(id)` | *Certify* of a public key | all |
| `encrypt(id, data)` | *Encrypt* | all |
| `decrypt(id, data)` | *Decrypt* | all |
| `sign(id, data)` | *Sign* | all |
| `signature_verify(id, data, signature)` | *Signature Verify* | all |
| `mac(id, data)` | *MAC* | all |
| `mac_verify(id, data, mac)` | *MAC Verify* | all |
| `import(id, object)`, `export(id)`, `check(id)`, `archive(id)`, `recover(id)`, `obtain_lease(id)`, `get_usage_allocation(id, count)`, `deactivate(id)`, `obliterate(id)`, `re_certify(id)`, `derive_key(...)`, `create_split_key(...)`, `join_split_key(...)`, `validate()`, `re_provision()`, `create_user()`, `create_group()`, `create_credential(...)` | the operation of the same name | Rust only: the request form |
| `get_attribute_list(id)`, `adjust_attribute(id, tag, adjustment)` | the operation of the same name | Rust only: the request form |
| `hash(parameters, data)`, `rng_retrieve(length)`, `rng_seed(seed)`, `encapsulate(id)`, `decapsulate(id, data)` | the operation of the same name | Rust only: the request form |
| `discover_versions()`, `query(functions)`, `ping()`, `log(text)`, `login()`, `delegated_login(rights)`, `logout(ticket)`, `set_defaults(...)`, `set_constraints(...)`, `get_constraints()`, `set_endpoint_role(role)`, `pkcs11(function)`, `interop(function, id)`, `poll(value)`, `cancel(value)`, `process(value)`, `query_asynchronous_requests()` | the operation of the same name | Rust only: the request form |

### What refines a call

| Rust | On | Fills | Bindings |
|---|---|---|---|
| `.name(text)` | `create*`, `create_key_pair`, `register`, `locate`, `re_key`, `certify` | *Name* | all |
| `.attribute(attribute)` | the same | one more attribute | all |
| `.usage(mask)` | `create*`, `register` | *Cryptographic Usage Mask* | all |
| `.usage(private, public)` | `create_key_pair` | a usage mask for each key | all |
| `.private_key_attribute(a)`, `.public_key_attribute(a)` | `create_key_pair` | an attribute for one key | all |
| `.maximum_items(n)`, `.offset_items(n)` | `locate` | *Maximum Items*, *Offset Items* | all |
| `.key_format(format)`, `.key_wrap_type(type)`, `.key_compression(type)`, `.wrapped_with(specification)` | `get` | *Key Format Type*, *Key Wrap Type*, *Key Compression Type*, *Key Wrapping Specification* | all |
| `.attribute(tag)` | `get_attributes` | one more *Attribute Reference* | all |
| `.compromised_at(seconds)` | `revoke` | *Compromise Occurrence Date* | all |
| `.replacing(current)` | `modify_attribute` | *Current Attribute* | all |
| `.parameters(parameters)` | the six cryptographic starts | *Cryptographic Parameters* | all |
| `.iv(bytes)` | `encrypt`, `decrypt` | *IV/Counter/Nonce* | all |
| `.additional_data(bytes)` | `encrypt`, `decrypt` | *Authenticated Encryption Additional Data* | all |
| `.tag(bytes)` | `decrypt` | *Authenticated Encryption Tag* | all |
| `.first_part()`, `.next_part(value)`, `.last_part()` | the six cryptographic starts | *Init Indicator*, *Correlation Value*, *Final Indicator* | all |
| `.asynchronous(indicator)`, `.extension_field(item)`, a setting of the call (`.mask_names(...)`...) | every call | what the message says besides the request ([profiles.md](profiles.md)) | all, as each binding gives what a request is sent with |
| `.validate()`, `.preview()`, `.request()`, `.into_request()`, `.with(change)`, `.send()` | every call | nothing: they check, show, give or send the request | all, as each binding validates, previews and sends a request |
| one method per attribute (`.extractable(false)`, `.contact_information(...)`; the trait `WithAttributes`) | the calls that take attributes | that attribute | Rust only: the bindings add attributes with `Attributes` by tag, or `.attribute(item)` |
| `.key_format`... on `export`, `.replace_existing()` on `import`, `.usage(mask)` on `check` and `derive_key`, `.of(id)` on `create_split_key`, `.by(amount)` on `adjust_attribute`, `.lease_time(...)` and `.request_count(n)` on the logins, `.input(...)` and `.correlation_value(...)` on `pkcs11` | the calls that are Rust only | their field | Rust only |

A batch takes requests: in Rust `call.into_request()`, in each binding the
request its shortcut builds (each guide shows how).

### A batch in every language

A batch is the same thing everywhere: requests added one by one, each
giving a receipt; one message; each result asked for with its receipt.
Rust and Java start it from the client, which it then belongs to; Python
and Go make it on its own and give it to whatever sends it (a client, a
pool, an asynchronous pool), since it holds only requests; C starts it from
the client, as Rust does.

| Language | Start | Add | Send | A result |
|---|---|---|---|---|
| Rust | `client.batch()` | `batch.add(&call.into_request())?` | `batch.send()?` | `results.get(&receipt)?` |
| Java | `client.batch()` | `batch.add(call.request())` | `batch.send()` | `results.get(receipt)` |
| Python | `Batch()` | `batch.create_aes_key(...)`, one method per operation | `client.send_batch(batch)` | `results.get(receipt)` |
| Go | `kmipkit.NewBatch()` | `batch.Add(kmipkit.New...Request(...), &response)` | `client.SendBatch(ctx, batch)` | `results.Err(receipt)`, the response already filled |
| C | `kmip_batch_new(client)` | `kmip_batch_add_<operation>(batch, &request, &receipt, &error)` | `kmip_batch_send(batch, &results, &error)` | `kmip_batch_get_<operation>(results, receipt, &response, &error)` |

Each guide's batches page has the whole of it:
[Rust](rust/batches.md), [Java](java/batches.md),
[Python](python/batches.md), [Go](go/batches.md), [C](c/batches.md).

## Retiring an object

Taking an object out of use takes one or two operations, depending on its
state: KMIP destroys a Pre-Active, Deactivated or Compromised object but
not an Active one, which is revoked first (KMIP 2.1 §6.1.15); and a server
may refuse to revoke an object that is not Active (Cosmian KMS 5.30.0
refuses it for a Pre-Active one). So every language has *retire*, a
convenience of this library over standard operations, not an operation of
KMIP. It sends, each in a message of its own:

1. *Get Attributes* of the object's *State*, unless the program gives the
   state it knows. Only the state is read: an attribute of the answer the
   library cannot read is set aside, whatever the options say;
2. *Revoke*, with the reason given, only if the state is *Active*;
3. *Destroy*, whose response it returns.

An object whose state the server does not give is destroyed without
revoking it. The first request that fails ends the call with its error,
and what was done stays done.

| Language | Retire | The state already known |
|---|---|---|
| Rust | `client.retire(id, reason).send()?` | `.state(State::Active)` |
| Java | `client.retire(id, reason).send()` | `.state(State.ACTIVE)` |
| Python | `client.retire(id, reason)` | `state=State.ACTIVE` |
| Go | `client.Retire(ctx, kmipkit.TextID(id), reason.Item())` | `kmipkit.WithState(kmipkit.StateActive)` |
| C | `kmip_retire(client, id, reason, 0, &destroyed, &error)` | `KMIP_STATE_ACTIVE` instead of 0 |

The reason is a *Revocation Reason*: `RevocationReason::new(code)` in
Rust, and the same structure in each binding.

### Where retire is

Retire is wherever the shortcuts send something: on every client, on a
client a pool lends, and on every asynchronous pool, where it returns as
the other shortcuts return there (a future, a coroutine, a callback). The
asynchronous pool sends its requests one after the other on one of its
connections, without blocking the caller.

| Language | A client (and one a pool lends) | A synchronous pool itself | An asynchronous pool |
|---|---|---|---|
| Rust | `client.retire(..)` | `pool.get()?.retire(..)`: a pool lends clients and has no calls of its own | `pool.get().await?.retire(..).send().await` (`aio::Pool` lends `aio::Client`s) |
| Java | `client.retire(..)`, `RetireCall<DestroyResponse>` | `pool.get().retire(..)`: as in Rust | `pool.retire(..).send()`, `RetireCall<CompletableFuture<DestroyResponse>>` |
| Python | `client.retire(..)` | `pool.get().retire(..)`: as in Rust | `await pool.retire(..)` |
| Go | `client.Retire(..)` | `pool.Retire(..)`: a Go pool has the methods of a client | `pool.Retire(..)`, which waits for the answer as the pool's other methods do |
| C | `kmip_retire` | `kmip_pool_get`, then `kmip_retire`: as in Rust | `kmip_async_retire`, whose completion receives a `kmip_destroy_response` |

**Not in a batch.** A batch is one message whose requests the server
carries out in one go, and retire is up to three messages, the second and
third depending on the answer to the first. So it has no request of its
own: Python's `Batch`, which has a method for each shortcut, has no
`retire`, and no `retire` gives anything to `batch.add` in any language.
In a batch, write what retire would send, *Revoke* and then *Destroy*
(of an object you know to be Active), with the requests of their
shortcuts.

### A tag or an Attribute Reference

Rust's `delete_attribute(id, ...)` and `.attribute(...)` of
`get_attributes` take an `impl Into<AttributeReference>`, and every binding
takes the same two forms:

- **a tag**: the *Attribute Reference* to the attribute of that tag, a
  standard one (*State*) or one with a tag of a vendor;
- **an *Attribute Reference* item**, sent as it is: what names a vendor's
  attribute by its *Vendor Identification* and *Attribute Name*, a
  structure (Rust's `AttributeReference::Vendor`).

| Language | A tag | An *Attribute Reference* item |
|---|---|---|
| Java | `deleteAttribute(id, Tag.STATE)`, `.attribute(Tag.STATE)`: an `int` | `deleteAttribute(id, item)`, `.attribute(item)`: an `Item` |
| Python | `delete_attribute(id, Tag.STATE)`, `attribute_references=[Tag.STATE]`: an `int` | `delete_attribute(id, item)`, `attribute_references=[item]`: an `Item` |
| Go | `NewDeleteAttributeRequest(id, kmipkit.TagState)`, `WithAttributeReference(kmipkit.TagState)`: a `Tag` | the same with an `*Item`; both take a `kmipkit.AttributeReference` |
| C | `kmip_item_attribute_reference(KMIP_TAG_STATE)` | any item, built with `kmip_item_structure` |

[vendors.md](vendors.md#a-vendors-attribute-by-its-vendor-and-name) has
the structure; each binding's vendors page shows it in its language.

## Where the shortcuts are tested

Each binding checks that the request every shortcut builds is the one the
request form builds: `ShortcutsTest` in Java, `tests/test_shortcuts.py` in
Python, `shortcuts_test.go` in Go, and the C tests of `crates/kmipkit-ffi`
(`tests/c/abi.c`). Then it sends them to the test server of the
repository, which carries out *Create*, *Register*, *Get*, *Get
Attributes*, *Locate*, *Activate*, *Revoke*, *Destroy*, *Add*, *Set*,
*Modify* and *Delete Attribute*, *Encrypt* and *Decrypt*
([testing](testing.md#the-fake-server)), and not the other eight
(*Create Key Pair*, *Re-key*, *Re-key Key Pair*, *Certify*, *Sign*,
*Signature Verify*, *MAC*, *MAC Verify*):

| Binding | Round trips with the test server | The other eight |
|---|---|---|
| Java | every shortcut of an operation it carries out | sent, and refused as not supported: the message went through |
| Go | the same | the same |
| Python | the same | *Create Key Pair*, *Sign*, *Signature Verify*, *MAC* and *MAC Verify* make their round trips with a server in memory; *Re-key*, *Re-key Key Pair* and *Certify* are compared with the request form only |
| C | the same, but for *Set* and *Modify Attribute*, which are compared with the request form only | compared with the request form only |

A shortcut is the same in every binding: it takes the arguments the Rust
call takes, all of them required, and fills the same defaults. Where a
language adds something, it is a convenience over the same request (an
identifier as a `String` or an `Id` in Java; `object_type=` for an
object the library does not know, in Python); each binding's page says so.
