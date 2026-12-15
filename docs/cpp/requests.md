# Requests, responses, attributes and items

Part of the [C++ guide](../cpp.md).

## Request and response structs

Every KMIP operation has a generated `<Operation>Request` and
`<Operation>Response` struct in `kmipkit/generated/operations.hpp` (included by
`<kmipkit/kmipkit.hpp>`). Every struct supports C++20 designated initializers
and exposes `static constexpr spec::Operation operation` plus `wipe() noexcept`.

```cpp
kmipkit::CreateRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256)
    .usage(
        kmipkit::spec::CryptographicUsageMask::Encrypt
            | kmipkit::spec::CryptographicUsageMask::Decrypt)
    .name("app-key");

auto res = client.create(req);
std::cout << res.unique_identifier.text << '\n';
```

Every response also carries a `ResponseInfo info` field containing:

- `raw_ttlv`, `raw_json`, `raw_xml` — raw response payload bytes when available.
- `extensions` — any vendor extension items returned by the server.
- `unread_attributes` — attributes preserved when `unreadable_attributes = UnreadableAttributes::Keep`.

## Identifiers (`Id`)

KMIP identifies objects by text string, by placeholder (inside a batch), by
batch item index (KMIP 3.0), or by name/reference:

```cpp
auto by_text = kmipkit::Id::of("key-1234");
auto placeholder = kmipkit::Id::placeholder();
auto by_index = kmipkit::Id::at_index(0);
```

Shortcut methods on `Client` and `AsyncPool` have overloads accepting both
`std::string_view` and `kmipkit::Id`.

## Attributes

`kmipkit::Attributes` is a fluent builder around KMIP attribute `Item`s:

```cpp
auto attrs = kmipkit::Attributes{}
    .name("signing-key")
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::ECDSA)
    .cryptographic_domain_parameters(kmipkit::spec::RecommendedCurve::P256)
    .usage(
        kmipkit::spec::CryptographicUsageMask::Sign
            | kmipkit::spec::CryptographicUsageMask::Verify)
    .extractable(false);
```

Typed fluent builders (`name`, `cryptographic_algorithm`, `cryptographic_length`,
`usage`, `object_type`, `state`, `extractable`, `sensitive`, `link`, `custom`)
and low-level TTLV helpers (`add_integer`, `add_long_integer`,
`add_enumeration`, `add_mask`, `add_boolean`, `add_text`, `add_bytes`,
`add_date_time`, `add_interval`, `add_item`) cover every KMIP attribute.
Inspect attributes returned by *Get Attributes* via `attrs.items()`,
`attrs.get(tag)`, `attrs.state()`, `attrs.name()`, and `attrs.usage()`.

## Items: any structure of KMIP

Structures that KMIP allows to vary in shape (managed objects, cryptographic
parameters, revocation reasons, vendor extensions) are represented as
`kmipkit::Item`, a recursive value tree matching TTLV:

```cpp
auto item = kmipkit::Item::structure(
    kmipkit::spec::Tag::CryptographicParameters,
    {
        kmipkit::Item::enumeration(
            kmipkit::spec::Tag::BlockCipherMode,
            static_cast<std::uint32_t>(kmipkit::spec::BlockCipherMode::GCM)),
        kmipkit::Item::integer(kmipkit::spec::Tag::TagLength, 16),
    });
```

Use `kmipkit::Structures` helpers for common KMIP objects (`key_block`,
`symmetric_key`, `public_key`, `private_key`, `certificate`, `secret_data`,
`opaque_object`, `revocation_reason`, `link`, `name`, `attribute_reference`,
`unique_identifier`, `username_password_credential`,
`key_wrapping_specification`) and `kmipkit::CryptographicParameters` for
cipher/hash/padding parameters.

## More than the fields: a call

To attach per-call overrides (asynchronous indicator, custom vendor extension
items, server-compatibility settings, or an exchange timeout), pass
`kmipkit::CallOptions` to `client.send(req, call_opts)` or
`client.send_raw(req, call_opts)`:

```cpp
kmipkit::CallOptions call{};
call.asynchronous = true;
call.extensions.push_back(
    kmipkit::vendors::cosmian::CertificateAttributes{.subject_cn = "app.example"}.to_item());

auto res = client.send(req, call);
```

## Payloads the library does not read

`client.send_raw(req)` and `client.send_raw(req, call)` execute any operation
and return the raw response payload as a `kmipkit::Item` without parsing it
into a typed response struct. The same method exists on `AsyncPool`.
