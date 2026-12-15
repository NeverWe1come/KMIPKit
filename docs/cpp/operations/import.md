# Import (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The other half of *Export*. The object is stored under the *Unique
Identifier* the request gives, and every attribute has the value given,
also those only a server sets in any other case (dates, state).

With *Replace Existing* an object with the same identifier is replaced;
without it, the server refuses if there is one.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.import_object` |
| Request | `ImportRequest` |
| Response | `ImportResponse` |

<!-- /generated -->

## Basic example

Import an exported object with its identifier and attributes (note the C++ keyword escape `import_object`):

```cpp
kmipkit::ImportRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.attributes = attrs;
req.object = managed_object;
auto res = client.import_object(req);
```

## Advanced example

Move an object from one server to another with `replace_existing = true` so re-imports are idempotent:

```cpp
auto exported = client.export_object(kmipkit::ExportRequest{
    .unique_identifier = kmipkit::Id::of(key),
});

kmipkit::ImportRequest imp{};
imp.unique_identifier = exported.unique_identifier;
imp.object_type = exported.object_type;
imp.replace_existing = true;
imp.attributes = exported.attributes;
imp.object = exported.object;
auto res = client.import_object(imp);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | **Required.** *Unique Identifier* the object must have. |
| `object_type` | `spec::ObjectType` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `replace_existing` | `std::optional<bool>` | *Replace Existing*: replace an object with the same identifier, if there is one, instead of failing. |
| `key_wrap_type` | `std::optional<spec::KeyWrapType>` | *Key Wrap Type*: if the key is wrapped, whether the server stores it as it is or unwraps it first. Values of `KeyWrapType`; 0 if absent. |
| `attributes` | `Attributes` | *Attributes* of the object: all of them, as exported. |
| `object` | `Item` | **Required.** The object. The item of the object (Symmetric Key, Certificate...). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object imported. |

## What can go wrong

- **The object already exists**: *Replace Existing* was not given, or the server does not allow it.
- **The state comes with it**: an object exported Active is Active here at once. One exported Destroyed has no key.
- **Not allowed to everybody**: an import can write any attribute, so servers often want a special permission.

## Related

[Export](export.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
