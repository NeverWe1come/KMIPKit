# Vendor extensions

KMIP lets a vendor add things of its own: tags in the range `540000`-`54FFFF`
and enumeration values from `80000000`. This library treats them as it treats
the standard, with one difference that everything else follows from: **two
vendors may use the same number for different things**, so a vendor's items
are never merged with the specification's or with another vendor's.

A program that uses only what KMIP defines needs nothing of this page: no
setting, no import. The page is for a program that uses what one product
adds. To use it, read [Sending](#sending), [Receiving](#receiving) and
[What is included](#what-is-included); the rest is how it is built and how
to add a vendor.

```
spec/              →  kmipkit::spec               the standard
vendors/cosmian/   →  kmipkit::vendors::cosmian   what Cosmian KMS adds
vendors/<other>/   →  kmipkit::vendors::<other>
```

The decision and its reasons are in
[decision 0012](decisions/0012-vendor-extensions.md).

A vendor's tables are not a **server profile** ([profiles.md](profiles.md)):
the tables say what a product adds to KMIP, a profile says how a connection
talks to that product (the forms it reads, what it sends that is not KMIP).
A profile may name its product's tables, and then a connection with the
profile is told the product as `.vendor(..)` would
(`profiles::cosmian_kms("5.30.0")` declares `vendors::cosmian` at 5.30.0).

## The rules

1. **The code says whose an item is by the type it names.**
   `vendors::cosmian::RecommendedCurve::CurveEd25519` and another vendor's
   value with the same number are different Rust types. Nothing global is
   configured, and the connection stays generic.
2. **Sending: the vendor's item goes where the standard one would.**
3. **Receiving: nothing is interpreted until the caller asks.** A response
   arrives with a tag `540001` and the library cannot know whose it is. It
   keeps the item as it came; the caller reads it with the vendor's trait.
4. **Every row has the version of the product it exists since.**

## Sending

```rust
use kmipkit::client::WithAttributes;
use kmipkit::vendors::cosmian;

// A value the vendor adds to an enumeration of KMIP:
client
    .create_key_pair(cosmian::CryptographicAlgorithm::Covercrypt, 256)
    .send()?;

client
    .certify(&public_key)
    // an attribute with a tag of the vendor
    .attribute(cosmian::Tag::CertificateAttributes.structure(fields))
    // a field of the request payload with a tag of the vendor
    .extension_field(item)
    .send()?;
```

- A vendor's enumeration value converts into the `Enumerated<..>` of the
  standard enumeration, so it is accepted wherever that one is (as a number,
  for the enumerations KMIP defines no values for, like *Opaque Data Type*).
- `Tag::item(value)` and `Tag::structure(fields)` build an item with a
  vendor's tag.
- `attribute` takes a vendor's item as it takes a KMIP attribute: an item
  is `Attribute::Other(item)`, sent as it is. It is the same method, with
  the same name, in every language (`attribute` in Java, Python and Go,
  `kmip_attributes_add_item` in C). `extension_field` adds a field of the
  request payload, not an attribute; it belongs to the call, not to the
  request structure: a request put in a `Batch` with `into_request()` does
  not carry it.

### A vendor's attribute by its vendor and name

KMIP has two ways for a vendor's attribute. One has a tag of the vendor
(`cosmian::Tag::CertificateAttributes`), and is named by that tag where an
*Attribute Reference* goes, as a standard attribute is. The other is a
*Vendor Attribute*: an *Attribute* structure that names itself by its
*Vendor Identification* and *Attribute Name*. Its *Attribute Reference* is
a structure with those two, `AttributeReference::Vendor`, which
`get_attributes(..).attribute(..)` and `delete_attribute` take as they take
a tag:

```rust
use kmipkit::protocol::attributes::{Attribute, VendorAttribute};
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::ttlv::Value;

let tier = VendorAttribute {
    vendor_identification: "example".into(),
    attribute_name: "tier".into(),
    attribute_value: Some(Value::TextString("gold".into())),
};
client.add_attribute(&key, Attribute::Vendor(tier)).send()?;

let reference = AttributeReference::Vendor {
    vendor_identification: "example".into(),
    attribute_name: "tier".into(),
};
let read = client.get_attributes(&key).attribute(reference.clone()).send()?;
client.delete_attribute(&key, reference).send()?;
```

Every binding takes both forms
([shortcuts](shortcuts.md#a-tag-or-an-attribute-reference)): the
reference is an item there, a structure of `AttributeReference` with a text
of `VendorIdentification` and one of `AttributeName`
([C](c/vendors.md#a-vendors-attribute-by-its-vendor-and-name), [Java](java/vendors.md#a-vendors-attribute-by-its-vendor-and-name),
[Python](python/vendors.md#a-vendors-attribute-by-its-vendor-and-name),
[Go](go/vendors.md#a-vendors-attribute-by-its-vendor-and-name)).

### Structures of a vendor, by name

A vendor's structure that programs need often has a type of its own, written
by hand next to the generated module (`crates/kmipkit/src/vendors/structures/`)
and reached through it. Cosmian KMS has one:
`cosmian::CertificateAttributes`, the subject and issuer of *Certify*, with
the 24 fields of KMIP 2.1 §4.6 by name. The server refuses the structure
unless every field is in it, the empty ones too; `to_ttlv()` writes them
all ([interop.md](interop.md#cosmian-kms-5300)).

```rust
use kmipkit::client::WithAttributes;
use kmipkit::vendors::cosmian;

let subject = cosmian::CertificateAttributes {
    subject_cn: "www.example.com".into(),
    subject_o: "Example".into(),
    subject_c: "ES".into(),
    ..Default::default()
};
// The structure converts into an attribute; `subject.to_ttlv()` is the
// same item.
client.certify(&public_key).attribute(subject).send()?;
```

The bindings have the same structure: C
`kmip_item_cosmian_certificate_attributes` ([vendors](c/vendors.md#cosmian-kms-the-subject-of-a-certificate)),
Java `io.github.kmipkit.vendors.CosmianCertificateAttributes`
([vendors](java/vendors.md)), Python `kmipkit.vendors.Cosmian.CertificateAttributes`
([vendors](python/vendors.md)) and Go `kmipkit.CosmianCertificateAttributes`
([vendors](go/vendors.md)).

## Receiving

Every response has an `extensions` field: the fields of its payload whose tag
is in the extension range, as they arrived, instead of the error an unexpected
field is. A field of KMIP that does not belong in the payload is still an
error. An attribute the library has no variant for is `Attribute::Other`, as
before.

```rust
use kmipkit::vendors::cosmian::{self, Extensions};

let response = client.get_attributes(&id).send()?;
// One method per tag of the vendor, on responses and on attribute lists:
let subject = response.attributes.cosmian_certificate_attributes()?;
// A vendor's value of a standard enumeration:
let curve = parameters.recommended_curve.and_then(cosmian::RecommendedCurve::read);
```

A method returns `None` if the item is not there and fails if it is there
with another type (which is what happens when the server is not that
vendor's). `ExtensionItems::extension_item(tag)` gives any item by tag, for
what no table has.

## The version of the product

A client may be told what it talks to. It is optional, and never changes what
a request means:

```rust
let client = Client::builder(host)
    .vendor(cosmian::version(5, 30, 0))   // or `&cosmian::VENDOR`: any version
    .connect()?;
```

With a version, a request that uses something of that vendor which the version
does not have fails with `Error::NotInProduct`, before anything is sent. "Does
not have" means: older than a row marked `introduced`, or newer than its
`until`. A row marked `verified` says nothing about older versions, so it
never fails for them. Items of other vendors, and numbers no table has, are
not judged.

## JSON and XML

The Profiles give no name to a vendor's item: it is written in hexadecimal
(`{"tag":"0x540001", ...}`, `"value":"0x80000001"`), which is what this
library writes by default. Some products write, and only read, their own
names.

- **Reading.** The text is converted before anyone can say whose a name is,
  so this is the one thing a connection must know: with `.vendor(..)`, the
  names of that vendor are read, after those of KMIP. Hexadecimal is always
  read.
- **Writing.** `.extension_names(ExtensionNames::ByName)` writes the items of
  the declared vendors by name; the default, `Hexadecimal`, is the standard
  form. A call or a batch may say it for its own message
  (`client.certify(..).extension_names(ExtensionNames::ByName)`), and the
  server's profile may say it for the connection.

A vendor's name that KMIP also uses stays with KMIP (the table leaves its
`wire_name` empty, and generation fails otherwise): Cosmian KMS calls its
`88800006` *X25519MLKEM768*, the name KMIP 3.0 gives to `0000005C`.

For a transport built by hand, `TlsTransport::with_naming` and
`HttpsTransport::with_naming` take a `codec::Naming` (which also says
which of the forms the Profiles allow KMIP's own items are written in:
[profiles.md](profiles.md#how-json-and-xml-are-written));
`Settings::naming` makes one from the settings of a client. The codec
functions are `json::encode_naming` / `decode_naming` and the same in `xml`.

## The tables

For whoever adds or changes a vendor. `vendors/<vendor>/` has three CSV files, described in
[`vendors/README.md`](../vendors/README.md). `cargo xtask codegen` generates
`crates/kmipkit/src/vendors/generated/<vendor>.rs` from them, and
`cargo xtask codegen --check` (run by CI) fails if it is out of date. The
generated module has:

| Item | What it is |
|---|---|
| `VENDOR` | The tables as data (`Vendor`). |
| `version(major, minor, patch)` | The product at a version (`Product`). |
| `Tag` | One variant per tag: `id()`, `entry()`, `item(value)`, `structure(fields)`. |
| One enum per extended enumeration | `value()`, `from_value()`, `read()`, `entry()`, and the conversion into the standard `Enumerated`. |
| `Extensions` | The trait with one reading method per tag, named `<vendor>_<tag>`. |

Generation fails, instead of guessing, if a row:

- has no `since`, or one that is not `major.minor.patch`; has `until` before
  `since`; has a `since_is` that is not `introduced` or `verified`;
- has a tag outside the extension range, or a value below `80000000`;
- names an enumeration no tag of KMIP holds;
- has a `wire_name` that KMIP uses for a tag or for a value of the same
  enumeration, or that is not a plain identifier;
- repeats a number, an identifier or a name of the same vendor.

### Adding a vendor

1. Make sure the tables may be published (see `vendors/README.md`).
2. Create `vendors/<vendor>/` with the three files. Fill `source` in every
   row, and mark as `verified` what you did not find the first version of.
3. Run `cargo xtask codegen` and `cargo test`.
4. Add what was exchanged with a real server to
   [interop.md](interop.md).

### A vendor of your own

An application can describe a vendor this library does not include, in its
own code, with the same types the generated modules use:

```rust
use kmipkit::vendors::{Life, ProductVersion, Since, TagEntry, Vendor};

static TAGS: [TagEntry; 1] = [TagEntry {
    value: 0x54_0010,
    name: "Tenant",
    wire_name: "Tenant",
    item_type: ItemType::TextString,
    life: Life { since: ProductVersion::new(2, 0, 0), since_is: Since::Introduced, until: None },
}];
static MINE: Vendor = Vendor { product: "My KMS", tags: &TAGS, values: &[] };

let client = Client::builder(host).vendor(&MINE).connect()?;
```

## What is included

| Vendor | Module | Tags | Enumeration values | Verified with |
|---|---|---|---|---|
| Cosmian KMS | `vendors::cosmian` | 1 | 26, in 7 enumerations | 5.30.0 (see [interop.md](interop.md)) |

Cosmian's rows are all `verified` in 5.30.0: they were read from its sources
at that tag and no older version was checked.

## Limits

- Vendor items are kept at two places: the fields of a response payload and
  the attributes. A vendor field inside another structure of KMIP (a *Key
  Block*, for example) is still an unexpected field.
- A request payload received by this library (server-to-client operations)
  does not keep vendor fields.
- Operations of a vendor (values `8XXXXXXX` of *Operation*) have no call;
  `Client::send` takes any type that implements `Operation`.
- The standard *Vendor Attribute* structure (`Attribute::Vendor`) and
  *Message Extension* are part of KMIP, not of this: they work without any
  table.
