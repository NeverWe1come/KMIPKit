# Vendor extensions

KMIP lets a product add tags of its own (`0x540000` to `0x54FFFF`) and
values to the enumerations of the standard (from `0x80000000`). Two products
may give one number different meanings, so the library never takes a
vendor's number for anything until the program says whose it is. A program
that uses only what KMIP defines needs nothing of this page. How it is
designed, and how a vendor's tables are added, is the same in every
language: [vendors.md](../vendors.md).

## What the package has

`kmipkit.vendors` has a class per product the library has the tables of,
generated from them (`vendors/` in the repository): today one,
`Cosmian`, for Cosmian KMS (1 tag and 26 values in 7 enumerations, read
from its sources at version 5.30.0).

| | |
|---|---|
| `Cosmian.PRODUCT` | Its name, `"Cosmian KMS"`, as `Options.vendors` takes it. |
| `Cosmian.Tag` | The tags it adds: `Cosmian.Tag.CERTIFICATE_ATTRIBUTES`. |
| `Cosmian.BlockCipherMode`, `Cosmian.CryptographicAlgorithm`, ... | The values it adds to that enumeration of KMIP: `Cosmian.BlockCipherMode.GCM_SIV`. |

## Sending and reading

<!-- python-example: bindings/python/tests/guide.py#vendors -->
```python
from kmipkit import Naming, vendor_tag, vendor_value
from kmipkit.vendors import Cosmian

# A value Cosmian KMS adds to an enumeration of KMIP goes where the
# standard values go; a tag of its own makes an item like any other.
pair = operations.CreateKeyPairRequest(
    common_attributes=Attributes().add_enumeration(
        Tag.CRYPTOGRAPHIC_ALGORITHM, Cosmian.CryptographicAlgorithm.COVERCRYPT
    )
)
subject = Item.structure(
    Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
    Item.text(Tag.CERTIFICATE_SUBJECT_CN, "payments"),
)
with Client.over(Recorder(), Version.V2_1) as client:
    client.validate_request(pair)
    print(client.preview_request(pair).splitlines()[-1])  # a number: whose is it?
    client.add_vendor(Cosmian.PRODUCT)  # now the client knows
    print(client.preview_request(pair).splitlines()[-1])

# In JSON, a vendor's tag is hexadecimal unless its names are asked for.
print(subject.encode(Encoding.JSON).decode())
by_name = Naming(vendors=[Cosmian.PRODUCT], vendor_names=True)
print(subject.encode(Encoding.JSON, by_name).decode())
# The numbers from the names the vendor writes, for a name read at run time.
print(hex(vendor_tag("cosmian", "CertificateAttributes")))
print(hex(vendor_value("Cosmian KMS", Tag.BLOCK_CIPHER_MODE, "GCMSIV")))
```

<!-- python-output: guide#vendors -->
```text
        CryptographicAlgorithm: 0x88800004
        CryptographicAlgorithm: CoverCrypt
{"tag":"0x540001","value":[{"tag":"CertificateSubjectCN","type":"TextString","value":"payments"}]}
{"tag":"CertificateAttributes","value":[{"tag":"CertificateSubjectCN","type":"TextString","value":"payments"}]}
0x540001
0x80000002
```

- A vendor's value goes where the standard values go: it is an `int` like
  them. A vendor's tag makes an `Item` like any other, and goes in an
  `Attributes` list with `add_item`.
- A field of the request payload with a vendor's tag goes in
  `Call(extensions=[...])` ([requests](requests.md#more-than-the-fields-call)).
- What a response has with a vendor's tag is kept, as items: the fields of
  its payload in `response.extensions`, the attributes in its `Attributes`
  like any other. Read them with `child`, `find` and the getters of
  [`Item`](requests.md#items).
- `tag_name` and `value_name` name what the specification defines, so
  they give `None` for a vendor's numbers.

## Telling the client what the server is

`Options(vendors=[...])`, or `client.add_vendor(...)` on a client already
made, says which products the server is: a name (`"Cosmian KMS"`, or
`"cosmian"`, its first word) or a `Vendor(product, version)`. It never
changes what a request means. It is what:

- names the vendor's values in the client's traces and previews;
- reads the vendor's names in JSON and XML responses, which are converted
  before anyone can say whose a name is;
- with `extension_names=ExtensionNames.BY_NAME`, writes its items by name
  in JSON and XML (the default, `ExtensionNames.HEXADECIMAL`, is the
  standard form);
- with a `version`, refuses before sending what that version of the product
  does not have (`InvalidRequest`). Cosmian's rows are all marked verified
  at 5.30.0, which says nothing of older versions, so none is refused for
  being older.

`vendor_products()` lists the products the library has tables of, and
`vendor_product("cosmian")` gives the full name. `vendor_tag(product,
name)` and `vendor_value(product, tag, name)` turn the names a vendor
writes into numbers (0 if not known), and `Naming` does for `Item.decode`
and `Item.encode` what `Options` does for a connection.

## Limits

These are the library's, the same in every language
([vendors.md](../vendors.md#limits)): a vendor's field is kept in a response
payload and among attributes, not inside another structure of KMIP; a
request the server sends to the client ([answering the server](server-requests.md))
does not keep a vendor's fields; a vendor's operations have no method and
no request class.
