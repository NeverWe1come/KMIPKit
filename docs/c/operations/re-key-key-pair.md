# Re-key Key Pair (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_re_key_key_pair` |
| Request | `kmip_re_key_key_pair_request` |
| Response | `kmip_re_key_key_pair_response` |

<!-- /generated -->

## Basic example

Replaces both keys of a pair. The request names the private key.

```c
kmip_re_key_key_pair_request request = KMIP_RE_KEY_KEY_PAIR_REQUEST_INIT;
request.private_key_unique_identifier.text = private_key;
kmip_re_key_key_pair_response pair = KMIP_RE_KEY_KEY_PAIR_RESPONSE_INIT;
if (kmip_re_key_key_pair(client, &request, &pair, &error) == KMIP_STATUS_OK) {
    printf("new private key %s\n", pair.private_key_unique_identifier.text);
    printf("new public key %s\n", pair.public_key_unique_identifier.text);
}
kmip_response_free(&pair);
```

## Advanced example

Moves an RSA pair to 4096 bits and asks for a certificate for the new public
key. The certificate of the old pair does not serve the new one, so the two
steps go together.

```c
static kmip_status move_to_4096(kmip_client *client, const char *private_key,
                                const char *common_name, kmip_error **error)
{
    kmip_attributes *longer = kmip_attributes_new(); /* only what changes */
    kmip_attributes_add_integer(longer, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 4096);
    kmip_re_key_key_pair_request request = KMIP_RE_KEY_KEY_PAIR_REQUEST_INIT;
    request.private_key_unique_identifier.text = private_key;
    request.common_attributes = longer;
    kmip_re_key_key_pair_response pair = KMIP_RE_KEY_KEY_PAIR_RESPONSE_INIT;
    kmip_status status = kmip_re_key_key_pair(client, &request, &pair, error);
    kmip_attributes_free(longer);

    kmip_attributes *subject = kmip_attributes_new();
    kmip_attributes_add_enumeration(subject, KMIP_TAG_CERTIFICATE_TYPE,
                                    KMIP_CERTIFICATE_TYPE_X_509);
    kmip_attributes_add_text(subject, KMIP_TAG_CERTIFICATE_SUBJECT_CN, common_name);
    kmip_certify_response certified = KMIP_CERTIFY_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        printf("new private key %s\n", pair.private_key_unique_identifier.text);
        kmip_certify_request certify = KMIP_CERTIFY_REQUEST_INIT;
        certify.unique_identifier = pair.public_key_unique_identifier;
        certify.attributes = subject;
        status = kmip_certify(client, &certify, &certified, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("new certificate %s\n", certified.unique_identifier.text);
    }
    kmip_response_free(&certified);
    kmip_response_free(&pair);
    kmip_attributes_free(subject);
    return status;
}
```

Keep the old public key and its certificate: they verify what the old
private key signed.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `kmip_id` | The identifier of the private key of the pair to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `const uint32_t *` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `common_attributes` | `const kmip_attributes *` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `const kmip_attributes *` | *Private Key Attributes*. |
| `public_key_attributes` | `const kmip_attributes *` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `kmip_u32_list` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `kmip_u32_list` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `kmip_u32_list` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `kmip_id` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `kmip_id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
