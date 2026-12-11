# Modify Attribute (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The request has the new value and, if the attribute has several, the
current one, which says which of them is changed.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_modify_attribute` |
| Request | `kmip_modify_attribute_request` |
| Response | `kmip_modify_attribute_response` |

<!-- /generated -->

## Basic example

Changes an attribute that the object has, and that has a single value. Only
the new value is needed.

```c
kmip_item *contact = kmip_item_text(KMIP_TAG_CONTACT_INFORMATION, "the security team");
kmip_modify_attribute_request request = KMIP_MODIFY_ATTRIBUTE_REQUEST_INIT;
request.unique_identifier.text = key;
request.new_attribute = contact;
kmip_modify_attribute_response modified = KMIP_MODIFY_ATTRIBUTE_RESPONSE_INIT;
if (kmip_modify_attribute(client, &request, &modified, &error) == KMIP_STATUS_OK) {
    printf("%s is updated\n", modified.unique_identifier.text);
}
kmip_response_free(&modified);
kmip_item_free(contact);
```

## Advanced example

Renames a key. An object may have several names, so the request also has the
current one: that name changes and the others stay.

```c
static kmip_status rename_key(kmip_client *client, const char *key, const char *from,
                              const char *to, kmip_error **error)
{
    kmip_item *current = kmip_item_name(from);
    kmip_item *new_name = kmip_item_name(to);
    kmip_modify_attribute_request request = KMIP_MODIFY_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.current_attribute = current;
    request.new_attribute = new_name;
    kmip_modify_attribute_response modified = KMIP_MODIFY_ATTRIBUTE_RESPONSE_INIT;
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (current != NULL && new_name != NULL) {
        status = kmip_modify_attribute(client, &request, &modified, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("%s is now %s\n", from, to);
    }
    kmip_response_free(&modified);
    kmip_item_free(current);
    kmip_item_free(new_name);
    return status;
}
```

It is refused if no name of the key is `from`, or if another object already
has the name `to`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to modify. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `current_attribute` | `const kmip_item *` | *Current Attribute*: the value to replace, needed when the attribute has several. The item of one attribute. |
| `new_attribute` | `const kmip_item *` | **Required.** *New Attribute*: the new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object does not have the attribute**: use *Add Attribute* or *Set Attribute*.
- **It has several values and none was named**: give the current one.
- **The current value does not match**: it has to be written exactly as the server has it. Read it first.

## Related

[Set Attribute](set-attribute.md), [Add Attribute](add-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
