# Set Attribute (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

If the object does not have the attribute, it is added; if it has it, it
is replaced. It is the simplest way for an attribute with a single value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_set_attribute` |
| Request | `kmip_set_attribute_request` |
| Response | `kmip_set_attribute_response` |

<!-- /generated -->

## Basic example

Says whom to ask about a key, whether it had a *Contact Information* before
or not.

```c
kmip_item *contact = kmip_item_text(KMIP_TAG_CONTACT_INFORMATION, "the payments team");
kmip_set_attribute_request request = KMIP_SET_ATTRIBUTE_REQUEST_INIT;
request.unique_identifier.text = key;
request.new_attribute = contact;
kmip_set_attribute_response set = KMIP_SET_ATTRIBUTE_RESPONSE_INIT;
if (kmip_set_attribute(client, &request, &set, &error) == KMIP_STATUS_OK) {
    printf("%s is updated\n", set.unique_identifier.text);
}
kmip_response_free(&set);
kmip_item_free(contact);
```

## Advanced example

Makes a key expire in a year. On its *Deactivation Date* the server ends the
use of the key by itself, so a key nobody remembers does not stay in use for
ever.

```c
#include <time.h>

static kmip_status expire_in_a_year(kmip_client *client, const char *key, kmip_error **error)
{
    int64_t end = (int64_t)time(NULL) + INT64_C(365) * 24 * 60 * 60;
    kmip_item *date = kmip_item_date_time(KMIP_TAG_DEACTIVATION_DATE, end);
    kmip_set_attribute_request request = KMIP_SET_ATTRIBUTE_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.new_attribute = date;
    kmip_error *refused = NULL;
    kmip_set_attribute_response set = KMIP_SET_ATTRIBUTE_RESPONSE_INIT;
    kmip_status status = kmip_set_attribute(client, &request, &set, &refused);
    if (status == KMIP_STATUS_OK) {
        printf("%s can be used until %lld\n", key, (long long)end); /* Unix time */
    } else if (status == KMIP_STATUS_SERVER) {
        /* For example, a key that is already Deactivated. */
        const char *reason =
            kmip_value_name(KMIP_TAG_RESULT_REASON, kmip_error_result_reason(refused));
        fprintf(stderr, "no date for %s: %s\n", key, reason != NULL ? reason : "?");
    }
    kmip_response_free(&set);
    kmip_item_free(date);
    if (error != NULL) {
        *error = refused; /* the caller frees it */
    } else {
        kmip_error_free(refused);
    }
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to set the attribute of. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `const kmip_item *` | **Required.** *New Attribute*: the attribute and its new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
