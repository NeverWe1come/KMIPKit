# Obtain Lease (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

For a program that keeps a copy of a key: the answer says for how long
it may use it (*Lease Time*) and when the object last changed. When the
time is over, the copy is not used until another lease is obtained.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_obtain_lease` |
| Request | `kmip_obtain_lease_request` |
| Response | `kmip_obtain_lease_response` |

<!-- /generated -->

## Basic example

Asks for how long a copy of the key may be used, and when the key last
changed.

```c
kmip_obtain_lease_request request = KMIP_OBTAIN_LEASE_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_obtain_lease_response lease = KMIP_OBTAIN_LEASE_RESPONSE_INIT;
if (kmip_obtain_lease(client, &request, &lease, &error) == KMIP_STATUS_OK) {
    printf("%lu seconds (0: no limit)\n", (unsigned long)lease.lease_time);
    printf("last changed at %lld\n", (long long)lease.last_change_date); /* Unix time */
}
kmip_response_free(&lease);
```

## Advanced example

Keeps a copy of a key and uses it until the lease ends. Then it asks for
another lease, and reads the key again only if it changed. Use it in a
program that encrypts much data by itself.

```c
#include <time.h>

struct cached_key {
    const char *id;
    kmip_buffer bytes; /* from KMIP_BUFFER_INIT */
    int64_t changed;   /* the Last Change Date of the copy */
    time_t until;      /* when the lease ends; 0: no limit */
};

/* After KMIP_STATUS_OK, `cached->bytes` can be used now. */
static kmip_status refresh(kmip_client *client, struct cached_key *cached, kmip_error **error)
{
    if (cached->bytes.data != NULL && (cached->until == 0 || time(NULL) < cached->until)) {
        return KMIP_STATUS_OK; /* the lease still runs */
    }

    kmip_obtain_lease_request request = KMIP_OBTAIN_LEASE_REQUEST_INIT;
    request.unique_identifier.text = cached->id;
    kmip_obtain_lease_response lease = KMIP_OBTAIN_LEASE_RESPONSE_INIT;
    time_t asked = time(NULL);
    kmip_status status = kmip_obtain_lease(client, &request, &lease, error);
    if (status == KMIP_STATUS_OK &&
        (cached->bytes.data == NULL || lease.last_change_date != cached->changed)) {
        kmip_buffer_free(&cached->bytes); /* erases the old copy */
        cached->bytes = (kmip_buffer)KMIP_BUFFER_INIT;
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier.text = cached->id;
        kmip_get_response got = KMIP_GET_RESPONSE_INIT;
        status = kmip_get(client, &get, &got, error);
        if (status == KMIP_STATUS_OK) {
            status = kmip_object_key_bytes(got.object, kmip_client_version(client),
                                           &cached->bytes, error);
        }
        kmip_response_free(&got);
    }
    if (status == KMIP_STATUS_OK) {
        cached->changed = lease.last_change_date;
        cached->until = lease.lease_time == 0 ? 0 : asked + (time_t)lease.lease_time;
        if (cached->until != 0 && time(NULL) >= cached->until) {
            status = KMIP_STATUS_TIMEOUT; /* reading the key took longer than the lease */
        }
    }
    kmip_response_free(&lease);
    return status;
}
```

If it fails, do not use the copy: its lease has ended. Free it with
`kmip_buffer_free` when the program is done.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to lease. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |
| `lease_time` | `uint32_t` | *Lease Time*: how long the client may use the object, in seconds. |
| `last_change_date` | `int64_t` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
