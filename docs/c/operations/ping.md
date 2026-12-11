# Ping (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `kmip_ping` |
| Request | `kmip_ping_request` |
| Response | `kmip_ping_response` |

<!-- /generated -->

## Basic example

Asks whether the server answers. There is nothing to read in the answer.

```c
kmip_ping_request request = KMIP_PING_REQUEST_INIT;
kmip_ping_response pong = KMIP_PING_RESPONSE_INIT;
if (kmip_ping(client, &request, &pong, &error) == KMIP_STATUS_OK) {
    printf("the server answers\n");
}
kmip_response_free(&pong);
```

## Advanced example

A check for a monitor, which must not wait long. It opens its own connection
with short waits, because in C the waits belong to the connection and not to
each call. It tells a server that does not answer from one that answers with
an error.

```c
enum health { HEALTHY, ANSWERS_WITH_ERROR, NO_ANSWER };

/* `usual` are the options the program connects with. */
static enum health check_health(const kmip_options *usual)
{
    kmip_options options = *usual;
    options.connect_timeout_ms = 1000;
    options.timeout_ms = 2000;
    options.exchange_timeout_ms = 2000;

    enum health health = HEALTHY;
    kmip_error *error = NULL;
    kmip_client *client = NULL;
    kmip_ping_response pong = KMIP_PING_RESPONSE_INIT;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        kmip_ping_request request = KMIP_PING_REQUEST_INIT;
        status = kmip_ping(client, &request, &pong, &error);
    }
    if (status != KMIP_STATUS_OK) {
        /* An error of the server is an answer: it is there. */
        health = kmip_error_origin(error) == KMIP_ORIGIN_SERVER ? ANSWERS_WITH_ERROR : NO_ANSWER;
        fprintf(stderr, "%s: %s\n", kmip_status_name(status), kmip_error_message(error));
        kmip_error_free(error);
    }
    kmip_response_free(&pong);
    kmip_client_free(client);
    return health;
}
```

A wrong option, such as a file that is not there, is also an error without an
answer. The status that is printed says which one it is.

<!-- generated: reference -->

## The request

No fields.

## The response

No fields.

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It proves little**: that the server answers says nothing of what this client may do with a key.

## Related

[Query](query.md), [Discover Versions](discover-versions.md).

<!-- /generated -->
