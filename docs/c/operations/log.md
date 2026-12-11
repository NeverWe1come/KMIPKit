# Log (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_log` |
| Request | `kmip_log_request` |
| Response | `kmip_log_response` |

<!-- /generated -->

## Basic example

Writes a message in the log of the server.

```c
kmip_log_request request = KMIP_LOG_REQUEST_INIT;
request.log_message = "the keys of March were replaced";
kmip_log_response logged = KMIP_LOG_RESPONSE_INIT;
if (kmip_log(client, &request, &logged, &error) == KMIP_STATUS_OK) {
    printf("logged\n");
}
kmip_response_free(&logged);
```

## Advanced example

Marks the steps of a job with its own number, to find later in the log of the
server what the job did. A server may not have *Log*, and the job must not
fail because of that.

```c
/* Nothing to return: the job goes on in any case. */
static void log_step(kmip_client *client, const char *job, const char *step)
{
    char message[256];
    snprintf(message, sizeof message, "job %s: %s", job, step);
    kmip_log_request request = KMIP_LOG_REQUEST_INIT;
    request.log_message = message;
    kmip_error *error = NULL;
    kmip_log_response logged = KMIP_LOG_RESPONSE_INIT;
    if (kmip_log(client, &request, &logged, &error) != KMIP_STATUS_OK) {
        if (kmip_error_result_reason(error) != KMIP_RESULT_REASON_OPERATION_NOT_SUPPORTED) {
            fprintf(stderr, "not logged: %s\n", kmip_error_message(error));
        }
        fprintf(stderr, "%s\n", message); /* keep the message here instead */
        kmip_error_free(error);
    }
    kmip_response_free(&logged);
}

static void run_job(kmip_client *client, const char *job)
{
    log_step(client, job, "started");
    /* ... the work ... */
    log_step(client, job, "finished");
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `log_message` | `const char *` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
