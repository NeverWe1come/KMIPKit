# Log (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

So that what the program did is next to what the server recorded. The
answer is empty.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Log` |
| Request | `LogRequest` |
| Response | `LogResponse` |

<!-- /generated -->

## Basic example

Writes a message in the server's log.

```go
func logMessage(ctx context.Context, client *kmipkit.Client) error {
	_, err := client.Log(ctx, &kmipkit.LogRequest{LogMessage: "key rotation started"})
	return err // the answer has no fields
}
```

## Advanced example

Marks the start and the end of a job with an identifier, so that what the
job did can be found in the log of the server. A server without *Log* does
not stop the job.

```go
func runJob(ctx context.Context, client *kmipkit.Client, id string, job func(context.Context) error) error {
	note := func(text string) {
		_, err := client.Log(ctx, &kmipkit.LogRequest{LogMessage: "job " + id + ": " + text})
		if err != nil {
			// Only a note: the job goes on, and the local log has it.
			log.Printf("job %s: %s (not in the server: %v)", id, text, err)
		}
	}
	note("started")
	if err := job(ctx); err != nil {
		// Not the text of the error: others read that log.
		note("failed")
		return err
	}
	note("finished")
	return nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `LogMessage` | `string` | **Required.** *Log Message*: the message. |

## The response

No fields.

## What can go wrong

- **Others read that log**: no keys, passwords or personal data in it.
- **It may be nowhere to be seen**: where the server writes it is its own matter.

## Related

[Query](query.md).

<!-- /generated -->
