# Process (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The next *Poll* of that request will have its result, and not be
pending. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.Process` |
| Request | `ProcessRequest` |
| Response | `ProcessResponse` |

<!-- /generated -->

## Basic example

Asks the server to do a pending request now, and then collects its result.

```go
func finishNow(ctx context.Context, client *kmipkit.Client, correlation []byte) error {
	if _, err := client.Process(ctx, &kmipkit.ProcessRequest{AsynchronousCorrelationValue: correlation}); err != nil {
		return err
	}
	answer, err := client.Poll(ctx, &kmipkit.PollRequest{AsynchronousCorrelationValue: correlation})
	if err != nil {
		return err
	}
	for _, field := range answer.Fields { // those of the first request
		fmt.Println(field)
	}
	return nil
}
```

`correlation` is the `CorrelationValue` of the error of kind
`StatusPending` ([Poll](poll.md)).

## Advanced example

Before a program stops, it finishes everything it left pending, also from
earlier runs. *Query Asynchronous Requests* says what there is. One that
fails does not stop the others.

```go
func finishEverything(ctx context.Context, client *kmipkit.Client) error {
	list, err := client.QueryAsynchronousRequests(ctx, &kmipkit.QueryAsynchronousRequestsRequest{})
	if err != nil {
		return err
	}
	var failed error
	for _, request := range list.AsynchronousRequests {
		correlation, _ := request.Child(kmipkit.TagAsynchronousCorrelationValue).AsBytes()
		operation, _ := request.Child(kmipkit.TagOperation).AsEnumeration()
		stage, _ := request.Child(kmipkit.TagProcessingStage).AsEnumeration()

		if kmipkit.ProcessingStage(stage) != kmipkit.ProcessingStageCompleted {
			if _, err := client.Process(ctx, &kmipkit.ProcessRequest{
				AsynchronousCorrelationValue: correlation}); err != nil {
				failed = errors.Join(failed, fmt.Errorf("process %v: %w", kmipkit.Operation(operation), err))
				continue
			}
		}
		if _, err := client.Poll(ctx, &kmipkit.PollRequest{
			AsynchronousCorrelationValue: correlation}); err != nil {
			failed = errors.Join(failed, fmt.Errorf("%v: %w", kmipkit.Operation(operation), err))
			continue
		}
		fmt.Println("finished:", kmipkit.Operation(operation))
	}
	return failed
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `[]byte` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `AsynchronousCorrelationValue` | `[]byte` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
