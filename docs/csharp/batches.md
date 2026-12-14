# Batches and asynchronous operations

Part of the [C# guide](../csharp.md). Two KMIP concepts whose names differ from
common .NET terminology: a *batch* is multiple KMIP requests sent in a single
message, and an *asynchronous operation* is a request the server chooses to
execute later (polled via *Poll*). Neither is about .NET threads or `Task<T>`;
those are covered in [threads, pools and tasks](concurrency.md).

## Several requests in one message

Program: [`BatchExample.cs`](../../bindings/csharp/examples/BatchExample.cs).

```csharp
using var batch = client.Batch();
// Build requests (or grab .Request from a shortcut) and add them to the batch.
Receipt<CreateResponse> created = batch.Add(
    client.CreateAesKey(256).WithName("batch-demo").Request);
// Id.Placeholder() refers to the object produced by the preceding batch item.
Receipt<GetResponse> fetched = batch.Add(
    client.Get(Id.Placeholder()).Request);

BatchResults results = batch.Send();            // one message, one answer

// Each Receipt remembers its response type.
Id made = results.Get(created).UniqueIdentifier!;
byte[] bytes = client.KeyBytes(results.Get(fetched).Object!);
```

- **`client.Batch()`** creates an empty `Batch` (implementing `IDisposable`).
  After `Send()`, the batch is emptied and can be populated and sent again.
- **`batch.Add(request)`** returns a `Receipt<TResponse>` typed by the
  operation's response. Pass a request directly (`new CreateRequest()...`) or
  `.Request` from a [shortcut](shortcuts.md#in-a-batch). Requests unsupported by
  the negotiated KMIP version fail when `Send()` is called, before anything is
  sent.
- **`Id.Placeholder()`** (equivalent to
  `Id.Placeholder(UniqueIdentifier.IdPlaceholder)`) references the *ID
  Placeholder* maintained by the server across items in the same batch.
- **Data chaining.** `OperationData.OutputOf(Data.Encrypt)` references the
  output of an earlier operation in the batch (`KmipKit.Spec.Data` lists the
  others), and `OperationData.Index(n)` references the nth data item.
- **Single-threaded use.** Build and send a batch from one thread at a time.

### Each request has its own outcome

`batch.Send()` throws only if the message exchange itself failed or the overall
response could not be decoded. Individual operation refusals do not fail
`Send()`: instead, `results.Get(receipt)` throws that item's `KmipException`.

| `results.Get(receipt)` | Meaning |
|---|---|
| returns `TResponse` | The server performed the operation. |
| throws `KmipServerException` (`ErrorKind.Server`) | The server refused or failed this item. |
| throws `KmipServerException` (`ErrorKind.NotPerformed`) | The server skipped this item because an earlier item failed. |
| throws `KmipLibraryException` (`ErrorKind.InvalidResponse`) | The item response was invalid or named a different object than requested ([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). Disable via `batch.WithIdentifierCheck(IdentifierCheck.Off)`. |
| throws `KmipServerException` (`ErrorKind.Pending`) | The server deferred this item asynchronously ([below](#asynchronous-operations)). |

`results.Succeeded(receipt)` checks without throwing. Control what the server
does after an item fails with `WithOnError`:

```csharp
static string Outcomes(Client client, string key)
{
    using var batch = client.Batch()
        .WithOnError(BatchErrorContinuationOption.Continue);
    Receipt<DestroyResponse> destroyed = batch.Add(client.Destroy(key).Request);
    Receipt<GetResponse> fetched = batch.Add(client.Get(key).Request);
    BatchResults results = batch.Send();
    return $"{results.Succeeded(destroyed)} {results.Succeeded(fetched)}";
}
```

`BatchErrorContinuationOption.Stop` is the default; `Continue` runs remaining
items; `Undo` asks the server to roll back earlier items where supported.

### Caveats

- **Retries.** After a dropped connection, a batch is automatically retried only
  if every request in it is read-only
  ([connections.md](../connections.md#what-is-sent-again-and-what-is-not)).
- **Credentials** configured on the client are sent with the batch.
- **Per-call `Call` options do not enter `batch.Add`.** `.WithCall(...)`,
  `.WithAsynchronous(...)`, and `.WithExtensionField(...)` on a shortcut are not
  part of `.Request`; configure batch-wide options on the `Batch` itself
  (`WithAsynchronous`, `WithMaskNames`, etc.).
- **Raw bytes.** `results.RawTtlv`, `results.RawJson`, `results.RawXml`, and
  `results.Raw(encoding)` return copies of the wire message even when items
  failed.
- **JSON and Cosmian KMS.** Cosmian KMS 5.30.0 requires hexadecimal enumerations
  for batch placeholders in JSON, which `Profile.Find("Cosmian KMS", "5.30.0")`
  sets automatically.

A batch created from an [`AsyncPool`](concurrency.md#without-blocking-the-asynchronous-pool)
(`using var batch = pool.Batch();`) is sent with `await batch.SendAsync()`
(calling `Send()` on an async pool's batch or `SendAsync()` on a `Client`'s
batch throws `InvalidOperationException`).

### The settings of a batch

Because a batch is a single KMIP message, it supports the same wire and response
overrides as a `Call`: `WithTagNames`, `WithEnumerationNames`, `WithMaskNames`,
`WithExtensionNames`, `WithJsonNumbers`, `WithJsonDateTimes`,
`WithStructureTypes`, `WithXmlNamespace`, `WithTextReading`,
`WithUnreadableAttributes`, `WithKeepUnreadAnswer`, `WithIdentifierCheck`,
`WithExchangeTimeout`, and `WithSettings(Settings)`. Each overrides the
connection and profile settings for that batch and persists if the batch is
reused:

```csharp
static BatchResults CreateTwoWithNumbers(Client client, CreateRequest first, CreateRequest second)
{
    using var batch = client.Batch().WithMaskNames(MaskNames.Number);
    batch.Add(first);
    batch.Add(second);
    return batch.Send();
}
```

Over TTLV only `WithUnreadableAttributes`, `WithKeepUnreadAnswer`,
`WithIdentifierCheck`, and `WithExchangeTimeout` have an effect.

## Asynchronous operations

A KMIP server may accept a request and execute it later when the request sets an
*Asynchronous Indicator* via `Call.WithAsynchronous` (or `.WithAsynchronous(...)`
on a shortcut, or `batch.WithAsynchronous(...)`):

```csharp
static IReadOnlyList<Item> CreateLater(Client client, CreateRequest request)
{
    var call = new Call().WithAsynchronous(AsynchronousIndicator.Optional);
    byte[] correlation;
    try
    {
        CreateResponse now = client.Send(request, call);     // server answered immediately
        return [Item.Text(Tag.UniqueIdentifier, now.UniqueIdentifier!.Text!)];
    }
    catch (KmipServerException pending) when (pending.Kind == ErrorKind.Pending)
    {
        correlation = pending.CorrelationValue;              // poll with this later
    }

    while (true)
    {
        Thread.Sleep(1000);
        try
        {
            return client.Poll(new PollRequest()
                .WithAsynchronousCorrelationValue(correlation)).Fields;
        }
        catch (KmipServerException still) when (still.Kind == ErrorKind.Pending)
        {
            // Still in progress; poll again.
        }
    }
}
```

| `AsynchronousIndicator` | Server behavior |
|---|---|
| omitted or `Prohibited` | Must complete synchronously. |
| `Optional` | May reply *Operation Pending*: throws `KmipServerException` with `Kind == ErrorKind.Pending` and `CorrelationValue` populated. |
| `Mandatory` | Must execute asynchronously. |

With the correlation value: `client.Poll(...)` retrieves the result,
`client.Cancel(...)` requests cancellation, and from KMIP 2.1 onward
`client.Process(...)` prompts execution and
`client.QueryAsynchronousRequests(...)` lists pending requests.

`ErrorKind.Pending` is the one `KmipException` kind that represents a deferred
operation rather than a failure.
