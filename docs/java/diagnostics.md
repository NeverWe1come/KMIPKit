# Diagnostics

Part of the [Java guide](../java.md). How to find out why something does
not work: the five tools of [diagnostics.md](../diagnostics.md), which are
the same in every language, as Java spells them. The program that uses them
all is [`Diagnostics.java`](../../bindings/java/examples/Diagnostics.java).

| To find out | In Java |
|---|---|
| What sort of failure it is, and what to do | `error.kind()`: [exceptions](errors.md#every-kind) |
| What may fix it | `error.hint()`: [below](#hints) |
| Whether a request is valid, and what would be sent, without a server | `client.validateRequest(request)`, `client.previewRequest(request)`: [below](#checking-and-previewing-a-request) |
| What was sent and what came back | `ClientOptions.trace(...)`: [below](#tracing-every-exchange) |
| The exact bytes the server sent | `response.rawTtlv()`: [below](#the-raw-message) |
| An answer that could not be read | `keepUnreadAnswer(bytes)`, then `error.unreadAnswer()`: [below](#an-answer-that-cannot-be-read) |

The failures met first, with what each looks like, are in
[troubleshooting](troubleshooting.md).

## Hints

```java
try {
    client.get(new GetRequest().uniqueIdentifier("there is no such object"));
} catch (KmipException error) {
    System.err.println("error: " + error.getMessage());
    if (error.hint() != null) {
        System.err.println("hint: " + error.hint());
    }
}
```

<!-- error: no-such-object -->
```text
error: the server answered Operation Failed (Item Not Found): no object there is no such object
hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
```

The hint is advice for the person who writes or runs the program, null when there
is nothing to add. The library writes it once for every language; the
binding puts Java's names in it (`Client.locate`, `ClientOptions.caFile`)
in place of the C ABI's. It is not part of `getMessage()`, and its words may
change between versions: print it, do not match on it
([exceptions](errors.md#hints-and-the-names-in-them)).

## Checking and previewing a request

```java
CreateRequest create = new CreateRequest()
    .objectType(ObjectType.SYMMETRIC_KEY)
    .attributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .addName("backups"));
client.validateRequest(create);                      // throws if it cannot be sent on this connection
System.out.println(client.previewRequest(create));   // the message, as it would travel
client.create(create);
```

```text
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Create
    RequestPayload
      ObjectType: SymmetricKey
      Attributes
        CryptographicAlgorithm: AES
        CryptographicLength: 256
        Name
          NameValue: backups
          NameType: UninterpretedTextString
```

Neither sends anything, but both need a connected client: what is valid
depends on the KMIP version the connection agreed on. `validateRequest`
throws the `KmipException` that sending would throw before anything left:
the kind `INVALID_REQUEST` for what the version does not have, or for what
the declared product lacks; `INVALID_ARGUMENT` for a field the operation
requires that was not given. What it checks, and what it does not (what a
particular server supports), is in
[diagnostics.md](../diagnostics.md#checking-and-previewing-a-request).

Both take a `Call` as a second argument, and `AsyncPool` has both too; the
preview is then written in the forms the call says
([settings](settings.md#a-call)). The preview is the whole message as text,
credentials included, without its secrets
([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

A [shortcut](shortcuts.md#checking-and-previewing) has the two as methods:
`client.createAesKey(256).name("backups").preview()` prints the same
message as above, and `.validate()` checks it, with the call the shortcut
was given.

## Tracing every exchange

```java
static Client traced(ClientOptions options) {
    System.Logger log = System.getLogger("kmip");
    return Client.connect(options.trace(event -> log.log(System.Logger.Level.DEBUG, event.text())));
}
```

The function is given an `Event` each time something happens. `event.text()`
is what to log: its first line says what happened, and the message sent or
received follows on the next lines:

```text
kmip: request
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Get
    RequestPayload
      UniqueIdentifier: there is no such object

kmip: response after 373.664µs
ResponseMessage
  ...
    ResultStatus: OperationFailed
    ResultReason: ItemNotFound
    ResultMessage: no object there is no such object

kmip: failed: the server answered Operation Failed (Item Not Found): no object there is no such object
kmip: hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
```

| `event.kind()` | When | Also in the `Event` |
|---|---|---|
| `REQUEST` | A request message is sent. | `message()`: the message alone. |
| `RESPONSE` | A response message arrived. | `message()`; `elapsedMicros()`, how long the server took. |
| `RECONNECTING` | The connection is opened again. | `host()`, `port()`. |
| `RETRYING` | A request is sent again ([what is](../connections.md#what-is-sent-again-and-what-is-not)), or connecting is tried again (`connectRetry`). | `attempt()`, `attempts()`, `error()`. |
| `FAILED` | A request failed. | `error()`, `hint()`. |
| `OTHER` | An event of a newer native library that this jar does not know. | `text()` says what. |

- **No logging framework.** The library writes nothing anywhere by itself
  (except the message of a panic, a defect, on standard error); the trace
  is how it tells. Send `event.text()` to `System.Logger`, SLF4J,
  Log4j or `java.util.logging` from the function: the binding depends on
  none of them.
- **Where it runs.** On the thread that called the client, inside the call.
  The clients of a `Pool` each call it, perhaps at the same time. The trace
  of an `AsyncPool` runs on the library's own thread, which every answer of
  the pool waits for: keep it quick
  ([which thread](concurrency.md#which-thread-runs-your-functions)).
- **What it may do.** It cannot use the client it traces; what it throws is
  dropped and the request goes on ([safety](safety.md#functions-the-library-calls)).
- **Changing it.** `client.setTrace(function)` replaces it on a client that
  is connected, and `client.setTrace(null)` removes it. On a client lent by
  a `Pool` that lasts until the client is given back.
- **Secrets.** Every Byte String and Big Integer is shown as its size, and
  passwords are hidden. Identifiers, names and the server's messages are
  shown ([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

`Diagnostics.java` always traces, to standard error; the other examples
trace when `KMIP_TRACE` is set to anything (`Common.java`).

## The raw message

```java
GetResponse got = client.get(new GetRequest().uniqueIdentifier(key));
byte[] raw = got.rawTtlv();          // or rawJson(), rawXml(): the one of the connection's encoding
System.out.println(raw.length + " bytes of TTLV");
```

Every response, and `BatchResults`, keeps the message it was read from,
byte for byte, in the one of the three that is the connection's encoding;
the other two are null. Unlike the trace, it has everything in it, the key
of a *Get* included, and Java cannot erase it: it lives until the response
is collected ([secrets](safety.md#secrets)). Do not log it.

To read such a message, `Item.decode(Encoding.TTLV, bytes)` turns it into
an item, and `item.describe()` gives the same text as the trace, secrets
hidden. For a response the library refuses to read, the trace has already
shown it: a message is traced before it is interpreted, as long as it is
KMIP in its encoding. JSON or XML that is not KMIP (`the response is not
valid KMIP JSON: ...`) gives no response event: the error says where and
what was found, and over TTLV the same request may be read
([diagnostics](../diagnostics.md#the-raw-message)). `client.sendRaw` (and `AsyncPool.sendRaw`)
returns the payload unread, every attribute in it
([requests](requests.md#payloads-the-library-does-not-read)).

## An answer that cannot be read

The [shared page](../diagnostics.md#an-answer-that-cannot-be-read) says what is kept, what is not, and why it is off by default.

An answer that arrived whole and cannot be read, TTLV that is not valid
or JSON or XML that is not KMIP, has no response to take it from, no trace
event and no raw send that reads it. To see it, the client keeps its start
in the exception, when told to:

```java
try {
    client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
} catch (KmipException error) {
    System.err.println("error: " + error.getMessage());
    error.unreadAnswer().ifPresent(answer -> {
        System.err.println(answer);          // UnreadAnswer[encoding=JSON, length=93, kept=93, bytes=<redacted>]
        System.err.println(answer.text());   // JSON and XML as text, TTLV in hexadecimal
    });
}
```

with `options.keepUnreadAnswer(4096)` when the client is made, or
`new Call().keepUnreadAnswer(4096)` for one request
([settings](settings.md#an-answer-that-cannot-be-read)). `answer.text()`
ends with a line `[truncated: 4096 of 15000 bytes kept]` when only the
start was kept; `answer.bytes()` is that start as it arrived, and
`answer.length()` the length of the whole answer
([exceptions](errors.md#the-answer-that-could-not-be-read)).

It is off by default because the answer can hold secrets, a key or a
password, and nothing hides them in it as the trace does: the message,
the hint and `toString()` of the exception never show it, and what the
program prints from it is the program's. Turn it on while diagnosing a
server, not in production; do not log `text()`, and `answer.erase()` when
done ([secrets](safety.md#secrets)).

## Without a server

Three things need no connection at all:

```java
System.out.println(Kmip.libraryVersion());                        // the native library loaded, "0.1.0"
System.out.println(Kmip.tagName(Tag.CRYPTOGRAPHIC_LENGTH));        // "Cryptographic Length"
System.out.println(Kmip.valueName(Tag.STATE, State.PRE_ACTIVE));  // "Pre-Active"
```

`Kmip.libraryVersion()` is the first thing to print in a start-up log line
or a bug report: it says which native library the JVM loaded, and
`Kmip.abiVersion()` its binary interface (`1`)
([troubleshooting](troubleshooting.md#what-to-send-in-a-report)).
