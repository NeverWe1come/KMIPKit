# Java

KMIPKit for Java is the library `io.github.kmipkit:kmipkit`, in
[`bindings/java`](../bindings/java). It is the C library of KMIPKit
([`docs/c-abi.md`](c-abi.md)) called through the Foreign Function & Memory
API of Java 22 (`java.lang.foreign`): everything the Rust library does (every
operation of KMIP 2.0, 2.1 and 3.0, TTLV, JSON and XML, over TLS or HTTPS,
batches, pools, the asynchronous pool, what a server sends to the client,
vendors' extensions, a transport of your own) with the names of Java, no JNI,
no glue code in C and no dependency.

```java
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;

class FirstKey {
    public static void main(String[] arguments) {
        ClientOptions options = new ClientOptions()
            .host("kms.example.com")
            .caFile(Path.of("ca.pem"))
            .certificateFile(Path.of("client.pem"))
            .keyFile(Path.of("client.key"));
        try (Client client = Client.connect(options)) {
            Attributes attributes = new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
            var created = client.create(new CreateRequest()
                .objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(attributes));
            System.out.println("created " + created.uniqueIdentifier().text());
        }
    }
}
```

The examples, one program per task, are in
[`bindings/java/examples`](../bindings/java/examples). The verification
battery written with this library is [`verifications/java`](../verifications/java).

## Installing

Java 22 or later (the Foreign Function & Memory API is final from 22; the
library is built and tested on 22 and 25). The jar is pure Java; what it needs
at run time is the C library, `kmipkit_c` (`libkmipkit_c.so`,
`libkmipkit_c.dylib`, `kmipkit_c.dll`), built from this repository:

```bash
cargo build -p kmipkit-ffi --release          # target/release/libkmipkit_c.so
mvn -f bindings/java/pom.xml install          # the jar, in the local Maven repository
```

The library is not published yet: its metadata (`pom.xml`: coordinates
`io.github.kmipkit:kmipkit`, licence, sources and javadoc jars) is ready for
it. It has no module descriptor; its jar names the module
`io.github.kmipkit` (`Automatic-Module-Name`), so it works on the class path
and on the module path.

### Native access

Java asks for calls into native code to be allowed. The program is started
with

```bash
java --enable-native-access=ALL-UNNAMED -cp kmipkit-0.1.0.jar:app.jar app.Main
```

(`--enable-native-access=io.github.kmipkit` on the module path). Without it,
Java 22 to 25 print a warning on the first call and go on; later versions may
refuse. A jar started with `java -jar` can say it in its manifest instead
(`Enable-Native-Access: ALL-UNNAMED`), as the battery's does.

### Finding the library

The first use of the library loads `kmipkit_c`, looking in this order:

1. The file the system property `kmipkit.library.path` names
   (`-Dkmipkit.library.path=/opt/kmipkit/libkmipkit_c.so`).
2. The file the environment variable `KMIPKIT_LIBRARY` names.
3. Its name (`libkmipkit_c.so`...) where the system's loader looks:
   `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `PATH`, the system's directories.
4. The directories of `java.library.path`.

If none has it, the first call throws an `UnsatisfiedLinkError` that lists
where it looked. The library is for 64-bit systems only (a `size_t` is a
`long`). On Windows the OpenSSL DLLs `kmipkit_c.dll` needs are looked for
where `java.exe` is and in `PATH`, not next to it: put them in `PATH`.

A library built without its asynchronous pool (`--no-default-features`)
loads too: `AsyncPool.open` then throws `UnsupportedOperationException`.

## A first program

[`examples/Connect.java`](../bindings/java/examples/Connect.java) connects
and asks the server what it offers:

```java
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;
import java.util.List;

class WhatItOffers {
    public static void main(String[] arguments) {
        ClientOptions options = new ClientOptions().host("kms.example.com").caFile(Path.of("ca.pem"));
        try (Client client = Client.connect(options)) {
            System.out.println("speaking KMIP " + client.version());
            var answer = client.query(new QueryRequest()
                .queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            for (int operation : answer.operations()) {
                System.out.println(Kmip.valueName(Tag.OPERATION, operation));
            }
        }
    }
}
```

## The shape

| Java | What it is | C |
|---|---|---|
| `Client.connect(options)` | One connection, made at once. `AutoCloseable`. | `kmip_client` |
| `client.create(request)`, `client.get(request)`... | One method per operation (the interface `Operations`). | `kmip_create`... |
| `CreateRequest`, `CreateResponse`... | The request (a class with fluent setters) and the response (a record) of each operation. | `kmip_create_request`... |
| `client.send(request, call)` | Sends any request; the response has the type the request says. | `kmip_send_with` |
| `Attributes` | The attributes of an object: a list of items. | `kmip_attributes` |
| `Item` | Any structure of KMIP that is not a field of a request. | `kmip_item` |
| `KmipException` (`kind()`: `ErrorKind`) | Every failure of the library or the server. | `kmip_status`, `kmip_error` |
| `ClientOptions`, `Retry`, `Vendor` | How to connect. | `kmip_options` |
| `Batch`, `Receipt`, `BatchResults` | Several operations in one message. | `kmip_batch` |
| `Pool` | Connections shared by threads. | `kmip_pool` |
| `AsyncPool` | Requests in flight without a thread each; `CompletableFuture`s. | `kmip_async_pool` |
| `Handler`, `Listener`, `Connection`, `Kmip.respond` | What a server sends to the client. | `kmip_handler`, `kmip_listener` |
| `io.github.kmipkit.spec` | Every tag, enumeration and mask of the specification, as `int` constants. | `KMIP_*` |
| `io.github.kmipkit.vendors` | The tags and values of each vendor KMIPKit knows. | `KMIP_COSMIAN_*` |
| `Kmip` | Names of tags and values, vendors, the library's version. | `kmip_tag_name`... |

The names are those of the Rust library in Java's case: `client.reKey`,
`pool.get`, `pool.tryGet`, `client.validateRequest`,
`client.previewRequest`, `batch.onError`, `client.setTrace`. The
operations whose name is a keyword of Java end with `_`:
`client.import_(...)`, `Pkcs11Request.interface_()`.

## The rules

- **Closing.** A `Client`, `Pool`, `AsyncPool`, `Batch`, `Listener` and
  `Connection` is closed by try-with-resources or by `close()`; closing twice
  does nothing, and using it afterwards throws `IllegalStateException`. What
  is not closed is closed when the garbage collector finds it unreachable
  (a `Cleaner`); a program must not count on it, since that may be never.
- **Threads.** A `Client` is one connection and serves one request at a
  time; it has a lock, so two threads that share one wait for each other. To
  work from several threads, a `Pool` lends each its own client. An
  `AsyncPool` can be used by any number of threads at once.
- **Functions the library calls** (a trace, a `Transport`, a `Handler`'s
  functions) run inside a call of the library. They cannot use or close the
  object that call is for: the client (and its batch and its pool), the
  connection served. They get an `IllegalStateException` instead of freeing
  memory the call still uses. Other objects they may use.
- **Closing waits** for a call another thread makes with the object: a
  client's `close()` for the request in flight, a `Connection`'s for `serve`
  to end (the server closes or gives the roles back), a `Listener`'s for an
  `accept()` to return (a server connects, or its handshake fails). The C
  ABI cannot interrupt them.
- **Texts** go to C as UTF-8 ending with a zero byte: a text with a NUL
  character (U+0000) is refused with `ErrorKind.INVALID_ARGUMENT`, naming the
  field (`GetRequest.uniqueIdentifier`, `ClientOptions.password`), rather
  than cut short there.
- **What a request holds** is copied when it is sent; the request can be
  changed and sent again. **What a response holds** is copied into Java when
  it arrives: a response is a record, valid after the client is closed, and
  nothing in it points to memory of the library.
- **Secrets.** `toString()` of a request, a response, an `Item`,
  `Attributes`, a `Call`, `ClientOptions`, `ListenerOptions` or
  `OperationData` shows how many bytes there are, never the bytes, and no
  *Password* or *One Time Password* (the texts the library hides too). The bytes a request carries are copied into
  memory the library reads and erased (filled with zeros) when the call
  returns. Java's own `byte[]` and `String` are the caller's: a program that
  must erase a key from memory clears its arrays itself.
- **The library's own copy** of a secret is erased by it, as for any user of
  the C ABI.
- **Nothing leaks.** Every piece of native memory a call needs lives in an
  `Arena` closed when the call returns; what the library allocates for a
  response is read and freed before the method returns.

## How the fields of an operation look in Java

The fields are those of the specification, in lower camel case; the javadoc of
each request and response says what each one is.

| Field of KMIP | In a request (setter) | In a response (record component) |
|---|---|---|
| *Unique Identifier* | `String`, or an `Id`: `Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)`, `Id.index(n)`, `Id.reference(text)`, `Id.name(text)` | `Id` (`text()` for the usual form) |
| A number, an enumeration, a mask | `int` (the constants of `spec`); 0 is "not given" | `int`; 0 if absent |
| An optional number or boolean (*Offset*, *Revocation Reason*...) | `Integer`, `Long`, `Boolean`; null is "not given" | the same; null if absent |
| Text | `String` | `String` or null |
| Bytes (*IV*...) | `byte[]` | `byte[]` or null |
| *Data* | `byte[]`, or `OperationData.outputOf(...)`, `OperationData.index(n)` in a batch | `byte[]` or null |
| *Attributes* | `Attributes` | `Attributes` |
| A structure (*Cryptographic Parameters*...), the object | `Item` | `Item` or null |
| Several of one | `List` | an unmodifiable `List`, empty if absent |

Every response also has `rawTtlv()`, `rawJson()`, `rawXml()` (the message as
it arrived, in the encoding it came in; null in the others), `extensions()`
(the fields with a vendor's tag) and `unreadAttributes()`.

```java
Item parameters = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES));
EncryptResponse encrypted = client.encrypt(new EncryptRequest()
    .uniqueIdentifier(id)
    .cryptographicParameters(parameters)
    .data("hello".getBytes(StandardCharsets.UTF_8)));
byte[] ciphertext = encrypted.data();

// A request built first, to send, preview or validate later.
GetRequest byName = new GetRequest().uniqueIdentifier(Id.name("backups"));
EncryptRequest inABatch = new EncryptRequest()
    .uniqueIdentifier(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER))
    .data(OperationData.index(0));
```

## Attributes

`Attributes` is a list of items, each an attribute. Its `add*` methods record
the attribute and return the list, so that they chain; the library checks it
against the specification (its type, and that the version of the connection
has it) when the request is sent or validated (`ErrorKind.INVALID_REQUEST`,
`isNotInVersion()`):

```java
Attributes attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addName("backups")
    .addText(Tag.OBJECT_GROUP, "finance")
    // Not checked: an attribute of a later version, or one a server reads its own way.
    .addRaw(Item.text(Tag.ROTATE_NAME, "next"));
Item group = attributes.first(Tag.OBJECT_GROUP);
System.out.println(attributes.size() + " " + group.textValue() + " " + attributes.name());
```

What a response returns (`client.getAttributes(...).attributes()`) reads the
same way: `first(tag)`, `all(tag)`, `at(index)`, iteration, `name()`.

## Items: any structure of KMIP

An `Item` is a tag, a type and a value, or other items inside: anything the
specification defines. It is a value of Java that cannot change: built with a
factory per type, read with a getter per type that returns null if the item
is not of that type:

```java
Item parameters = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
    Item.integer(Tag.SALT_LENGTH, 32));
Item salt = parameters.child(Tag.SALT_LENGTH);
System.out.println(salt.integerValue() + " " + (salt.type() == ItemType.INTEGER));
for (Item child : parameters.children()) {
    System.out.println(Kmip.tagName(child.tag()));
}
System.out.println(parameters.describe());                   // what the trace shows
byte[] asJson = parameters.encode(Encoding.JSON);             // in any of the three encodings
System.out.println(Item.decode(Encoding.JSON, asJson).equals(parameters));
System.out.println(Kmip.maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 12)); // "Encrypt | Decrypt"
```

- `parameters.with(item)` is a new structure with one more item inside.
- `equals` and `hashCode` compare tag, type and value all the way down.
- The library checks an item when it is used (sent, encoded): a tag that is
  not one is an `INVALID_ARGUMENT` then.
- `client.uniqueIdentifier(tag, text)` (or `Item.uniqueIdentifier(tag, text,
  version)`) writes an identifier as the KMIP version of the connection does
  (a Text String before 3.0, an Identifier from 3.0): inside an item the
  library cannot know which.
- `client.keyBytes(object)` gives the key of a managed object, whatever the
  format the server sent it in.

## Errors

Every failure of the library or of the server throws a `KmipException`, an
unchecked exception; `kind()` says what happened:

| `ErrorKind` | What happened |
|---|---|
| `CONFIGURATION` | A setting cannot be used: a certificate that cannot be read... Nothing was sent. |
| `CONNECTION` | The connection could not be opened, or was lost. |
| `TIMEOUT` | The server did not answer in time. |
| `TLS` | The TLS handshake failed. |
| `INVALID_REQUEST` | The request is not one KMIP allows in the version of the connection. Nothing was sent. |
| `INVALID_RESPONSE` | The response cannot be read as KMIP. |
| `SERVER` | The server answered with a failure: `resultStatus()`, `resultReason()`, `resultMessage()`. |
| `PENDING` | The server will do it later: `correlationValue()` is for *Poll* and *Cancel*. |
| `NOT_PERFORMED` | In a batch, a request not performed because an earlier one failed. |
| `POOL_TIMEOUT` | No connection of the pool was free in time. |
| `NO_COMMON_VERSION` | The server speaks none of the versions asked for. |
| `HTTP` | The HTTPS exchange failed. |
| `INVALID_ARGUMENT` | A value given to the library is not valid. |
| `INTERNAL` | A bug of the library. |

Every one has `getMessage()`, `status()` and `statusName()` (the number and
name of the C ABI), `hint()` (what may fix it, or null), `nothingWasSent()`,
`isConnectionFailure()` and `isNotInVersion()`; `toString()` gives the kind,
the message, the reason and the hint. The library writes its messages and
hints for C; the binding rewrites every C name in them into the Java name
(`kmip_locate` becomes `Client.locate`, `kmip_client_version` becomes
`Client.version()`, `kmip_options.timeout_ms` becomes `ClientOptions.timeout`)
with a table that `cargo xtask java` generates from the headers
(`src/main/resources/io/github/kmipkit/c-names.txt`); a name with no Java
equivalent stays as it is. A closed handle throws
`IllegalStateException`, a null where a value is required
`NullPointerException`: mistakes of the program, not of KMIP.

```java
static byte[] find(Client client, String key) {
    try {
        return client.keyBytes(client.get(new GetRequest().uniqueIdentifier(key)).object());
    } catch (KmipException error) {
        if (error.kind() == ErrorKind.SERVER && error.resultReason() == ResultReason.ITEM_NOT_FOUND) {
            return null;
        }
        System.err.println(error.kind() + " " + error.getMessage() + " " + error.hint());
        throw error;
    }
}
```

## More than the fields of a request

`Call` says what a request is sent with besides its fields; `client.send`
takes it:

```java
static void later(Client client, String key, Item vendorField) {
    Call call = new Call()
        .asynchronous(AsynchronousIndicator.OPTIONAL)  // the server may do it later
        .extension(vendorField)                         // a vendor's fields, after the request's
        .valuesAsGiven(true);                           // enumerations sent unchecked
    try {
        client.send(new DestroyRequest().uniqueIdentifier(key), call);
    } catch (KmipException pending) {
        if (pending.kind() != ErrorKind.PENDING) {
            throw pending;
        }
        client.poll(new PollRequest().asynchronousCorrelationValue(pending.correlationValue()));
    }
}
```

`client.sendRaw(request, call)` returns the payload of the response as an
`Item` without reading it, for a server that does not answer as KMIP says.
`client.validateRequest(request)` says whether the request can be written in
the version of the connection, and `client.previewRequest(request)` shows the
message that would be sent; neither sends anything.

## Settings

`ClientOptions` has every setting of `kmip_options`, as fluent setters; what
is not set is the default of the library, which
[`docs/configuration.md`](configuration.md) lists. Durations are
`java.time.Duration`: null is the default, a negative one waits for ever,
less than a millisecond is a millisecond, and one longer than the C ABI can
say is the longest it can. A `timeout` or `connectTimeout` of zero is refused
(`IllegalArgumentException`: every read would fail at once); a `poolWait` of
zero does not wait. `Retry` refuses negative numbers and durations.

```java
ClientOptions options = new ClientOptions()
    .host("kms.example.com")
    .port(9998)
    .https(true)
    .encoding(Encoding.JSON)
    .versions(KmipVersion.V2_1)                 // this version, without asking
    .caFile(Path.of("ca.pem"))
    .pkcs12(new byte[0], "secret")              // the archive's bytes and its password
    .timeout(Duration.ofSeconds(10))
    .retry(new Retry(3, Duration.ofMillis(100), 0, null, List.of(Operation.ENCRYPT)))
    .vendor(Vendor.of(Cosmian.PRODUCT, 5, 30, 0));
System.out.println(options);                    // the password and the archive are not printed
```

A client's settings can change after it connected: `addCredential`,
`addVendor`, `setUnreadableAttributes`, `setTrace`. On a client lent by a
`Pool` they last until it is given back, as in Rust and C
(`kmip_client_free`): the next borrower has the pool's settings and trace.

## Seeing what happens

`trace` is a function given every `Event`: a request or a response (with the
message as text, without its secrets), a reconnection, a retry, a failure. It
runs on the thread that uses the client (or the pool's thread):

```java
static Client traced(ClientOptions options) {
    var log = System.getLogger("kmip");
    return Client.connect(options.trace(event -> log.log(System.Logger.Level.DEBUG, event.text())));
}
```

An exception thrown by the trace function does not reach the client: it is
dropped, and the request goes on. An event of a newer library that this
binding does not know is given as `EventKind.OTHER`, with its `text()`.

## Batches

```java
static String createAndActivate(Client client) {
    try (Batch batch = client.batch()) {
        batch.onError(BatchErrorContinuationOption.STOP);
        Receipt<CreateResponse> created = batch.add(new CreateRequest()
            .objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)));
        // The object of the previous request.
        batch.add(new ActivateRequest().uniqueIdentifier(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)));
        BatchResults results = batch.send();
        return results.get(created).uniqueIdentifier().text(); // throws the error of that request
    }
}
```

`batch.add(request)` returns a `Receipt`, typed by the response of its
operation, which `results.get(receipt)` takes to give that response or throw
its error; `results.succeeded(receipt)` says which without throwing.
`results.rawTtlv()` (`rawJson()`, `rawXml()`) is the response message as it
arrived.

## Several threads: a pool

```java
static List<Item> fetchAll(ClientOptions options, List<String> keys) throws Exception {
    try (Pool pool = Pool.open(options.poolWait(Duration.ofSeconds(5)), 4);
         ExecutorService threads = Executors.newFixedThreadPool(8)) {
        List<Future<Item>> objects = new ArrayList<>();
        for (String key : keys) {
            objects.add(threads.submit(() -> {
                try (Client client = pool.get()) { // waits for a free connection; closing gives it back
                    return client.get(new GetRequest().uniqueIdentifier(key)).object();
                }
            }));
        }
        List<Item> fetched = new ArrayList<>();
        for (Future<Item> object : objects) {
            fetched.add(object.get());
        }
        return fetched;
    }
}
```

`pool.tryGet()` returns an empty `Optional` instead of waiting. Closing the
pool closes the clients it lent first; using one afterwards throws
`IllegalStateException`.

## Without waiting: the asynchronous pool

An `AsyncPool` sends a request and returns at once with a
`CompletableFuture` of its response. All the requests in flight advance on
one thread the library owns: a thousand requests are one thread, not a
thousand.

```java
static void createMany(ClientOptions options, CreateRequest request) {
    try (AsyncPool pool = AsyncPool.open(options, 4)) {
        List<CompletableFuture<String>> created = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            created.add(pool.create(request)
                .thenCompose(response -> pool.destroy(new DestroyRequest()
                    .uniqueIdentifier(response.uniqueIdentifier())))
                .thenApply(destroyed -> destroyed.uniqueIdentifier().text()));
        }
        CompletableFuture.allOf(created.toArray(CompletableFuture[]::new)).join();
    }
}
```

- The response is read on the library's thread, and the future is completed
  on an `Executor`: by default `ForkJoinPool.commonPool()`, or the one given
  to `AsyncPool.open(options, size, executor)`. `Runnable::run` completes it
  on the library's thread: what is chained to it then must not block.
- A request the library cannot read (or a pool that is closed) gives a future
  that has already failed; a refusal of the server fails the future with a
  `KmipException`.
- `pool.batch()` makes a batch whose `sendAsync()` gives a
  `CompletableFuture<BatchResults>`.
- Closing the pool waits for every answer. From the moment it starts, a
  request sent through the pool (also from what is chained to its futures)
  fails with `IllegalStateException` instead of waiting for the close.
  Closing it from its own thread (in a function chained with `Runnable::run`)
  throws `IllegalStateException`, since it would wait for itself.

## What a server sends to the client

KMIP 3.0 lets a server send requests to a client: *Put* an object, *Notify*
a change, *Query* what it supports. A `Handler` says what to do with them; it
serves over a connection the client opened (`client.serve(handler)`, after
*Set Endpoint Role*), over one a server opened to a `Listener`, or message by
message (`Kmip.respond`):

```java
static ServeEnd listen(Path certificate, Path key, Path ca) {
    Handler handler = new Handler()
        .onPut(put -> System.out.println("given " + put.uniqueIdentifier().text()))
        .onNotify(notify -> {
            if (notify.attributes().isEmpty()) {
                throw new KmipRefusal(ResultReason.INVALID_FIELD, "nothing changed");
            }
        })
        .onQuery((query, version, answer) -> answer.withVendorIdentification("my client"));
    ListenerOptions options = new ListenerOptions("0.0.0.0:5697")
        .certificateFile(certificate).keyFile(key).caFile(ca);
    try (Listener listener = Listener.bind(options); Connection server = listener.accept()) {
        System.out.println("served " + server.peer());
        return server.serve(handler);
    }
}
```

A function that returns accepts the request; one that throws a `KmipRefusal`
refuses it with that *Result Reason* and message; anything else it throws is
answered as a *General Failure* with a fixed message ("the client failed to
handle the request"): what was thrown may say what the server should not
know, so it is logged instead, on the `System.Logger` `io.github.kmipkit`. A function not set is answered as the
library does: *Put* and *Notify* refused as not supported, *Query* with the
library's answer. The requests are records, like the responses, and so is the
answer to a *Query*: `answer.with...` copies it with a field changed.

## Vendors' extensions

What a vendor adds to KMIP (its own tags, its own values of an enumeration,
its own names in JSON and XML) has names once the client knows which product
the server is ([`docs/vendors.md`](vendors.md)):

```java
static void cosmian(ClientOptions options) {
    try (Client client = Client.connect(options.vendor(Vendor.of(Cosmian.PRODUCT)))) {
        Item attributes = Item.structure(Cosmian.TAG_CERTIFICATE_ATTRIBUTES,
            Item.text(Tag.CERTIFICATE_SUBJECT_CN, "a name"));
        System.out.println(client.version() + " " + attributes.describe());
        System.out.println(Kmip.vendorTag(Cosmian.PRODUCT, "CertificateAttributes"));
    }
}
```

`io.github.kmipkit.vendors.Cosmian` has the vendor's tags and values as
constants, generated from the same tables as the library's; `Kmip.vendorTag`
and `Kmip.vendorValue` find them by name; `Naming` writes or reads an item
with the vendor's names (`item.encode(Encoding.JSON, new Naming()
.vendor("cosmian").vendorNames(true))`).

## A transport of your own

`Client.over(transport, version)` sends the messages through a `Transport`
of the program (a tunnel, another protocol, a test double) instead of TLS:
it is given each request message, in TTLV, and returns the response message.
What it throws (an `Error` too) fails the request with its message. It is
closed with the client.

```java
static Client loopBack(Handler handler) {
    return Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V3_0);
}
```

## How it is made

```
bindings/java/
  pom.xml                       Maven: no dependency at run time; JUnit for the tests
  src/main/java/io/github/kmipkit/
    *Request.java, *Response.java, Operations.java, AsyncOperations.java,
    Native.java, Structs.java, Abi.java, ErrorKind.java     generated
    spec/, vendors/                                        generated
    Client.java, Item.java, Attributes.java, ...           written by hand
  src/main/resources/io/github/kmipkit/c-names.txt         generated: C name -> Java name
  examples/                     one program per task
```

`cargo xtask java` writes the generated part from the generated C headers
(`kmipkit.h`, `kmipkit_operations.h`: every structure, function and
operation, with its documentation; `kmipkit_constants.h` for the table of C
names) and from the specification's tables and
the vendors' tables (the constants); `cargo xtask java --check` fails if what
is in the repository is not what it would write. A file that starts with
`// @generated by cargo xtask java` is never edited by hand. No number of
KMIP (a tag, a value) is written by hand anywhere in the binding.

The C structures are `StructLayout`s with the same fields, sizes and padding
as the header's; each function is a `MethodHandle` made once, with a typed
`static` wrapper in `Native`. A request is written into a structure in an
`Arena` confined to the call, the library called, its response read into a
record and freed. A handle (a client, a pool) owns its pointer through a
`Cleaner`. The functions the library calls back (trace, completions,
transport, handler) are one `upcallStub` each for the whole program; the
`user` pointer the library passes back is a number that names the Java object
in a table, never an address of the Java heap, and nothing thrown in Java
crosses back into C.

## How it is tested

```bash
cargo build -p kmipkit-ffi
mvn -f bindings/java/pom.xml verify
```

- The tests (`src/test/java`) start the fake KMIP servers of the Rust tests
  (`crates/kmipkit-test-server`, built with cargo on first use; the tests that
  need it are skipped without cargo) and do what `crates/kmipkit-ffi/tests/c/abi.c`
  does in C: names and statuses, items in the three encodings, attributes, a
  key's life with errors, KMIP 3.0 over HTTPS and JSON, batches, a pool shared
  by threads, the asynchronous pool, a transport of the test, a handler and a
  listener; and that every object created was destroyed, that a forgotten
  handle is freed by the cleaner, that the examples compile, and that every
  block of Java of this guide compiles. Beyond `abi.c`: what a function the
  library calls may not do (`ReentryTest`), that no `toString()` of any
  request or response shows a secret (`SecretsTest`, by reflection over all
  of them), the cases a review found (`SafetyTest`), and that every structure
  has the layout C gives it, computed from the header without a C compiler
  (`LayoutTest`).
- Lint: `javac -Xlint:all -Werror` and `-Xdoclint` on the main code, with no
  formatter or linter added as a dependency.
- `.github/workflows/java.yml` runs it on Linux, macOS and Windows, with Java
  22 and 25, and builds and starts the battery on Linux.
- The battery (`verifications/java`) is the same as the Rust and C ones, and
  gives the same report against Cosmian KMS 5.30.0
  ([`docs/interop.md`](interop.md)).

## Stability

The library is at 0.1.0: its interface may change before 1.0, as the C ABI's
may. The generated part follows the C header: a field added there is a
setter and a record component more here.
