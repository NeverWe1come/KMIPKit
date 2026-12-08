# Go

KMIPKit for Go is the package `kmipkit`, module
`github.com/NeverWe1come/KMIPKit-Final/bindings/go`, in
[`bindings/go`](../bindings/go). It is the C library of KMIPKit
([`docs/c-abi.md`](c-abi.md)) called through cgo: everything the Rust
library does (every operation of KMIP 2.0, 2.1 and 3.0, TTLV, JSON and XML,
over TLS or HTTPS, batches, pools, the asynchronous pool, what a server sends
to the client, vendors' extensions, a transport of your own) with the names
and the habits of Go, and nothing outside Go's standard library.

```go
func firstProgram() error {
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",
		CertificateFile: "client.pem",
		KeyFile:         "client.key",
	})
	if err != nil {
		return err
	}
	defer client.Close()

	// An AES key of 256 bits.
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 256).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	created, err := client.Create(context.Background(), &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes,
	})
	if err != nil {
		return err
	}
	fmt.Println("created", created.UniqueIdentifier.Text)
	return nil
}
```

| | |
|---|---|
| Package | [`bindings/go`](../bindings/go/README.md), package `kmipkit` |
| Examples | [`bindings/go/examples`](../bindings/go/examples/README.md), one program per task, the same ones Rust and C have |
| Verification of a server | [`verifications/go`](../verifications/go/README.md), the same battery as `verifications/rust` |
| Go | 1.24 or later |

## Building and linking

The package is built with cgo against the header `kmipkit.h` and the library
`kmipkit_c`. It finds them in one of two ways.

**With pkg-config** (the default). The library installed with
`make -C crates/kmipkit-ffi install` has its `kmipkit.pc`, and the package
says `#cgo pkg-config: kmipkit`:

```bash
make -C crates/kmipkit-ffi install PREFIX=/usr/local
go build ./...
```

In the repository, `make` in `bindings/go` builds the library with cargo
and writes a `kmipkit.pc` of its own in `bindings/go/.pkgconfig`, which
points at `target/debug` (or at `KMIPKIT_LIB`) and adds an rpath, so that
programs run without `LD_LIBRARY_PATH`:

```bash
cd bindings/go
make                   # cargo build -p kmipkit-ffi, the .pc, go build and go vet
make test              # go test, against the fake servers of the Rust tests
make examples          # the examples, in ./bin
export PKG_CONFIG_PATH=$PWD/.pkgconfig   # for go commands run by hand
```

**By hand**, with the build tag `kmipkit_manual`: the package says nothing
about where the library is, and `CGO_CFLAGS` and `CGO_LDFLAGS` do:

```bash
export CGO_CFLAGS="-I$PWD/crates/kmipkit-ffi/include"
export CGO_LDFLAGS="-L$PWD/target/release -lkmipkit_c -Wl,-rpath,$PWD/target/release"
go build -tags kmipkit_manual ./...
```

This is the way on Windows, which has no pkg-config. cgo on Windows needs
a GCC of MinGW-w64, and `cargo build` there makes `kmipkit_c.dll` with
Microsoft's toolchain; the GNU linker links the DLL itself, named whole,
and the DLL (with OpenSSL's) must be found in `PATH` when the program runs:

```bash
export CGO_CFLAGS="-I$PWD/crates/kmipkit-ffi/include"
export CGO_LDFLAGS="$PWD/target/debug/kmipkit_c.dll"
export PATH="$PWD/target/debug:/c/Program Files/OpenSSL/bin:$PATH"
go test -tags kmipkit_manual ./...
```

That is what the Windows job of [`go.yml`](../.github/workflows/go.yml)
does. Linux and macOS are what the binding is developed and verified on.

Recent Go (1.27 does) checks every library in a directory the link flags
name with `-L` when that directory is under the current directory, the
module cache or the system's temporary directory, and refuses a static
library with LLVM bitcode in it (`disallowed LTO section ".llvmbc"`):
every static library Rust builds has it. `target/` of the repository is
outside `bindings/go`, and an installed library is under its `PREFIX`, so
this does not arise as documented here; a build of the library under
`/tmp`, or copied inside a module, does. The way out is a directory that
holds only the shared library.

A library built without the asynchronous pool (`cargo build -p
kmipkit-ffi --no-default-features`, see [c-abi.md](c-abi.md)) is used with
the build tag `kmipkit_no_async`: the package then has no `AsyncPool`.

**Go 1.24** is the oldest Go the module accepts (`go.mod`), because
`runtime.AddCleanup`, which frees what a forgotten client holds, appeared in
it; the package is built and tested with Go 1.24.13 and 1.27.4. It uses
nothing outside the standard library.

## The shape

**One method per operation.** `client.Create(ctx, &kmipkit.CreateRequest{...})`
returns a `*kmipkit.CreateResponse` and an error: `Create`, `Get`,
`Encrypt`, `Locate`... The request and the response are Go structures whose
fields are the fields of the operation in the specification, with the
names and the documentation of the Rust structures. A `Client`, a `Pool`
and an `AsyncPool` all have the 66 methods; `Send(ctx, request, response)`
is the one method behind them, for code that holds a request of any
operation.

| Type | What it is | Ended with |
|---|---|---|
| `*Client` | A connection to a server. Goroutines may share it; they take turns. | `Close` |
| `*Pool` | Connections shared by goroutines that send at the same time. | `Close` |
| `*AsyncPool` | Connections for requests that do not hold a thread each. | `Close` |
| `*Attributes` | A list of attributes. | nothing: Go memory |
| `*Item` | An item of a message: a value with its tag, or a structure of items. | nothing: Go memory |
| `*Batch`, `*BatchResults` | Several operations in one message, and their results. | nothing: Go memory |
| `*Listener`, `*Connection` | Where servers connect to, and one that did. | `Close` |
| `*Error` | The details of a failure. | nothing: Go memory |

Everything that is not a connection or a thread is Go memory: requests,
responses, items, attributes and batches are converted to C for the length
of a call, and the C copies are freed (and erased) before it returns.

**Constants are typed and generated.** Every tag is a `Tag`
(`kmipkit.TagUniqueIdentifier`), every enumeration a type of its own whose
values are named after it (`kmipkit.ObjectTypeSymmetricKey`,
`kmipkit.BlockCipherModeGCM`), every mask a type whose bits are combined
with `|` (`kmipkit.CryptographicUsageMaskEncrypt`). They come from the
tables of the specification; nothing of KMIP is written by hand.

## The rules

- **Closing.** A `Client`, `Pool`, `AsyncPool`, `Listener` and `Connection`
  is closed with `Close`, usually deferred. Closing twice does nothing.
  What is not closed is closed when the garbage collector frees it
  (`runtime.AddCleanup`): a safety net, not a plan, since nothing says when
  the collector runs. `Close` waits for a call in progress on the same
  value, and three calls cannot be interrupted (the C ABI has no way to):
  see [Closing what waits](#closing-what-waits).
- **Goroutines.** A `Client` is one connection and carries one request at a
  time; goroutines that share one take turns. A `Pool` lends each goroutine
  a connection of its own. An `AsyncPool` takes requests from any number of
  goroutines at once. A `Listener` can be shared; a `Connection` takes
  turns.
- **Contexts.** Every method that sends takes a `context.Context`. Its
  honest meaning: the context is looked at **before** the request is sent,
  and a call whose context is already done fails at once with the context's
  error, having sent nothing. A request being sent on a `Client` or a `Pool`
  is not interrupted, because the library cannot stop an exchange half-way
  without losing the connection; `Options.Timeout` bounds how long it
  waits. The `AsyncPool` is the exception: there the context is honoured
  while waiting (see below). `nil` is accepted as no context.
- **What a request holds** is read when it is sent; the request can be
  changed and sent again. **What a response holds** is Go memory: it stays
  valid after the client is closed.
- **Secrets.** Key material, plaintexts and private keys are of type
  `kmipkit.Secret`, a `[]byte` that prints as `<redacted>` with every verb
  of `fmt` and encodes as `"<redacted>"` with `encoding/json` (and as text);
  `[]byte(secret)` is the bytes. The passwords of `Options` and
  `ListenerOptions` (`Password`, `PKCS12Password`) are of type
  `kmipkit.SecretText`, a `string` that does the same; `string(password)`
  is the text. An `Item` and an `*Item` print, with every verb, and encode
  in JSON as the library's description, which shows tags, types and values
  but never a byte string, a big integer or a password. `BatchResults`,
  `Batch` and `Pending` print a summary (the operations, how many failed),
  never the messages or the requests and responses they hold: `fmt` prints
  what a structure holds without the methods of its values under a verb
  that does not suit them, which would show a secret. A test fills every
  request and response with a secret by reflection and checks that none
  shows with `%v %+v %#v %s %q %x %X %d`, `fmt.Sprint` or `json.Marshal`.
  The other `[]byte` fields (IVs, correlation values, signatures, MAC
  data) are not secrets, as in the Rust library. Every request and response
  has a `Wipe` method that overwrites its secrets with zeros, because Go
  does not erase what it collects. The library's own copies are erased by
  it, and the C copies the binding makes for a call are erased before they
  are freed.
- **Texts and numbers that C cannot carry** are refused with
  `StatusInvalidArgument`, nothing sent: a text with a zero byte (C would
  end it there and send a shorter one; the error does not quote it, it may
  be a password), a negative size (`MaxMessageSize`, `MaxDepth`, the size
  of a pool) and a negative `Retry` delay. A duration under a millisecond
  is one millisecond (timeouts and `Retry` delays alike), never none or the
  default. The message of a `Refusal` or of a transport's error, only
  shown, keeps a zero byte as U+FFFD.
- **Nil.** The response given to `Send` may be `nil` when only the
  success matters. A `nil` request, also a typed one (`(*GetRequest)(nil)`
  given to `client.Get`), and a typed `nil` response are
  `StatusInvalidArgument`, not a panic.
- **cgo.** No Go pointer is kept by C: requests are copied into C memory for
  the call. The functions C calls back (a trace, a transport, a handler, the
  answer of the asynchronous pool) are reached through a `cgo.Handle`, which
  is deleted when what holds it is closed. A handle is an integer, and is
  never held in a pointer-typed Go value: `shim.c` takes it as a
  `uintptr_t` and makes it the `void *` of C there (the runtime stops the
  program on an "invalid pointer found on stack" otherwise, when it moves a
  stack). The tests use each function that gives one while goroutines
  collect garbage without pause and stacks grow.

## How the fields of an operation look in Go

| In the specification | In Go | Absent |
|---|---|---|
| Unique Identifier | `kmipkit.ID`: `TextID("...")`, and in a batch `IndexID(n)`, `PlaceholderID(...)`, `NameID`, `ReferenceID` | the zero `ID` |
| Data of a cryptographic operation | `kmipkit.OperationData`: `DataBytes(b)`, `DataIndex(n)`, `DataOutputOf(...)` | the zero value |
| Byte String | `[]byte`; `kmipkit.Secret` if it may be secret | `nil` |
| Text String | `string`; `*string` if optional | `nil` |
| Integer, Long Integer, Boolean | `int32`, `int64`, `bool`; a pointer if optional | `nil` |
| Enumeration | its type (`kmipkit.ObjectType`) | `0` |
| Mask | its type; a pointer if optional | `nil` |
| Attributes | `*kmipkit.Attributes` | `nil` |
| Any other structure (Cryptographic Parameters, a managed object, a credential...) | `*kmipkit.Item`, of the tag the field's documentation names | `nil` |
| A list of any of these | a slice | `nil` |

Every response embeds `kmipkit.ResponseInfo`: the message as it arrived
(`RawTTLV`, `RawJSON` or `RawXML`: one of them, the other two `nil`), the
fields with a vendor's tag (`Extensions`), and the attributes the library
could not read when told to keep them (`UnreadAttributes`).

## Attributes

```go
func attributesOfAKey(name string) *kmipkit.Attributes {
	return kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 256).
		AddName(name, kmipkit.NameTypeUninterpretedTextString).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)).
		AddDateTime(kmipkit.TagActivationDate, time.Now().Add(time.Hour))
}
```

`Add` takes any item, built with the functions named after the types
(`Enumeration`, `Mask`, `Integer`, `DateTime`, `Structure`...); `AddInteger`,
`AddText`, `AddBoolean` and the others are shortcuts. The library checks
each attribute against the specification (its type, and whether the version
of KMIP in use has it) when the request is sent; `AddRaw` adds one that is
sent unchecked, for what a server reads its own way. Reading: `Get(tag)` is
the first attribute with the tag, `All(tag)` every one, `Name()` the first
name, `At(n)` and `Len()` the list.

## Items: any structure of KMIP

An `*Item` is a tag, a type and a value, or a tag and the items inside it.
They are built in any order: the library writes the fields of a structure
in the order the specification gives them.

```go
func gcmParameters() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
		kmipkit.Integer(kmipkit.TagTagLength, 16))
}
```

Reading one: `Child(tag)` is the first child with the tag, `Children(tag)`
all of them, `Find(tag)` searches the whole tree; `AsInteger`, `AsText`,
`AsBytes`, `AsEnumeration`, `AsDateTime`... return the value and whether the
item has that type. `Encode` and `Decode` write and read an item in TTLV,
JSON or XML; `ObjectKeyBytes` takes the key material out of a managed
object as a `Secret`.

```go
func keyOf(ctx context.Context, client *kmipkit.Client, id string) (kmipkit.Secret, error) {
	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)})
	if err != nil {
		return nil, err
	}
	defer got.Wipe()
	return kmipkit.ObjectKeyBytes(got.Object, client.Version())
}
```

## Errors

Every failure is an `*kmipkit.Error`. `Kind` is the library's numbered kind
of failure, a `kmipkit.Status`, which is itself an error, so that
`errors.Is` asks for a kind and `errors.As` gives the details:

```go
func explain(err error) {
	var failure *kmipkit.Error
	if !errors.As(err, &failure) {
		log.Print(err)
		return
	}
	switch {
	case errors.Is(err, kmipkit.StatusServer):
		// The server refused: its Result Reason and Result Message.
		log.Printf("refused: %v (%s)", failure.ResultReason, failure.ResultMessage)
	case errors.Is(err, kmipkit.StatusTimeout):
		log.Printf("no answer in time; sent again safely: %v", failure.NothingWasSent)
	default:
		log.Printf("%v", failure)
	}
	if failure.Hint != "" {
		log.Printf("hint: %s", failure.Hint)
	}
}
```

`Message` says what happened and `Hint` what may fix it (a server that
speaks only an older version, a certificate the server rejects...). The C
library writes both with the names of its C interface; the package shows
the Go names instead (`Client.Version` for `kmip_client_version`,
`Options.PoolWait` for `kmip_options.pool_wait_ms`), from a table
`cargo xtask go` generates. A name of the C interface with no Go
counterpart is left as it is.
`NothingWasSent` says the request can be sent again without doing anything
twice; `ConnectionFailure` that the connection is what failed;
`NotInVersion` that the request uses something the version of KMIP in use
does not have. A request the server left pending is `StatusPending`, with
the value to give to `Poll` in `CorrelationValue`. A context that was done
before the call returns the context's own error (`context.Canceled`,
`context.DeadlineExceeded`), not an `*Error`. A secret is never in an
error's text.

## More than the fields of a request

`SendWith(ctx, request, response, options)` sends with a
`*kmipkit.CallOptions`: the *Asynchronous Indicator*, a vendor's fields
(`Extensions`), and `ValuesAsGiven`, which sends enumeration values the
version in use does not define. Three methods look at a request without a
server answering it:

```go
func lookBeforeSending(client *kmipkit.Client, id string) error {
	request := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}
	// What the library would refuse, without sending anything.
	if err := client.ValidateRequest(request, nil); err != nil {
		return err
	}
	// The whole message it would send, as text for a person.
	preview, err := client.PreviewRequest(request, nil)
	if err != nil {
		return err
	}
	fmt.Println(preview)
	return nil
}
```

`SendRaw` sends a request and returns the response payload as an item,
for a response the typed structure cannot hold (a server's own answer).

## Settings

`kmipkit.Options` has every setting of a connection: the server, TLS
(files or PEM in memory, PKCS #12, the server's name, ciphers, the oldest
TLS), HTTPS and its path, the encoding, the versions of KMIP to accept,
timeouts, sizes, a username and password, vendors, how names are written,
what to do with an attribute that cannot be read, when to send again
(`Retry`), and whether a connection is kept. Only `Host` is required; every
zero is the library's default, and
[configuration.md](configuration.md) lists them all and why.

```go
func overHTTPS() (*kmipkit.Client, error) {
	return kmipkit.Connect(&kmipkit.Options{
		Host:     "kms.example.com",
		Port:     9998,
		CAFile:   "ca.pem",
		HTTPS:    true,
		Encoding: kmipkit.EncodingJSON,
		Versions: []kmipkit.Version{kmipkit.Version21},
		Timeout:  10 * time.Second,
		Retry:    &kmipkit.Retry{Attempts: 2, Delay: time.Second},
	})
}
```

`AddCredential` adds a credential the options do not cover (device,
attestation, ticket) to every request from then on.

## Seeing what happens

`Options.Trace` (or `client.SetTrace`) is a function told of every request
and response, as text with the secrets masked, of reconnections, attempts
and failures. It is called on the goroutine that sends (for the
asynchronous pool, on the pool's thread) and must not use the client.
`SetTrace` on a client a pool lent lasts until it is given back, as
everything set on it: the pool lends the connection again with its own
`Options.Trace` (the Rust library's rule for a `PooledClient`).

```go
func traced(options kmipkit.Options) (*kmipkit.Client, error) {
	options.Trace = func(event kmipkit.Event) {
		log.Print(event.Text)
		if event.Kind == kmipkit.EventResponse {
			log.Printf("the server took %v", event.Elapsed)
		}
	}
	return kmipkit.Connect(&options)
}
```

[diagnostics.md](diagnostics.md) says what each event says.

## Batches

```go
func createAndActivate(ctx context.Context, client *kmipkit.Client, attributes *kmipkit.Attributes) (string, error) {
	created := &kmipkit.CreateResponse{}
	batch := kmipkit.NewBatch()
	create := batch.Add(&kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: attributes,
	}, created)
	// The identifier the first item returns, in the same message.
	activate := batch.Add(&kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.IndexID(0)}, nil)
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		return "", err
	}
	if err := results.Err(create); err != nil {
		return "", err
	}
	return created.UniqueIdentifier.Text, results.Err(activate)
}
```

A batch is Go values until it is sent: `Add` cannot fail, and a request the
library cannot write is refused by `SendBatch`. Each `Add` gives a receipt
to ask the result with; the responses given to `Add` are filled. A request
the server did not perform because an earlier one failed is
`StatusNotPerformed`. A batch can be sent again, through any client or an
asynchronous pool.

## Several goroutines: a pool

```go
func withPool(ctx context.Context, options *kmipkit.Options, ids []string) error {
	pool, err := kmipkit.NewPool(options, 4)
	if err != nil {
		return err
	}
	defer pool.Close()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each call takes a connection, sends, and gives it back.
			if _, err := pool.GetAttributes(ctx, &kmipkit.GetAttributesRequest{
				UniqueIdentifier: kmipkit.TextID(id),
			}); err != nil {
				log.Print(err)
			}
		}()
	}
	wg.Wait()
	return nil
}
```

The pool's methods named after operations take a connection for the call.
To send several requests on one connection, `Acquire(ctx)` lends a
`*Client`, given back with its `Close`; `TryAcquire` does not wait. Rust
names these two `get` and `try_get`; in Go they would be the operation
`Get`, so they are `Acquire` and `TryAcquire`. A caller waits for a
connection as long as `Options.PoolWait` says (`StatusPoolTimeout`
then); the context is looked at before waiting. What a pool does when a
connection breaks is in [connections.md](connections.md).

## Without waiting: the asynchronous pool

The library's asynchronous pool advances every request on one thread of its
own: a hundred requests in flight are one thread, not a hundred. In Go,
where a goroutine that waits is cheap, it is used two ways.

**As any sender.** `Send` and the methods named after operations wait for
the answer, and here the context is honoured **while waiting**: when it is
done the call returns the context's error at once. The request is not taken
back (the library cannot recall what it sent); its answer, when it comes,
is dropped, and the response is left as it was. If the answer arrives as the
context ends, whichever is first wins: a call that returns the context's
error has not written the response, and a response that was written is
returned as the result (`nil`, or the request's own error).

**Started, and collected later**, as `net/rpc`'s `Client.Go`: `Go` returns
a `*kmipkit.Pending` at once, and sends it on a channel when the answer
arrives.

```go
func manyAtOnce(pool *kmipkit.AsyncPool, ids []string) error {
	done := make(chan *kmipkit.Pending, len(ids))
	for _, id := range ids {
		request := &kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID(id)}
		if _, err := pool.Go(request, &kmipkit.GetAttributesResponse{}, nil, done); err != nil {
			return err
		}
	}
	for range ids {
		answered := <-done
		if answered.Err != nil {
			return answered.Err
		}
		response := answered.Response.(*kmipkit.GetAttributesResponse)
		fmt.Println(response.UniqueIdentifier.Text, response.Attributes.Len())
	}
	return nil
}
```

The channel must be buffered with room for every request that shares it
(the pool's thread does not wait on it); `nil` makes a channel of one.
`GoBatch` and `SendBatch` do the same for a batch. `Close` waits for every
request given to be answered and delivered. How it maps onto the C ABI: one
`kmip_async_send_with` per request, whose completion callback (on the
pool's thread) finds the `Pending` through a `cgo.Handle`, copies the
answer into Go memory, and sends the `Pending` on its channel.

## What a server sends to the client

A server may send `Put`, `Notify` and `Query` to a client: over a
connection it opens to the client's `Listener`, or over the client's own
connection after the two exchange roles. A `kmipkit.Handler` answers them:

```go
func listen(certificate, key, ca string) error {
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address:         "0.0.0.0:5697",
		CertificateFile: certificate,
		KeyFile:         key,
		CAFile:          ca,
	})
	if err != nil {
		return err
	}
	defer listener.Close()
	handler := &kmipkit.Handler{
		OnPut: func(request *kmipkit.PutRequest) *kmipkit.Refusal {
			fmt.Println("the server gives", request.UniqueIdentifier.Text)
			return nil
		},
	}
	for {
		connection, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer connection.Close()
			if _, err := connection.Serve(handler); err != nil {
				log.Print(err)
			}
		}()
	}
}
```

Each function returns `nil` to accept or a `*kmipkit.Refusal`; a `nil`
function refuses `Put` and `Notify` as not supported and gives the
library's own answer to `Query`. `client.Serve(handler)` serves on the
client's connection until the server gives the roles back.
`kmipkit.Respond(handler, message)` answers one request message, for who
carries the messages another way. What an `OnQuery` answers is kept in C
memory until the next call of the handler (the library reads it after the
function returns), so a long `Serve` does not grow; an answer that cannot
be written in C is refused with General Failure rather than sent half
written.

### Closing what waits

Three calls wait for the other side, and the C ABI has no function to
interrupt them; `Close` on the same value waits for them to return:

| Call | Returns when | `Close` that waits for it |
|---|---|---|
| `Listener.Accept` | something connects to the port | `Listener.Close` |
| `Connection.Serve` | the server closes, gives the roles back, or says nothing for `ListenerOptions.Timeout` (30 s by default; negative: never) | `Connection.Close` |
| `Client.Serve` | the same, with `Options.Timeout` | `Client.Close`, and every other method of the client |

So the timeouts bound how long a `Serve` can make a `Close` wait: keep them
finite where something must stop. `Accept` has no timeout
(`ListenerOptions.Timeout` counts once a server is connected): a program
that stops accepting stops calling `Accept`, or wakes the one in progress by
connecting to `listener.Port()` itself and closing that connection at once
(`Accept` then fails with the handshake), and then calls `Close`.

## Vendors' extensions

A server that is a known product is named in `Options.Vendors`; its tags
and values then have names, are read in responses and are written in
requests. Their constants are generated from the same tables as the Rust
ones (`vendors/`): `kmipkit.CosmianTagCertificateAttributes`,
`kmipkit.CosmianBlockCipherModeGCMSIV`. `VendorTag(product, name)` finds one
by name; `VendorProducts` lists the products the library knows; the range
KMIP leaves to vendors is `TagExtensionFirst`... A vendor's attribute is
added to `Attributes` with `Add`; a vendor's field of a request goes in
`CallOptions.Extensions`, and those of a response are in its `Extensions`.
[vendors.md](vendors.md) is the guide.

```go
func cosmianAsJSON() (string, error) {
	tag, ok := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
	if !ok {
		return "", errors.New("the library does not know the tag")
	}
	naming := &kmipkit.Naming{Vendors: []string{"Cosmian KMS"}, VendorNames: true}
	json, err := kmipkit.EncodeNaming(kmipkit.Structure(tag), kmipkit.EncodingJSON, naming)
	return string(json), err
}
```

## A transport of your own

`kmipkit.ClientOver(transport, version)` makes a client whose messages go
through a `kmipkit.Transport` instead of TLS: a tunnel, a test double. Its
`Exchange` is given one request message in TTLV and returns the whole
response; if the value is also an `io.Closer`, it is closed once, when the
client is.

```go
type loopback struct{ handler *kmipkit.Handler }

// Exchange answers with a handler, as a server that only sends would be
// answered: enough for a test.
func (l loopback) Exchange(request []byte) ([]byte, error) {
	reply, _, err := kmipkit.Respond(l.handler, request)
	return reply, err
}

func overLoopback() (*kmipkit.Client, error) {
	return kmipkit.ClientOver(loopback{&kmipkit.Handler{}}, kmipkit.Version21)
}
```

## How it is made

Nothing of KMIP is written by hand in the package. `cargo xtask go`
generates three files of `bindings/go` from the source `cargo xtask ffi`
reads for the C header (the Rust payloads of the operations, and the tables
of `spec/` and `vendors/`) and from the headers themselves, so the Go types
are always those of the C ABI under them:

| File | What it has |
|---|---|
| `operations_gen.go` | The request and response structures of every operation, their conversion to and from the C structures, their `Wipe`, the methods of the client, the pool and the asynchronous pool, and `NewRequest` and `NewResponse`. |
| `constants_gen.go` | `Tag`, every enumeration and mask as a type with its values, and vendors' tags and values. |
| `hints_gen.go` | Every name of the C ABI (function, per-operation function, structure and field, constant) that has a Go counterpart, and that counterpart, found by rules (`crates/xtask/src/go_hints.rs`): what hints and messages are translated with. |

`cargo xtask go --check` fails in CI if one of them is out of date. The output
is written as `gofmt` writes it, so generating and checking need no Go. The
rest is written once for every operation:

| File | What it has |
|---|---|
| `kmipkit.go` | `Status`, `*Error`. |
| `memory.go` | The arena a call's C memory is taken from and erased and freed with; `ID`, `OperationData`, `Secret`, `SecretText`. |
| `item.go`, `attributes.go` | `Item`, `Attributes`, encoding and decoding. |
| `options.go` | `Options` and what it converts to. |
| `client.go`, `pool.go`, `async.go`, `batch.go` | Sending: alone, from a pool, without waiting, in a batch. |
| `serve.go`, `callbacks.go`, `shim.c` | Listeners, handlers, a transport, traces: the functions C calls back. |
| `names.go` | Names of tags and values, vendors. |

## How it is tested

```bash
cd bindings/go
make test                          # builds the library, the test server and the .pc, then go test ./...
go test -race ./...                # with PKG_CONFIG_PATH=$PWD/.pkgconfig
gofmt -l . && go vet ./...
```

- Without a server: items in every type and encoding, attributes, names,
  statuses, vendors; that no secret prints or encodes, over every request
  and response filled by reflection (`secrets_test.go`); texts with a zero
  byte, nil requests and responses, negative sizes, `Retry` delays, that
  `Item.String` frees what it builds (`review_test.go`,
  `options_internal_test.go`); the handles C holds while goroutines collect
  garbage and stacks grow (`gc_test.go`); that every function of
  `kmipkit.h` is called by the package or listed with the reason it needs
  no wrapper (`abi_test.go`); that hints show Go names (`hints_test.go`);
  that the blocks of Go of this page compile (`docs_test.go`).
- Against the fake servers of the Rust tests (`crates/kmipkit/tests`),
  started by the workspace's program `crates/kmipkit-test-server` (which
  the tests build with `cargo build -p kmipkit-test-server`, or which
  `KMIPKIT_TEST_SERVER` names), over TLS and HTTPS, TTLV and
  JSON, KMIP 2.1 and 3.0: a key's life, every operation crossing to C and
  back, refusals, connection errors, batches, the pool from goroutines, the
  asynchronous pool (a context that ends while it waits, `Close` racing
  calls in flight), a transport and a handler of Go, a listener, a long
  `Serve` that does not grow, a `Serve` ended by its timeout, `SetTrace` on
  a lent client, and that a forgotten client is freed. Without cargo these tests are skipped and the
  others run. The tests fail if they leave an object on the fake server.
- The battery [`verifications/go`](../verifications/go/README.md) runs every
  check of the Rust battery against a real server with this package, and
  gives the same counts.

## Stability

The package follows the C ABI: what is stable there is stable here. Names
come from the specification and from the Rust library and do not change.
The module is versioned with tags `bindings/go/vX.Y.Z`, as Go wants for a
module in a subdirectory.
