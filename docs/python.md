# Python

KMIPKit for Python is the package `kmipkit`, in
[`bindings/python`](../bindings/python). It is the C library of KMIPKit
([`docs/c-abi.md`](c-abi.md)) called through `ctypes`: everything the Rust
library does (every operation of KMIP 2.0, 2.1 and 3.0, TTLV, JSON and XML,
over TLS or HTTPS, batches, pools, the asynchronous pool, what a server sends
to the client, vendors' extensions, a transport of your own) with the names
of Python and none of its own dependencies.

```python
from kmipkit import Attributes, Client, Options
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, ObjectType, Tag

options = Options(
    host="kms.example.com",
    ca_file="ca.pem",
    certificate_file="client.pem",
    key_file="client.key",
)
with Client(options) as client:
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(
            Tag.CRYPTOGRAPHIC_USAGE_MASK,
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
        )
    )
    created = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    print("created", created.unique_identifier)
```

The examples, one program per task, are in
[`bindings/python/examples`](../bindings/python/examples). The verification
battery written with this package is [`verifications/python`](../verifications/python).

## Installing

Python 3.10 or later. The package is pure Python; what it needs at run time is
the C library, `kmipkit_c` (`libkmipkit_c.so`, `libkmipkit_c.dylib`,
`kmipkit_c.dll`), built from this repository:

```bash
cargo build -p kmipkit-ffi --release          # target/release/libkmipkit_c.so
pip install ./bindings/python                 # or: uv pip install ./bindings/python
export KMIPKIT_LIBRARY=$PWD/target/release/libkmipkit_c.so
```

The package is not published yet: its metadata (`pyproject.toml`) is ready
for it.

### Finding the library

The first use of the package loads the library, looking in this order:

1. The path given to `kmipkit.load_library(path)`, if it is called before
   anything else.
2. The path in the environment variable `KMIPKIT_LIBRARY`.
3. A copy inside the package, `kmipkit/_lib/`: where a wheel for one platform
   puts it.
4. The system's loader: `ctypes.util.find_library("kmipkit_c")`, then the
   plain file name (`LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `PATH`).

On Windows the directory of the library is added to the DLL search path, so
that the OpenSSL DLLs next to it are found.

A library built without its asynchronous pool (`--no-default-features`) loads
too: `AsyncPool` then raises `RuntimeError`.

### Wheels

A wheel for one platform is the package with the library in
`src/kmipkit/_lib/` before it is built: `hatchling` includes that directory
(it is in `.gitignore`), and step 3 above finds it. The repository builds no
wheel yet; whoever publishes builds the library per platform, copies it there
and runs `python -m build --wheel` with the platform tag.

## A first program

[`examples/connect.py`](../bindings/python/examples/connect.py) connects and
asks the server what it offers:

```python
from kmipkit import Client, Options, value_name
from kmipkit.constants import QueryFunction, Tag

with Client(Options(host="kms.example.com", ca_file="ca.pem")) as client:
    print("speaking KMIP", client.version >> 8, ".", client.version & 0xFF)
    answer = client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
    for operation in answer.operations or ():
        print(value_name(Tag.OPERATION, operation))
```

## The shape

| Python | What it is | C |
|---|---|---|
| `Client(options)` | One connection, made at once. A context manager. | `kmip_client` |
| `client.create(...)`, `client.get(...)`... | One method per operation, keyword arguments named as the fields of the specification. | `kmip_create`... |
| `operations.CreateRequest`, `CreateResponse`... | The request (a dataclass) and the response (a frozen dataclass) of each operation. | `kmip_create_request`... |
| `client.send(request, call)` | Sends any request; the response has the type of the request's. | `kmip_send_with` |
| `Attributes` | The attributes of an object: a list of items. | `kmip_attributes` |
| `Item` | Any structure of KMIP that is not a field of a request. | `kmip_item` |
| `KmipError` and its subclasses | Every failure. | `kmip_status`, `kmip_error` |
| `Options`, `Retry`, `Vendor` | How to connect. | `kmip_options` |
| `Batch`, `BatchResults` | Several operations in one message. | `kmip_batch` |
| `Pool` | Connections shared by threads. | `kmip_pool` |
| `AsyncPool` | The same for `asyncio`. | `kmip_async_pool` |
| `Handler`, `Listener`, `respond` | What a server sends to the client. | `kmip_handler`, `kmip_listener` |
| `kmipkit.constants` | Every tag, enumeration and mask of the specification, and the library's own numbers. | `KMIP_*` |
| `kmipkit.vendors` | The tags and values of each vendor KMIPKit knows. | `kmip_vendor_tag` |

The names are those of the Rust library: `client.re_key`, `Pool.get`,
`Pool.try_get`, `client.validate_request`, `client.preview_request`. The
operation *Import* is `client.import_` (`import` is a keyword of Python).

## The rules

- **Closing.** A `Client`, `Pool`, `AsyncPool`, `Listener` and `Connection`
  is closed by its `with` block or by `close()`. `close()` waits for the calls
  in progress on it in other threads; a call that starts afterwards raises
  `ValueError`. A `Pool` gives back the clients it lent first, and what a
  `get` in progress obtains. A `Listener`'s `close` waits for an `accept` in
  progress, which returns only when someone connects: the C library cannot
  interrupt it. Whatever is not closed is closed when the garbage collector
  frees it (`weakref.finalize`), or when the interpreter exits, unless a
  thread is still in a call on it then: it is left to the end of the process
  rather than freed under that call. A program should not count on it.
- **Threads.** A `Client` is one connection and serves one request at a time:
  two threads that share one wait for each other. To work from several
  threads, a `Pool` lends each its own client. An `AsyncPool` can be used
  from several threads and event loops at once; it cannot be closed from a
  function that runs on its own thread (`RuntimeError`: it would wait for
  itself).
- **Callbacks.** A function the library calls during a call (a trace, a
  `Transport`, a `Handler`) cannot use or close the object that is calling
  it: that raises `RuntimeError`. It runs on the thread of the call.
- **Values** are checked before they reach C: a number out of the range of
  its C type (a port above 65535, an Integer of more than 32 bits, a negative
  Interval) raises `ValueError`; a value of the wrong type (`"no"` for a
  boolean, an `int` for bytes) raises `TypeError`; a text with a zero byte
  raises `ValueError`. Each error names the field. Bytes are given as
  `bytes`, `bytearray` or `memoryview`.
- **What a request holds** is read when it is sent; the request can be
  changed and sent again. **What a response holds** is copied into Python
  when it arrives: it stays valid after the client is closed.
- **Secrets.** Key material, plaintexts, passwords and private keys are left
  out of `repr()`: the fields of responses and options that hold them are
  declared with `repr=False`, and an `Item`'s `repr` shows its tag and type,
  never its value (`describe()` replaces byte strings and passwords with their
  size). The bytes of a request are copied into memory the library reads and
  erased right after the call, even when the request turns out to be wrong;
  a `bytearray` or `memoryview` is copied there without another copy in
  Python. Python's own `bytes` cannot be
  erased: a program that must erase a key from memory keeps it in a
  `bytearray` and clears it itself.
- **The library's own copy** of a secret is erased by it, as for any user of
  the C ABI.

## How the fields of an operation look in Python

The fields are those of the specification, in snake case; each request and
response dataclass says what each field is in its docstring.

| Field of KMIP | In a request | In a response |
|---|---|---|
| *Unique Identifier* | `str`, or `Id.placeholder()`, `Id.index(n)`, `Id.reference(text)`, `Id.name(text)` | `str` (or an `Id` for those forms) |
| A number, an enumeration, a mask | `int` (the enumerations of `constants` are `IntEnum`/`IntFlag`); 0 or None is "not given" | `int`, or `None` if absent |
| A boolean | `bool`, or `None` for "not given" | `bool` or `None` |
| Text | `str` | `str` or `None` |
| Bytes (*Data*, *IV*...) | `bytes`; *Data* can also be `DataSource.output_of(...)` in a batch | `bytes` or `None` |
| *Attributes* | `Attributes` | `Attributes` |
| A structure (*Cryptographic Parameters*...) | `Item` | `Item` |
| The object (*Symmetric Key*, *Certificate*...) | `Item` | `Item` |
| Several of one | a sequence | a `tuple` |

```python
from kmipkit import Client, DataSource, Id, Item, operations
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm, Tag


def encrypt(client: Client, key: str, data: bytes) -> bytes | None:
    parameters = Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
    )
    encrypted = client.encrypt(unique_identifier=key, cryptographic_parameters=parameters, data=data)
    return encrypted.data


# A request built first, to send, preview or validate later.
request = operations.GetRequest(unique_identifier=Id.name("backups"))
in_a_batch = operations.EncryptRequest(unique_identifier=Id.placeholder(), data=DataSource.index(0))
```

## Attributes

`Attributes` is a list of items, each an attribute. Its `add_*` methods check
the attribute against the specification (that it has that type) and return the
list, so that they chain; that the KMIP version of the connection has it is
checked when the request is sent (`InvalidRequest`, `is_not_in_version`):

```python
from kmipkit import Attributes, Item
from kmipkit.constants import CryptographicAlgorithm, Tag

attributes = (
    Attributes()
    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .add_name("backups")
    .add_text(Tag.OBJECT_GROUP, "finance")
)
# Not checked: an attribute of a later version, or one a server reads its own way.
attributes.add_raw(Item.text(Tag.ROTATE_NAME, "next"))

assert Tag.OBJECT_GROUP in attributes and len(attributes) == 5
group = attributes.get(Tag.OBJECT_GROUP)
print(group.get_text() if group is not None else None, attributes.name)
```

What a response returns (`client.get_attributes(...).attributes`) reads the
same way: `get(tag)`, `get_all(tag)`, iteration, `tag in attributes`.

## Items: any structure of KMIP

An `Item` is a tag, a type and a value, or other items inside: anything the
specification defines. It is built with a constructor per type and read with a
getter per type, which returns `None` if the item is not of that type:

```python
from kmipkit import Item, mask_describe
from kmipkit.constants import Encoding, ItemType, PaddingMethod, Tag

parameters = Item.structure(
    Tag.CRYPTOGRAPHIC_PARAMETERS,
    Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
    Item.integer(Tag.SALT_LENGTH, 32),
)
salt = parameters.child(Tag.SALT_LENGTH)
assert salt is not None and salt.get_integer() == 32 and salt.type == ItemType.INTEGER
for child in parameters:
    print(child.tag, child.value)
print(parameters.describe())                          # what the trace shows
as_json = parameters.encode(Encoding.JSON)            # in any of the three encodings
assert Item.decode(as_json, Encoding.JSON) == parameters
print(mask_describe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 12))  # "Encrypt | Decrypt"
```

- `Item.structure(tag, *children)` and `item.add(*children)` copy what they
  are given: the children can still be used.
- What is read from an item (`item[0]`, `child`, `find`, iterating) or from
  `Attributes` (`attributes[0]`, `get`, iterating) is a copy: changing it does
  not change its parent, and changing the parent does not change it.
- `==` compares tag, type and value all the way down.
- An item is always true (`if parent.child(tag):` means "if there is one"),
  even a structure with nothing in it.
- `Item.unique_identifier(tag, text, version)` writes an identifier as the
  KMIP version of the connection does (a Text String before 3.0, an
  Identifier from 3.0): inside an item the library cannot know which.
- `object.key_bytes(version)` gives the key of a managed object, whatever the
  format the server sent it in.

## Errors

Every failure raises a `KmipError`, of the subclass of its kind:

| Subclass | `kind` (`Status`) | What happened |
|---|---|---|
| `ConfigurationError` | `CONFIGURATION` | A setting cannot be used: a certificate that cannot be read... Nothing was sent. |
| `ConnectionFailure` | `CONNECTION` | The connection could not be opened, or was lost. |
| `TimeoutFailure` | `TIMEOUT` | The server did not answer in time. |
| `TlsError` | `TLS` | The TLS handshake failed. |
| `InvalidRequest` | `INVALID_REQUEST` | The request is not one KMIP allows in the version of the connection. Nothing was sent. |
| `InvalidResponse` | `INVALID_RESPONSE` | The response cannot be read as KMIP. |
| `ServerError` | `SERVER` | The server answered with a failure: `result_status`, `result_reason`, `result_message`. |
| `Pending` | `PENDING` | The server will do it later: `correlation_value` is for *Poll* and *Cancel*. |
| `NotPerformed` | `NOT_PERFORMED` | In a batch, a request not performed because an earlier one failed. |
| `PoolTimeout` | `POOL_TIMEOUT` | No connection of the pool was free in time. |
| `NoCommonVersion` | `NO_COMMON_VERSION` | The server speaks none of the versions asked for. |
| `HttpError` | `HTTP` | The HTTPS exchange failed. |
| `InvalidArgument` | `INVALID_ARGUMENT` | A value given to the library is not valid. |
| `InternalError` | `INTERNAL` | A bug of the library. |

Every error has `message`, `kind`, `hint` (what may fix it, or `None`),
`nothing_was_sent`, `is_connection_failure` and `is_not_in_version`; `str()`
gives the kind, the message, the reason and the hint. The errors can be
pickled.

The library writes its messages and hints for C. Where they name something of
the C ABI, the exception names what Python has instead: `kmip_locate` is
`Client.locate`, `kmip_client_version` is `Client.version`,
`kmip_options.pool_wait_ms` is `Options.pool_wait_ms`,
`KMIP_UNREADABLE_ATTRIBUTES_KEEP` is `UnreadableAttributes.KEEP`. The table
is generated (`_names.py`, below); a name Python has no equivalent of stays
as it is. `kmipkit.errors.in_python` does the same to any text.

```python
from kmipkit import Client, KmipError, ServerError
from kmipkit.constants import ResultReason


def find(client: Client, key: str) -> bytes | None:
    try:
        return client.get(unique_identifier=key).object.key_bytes(client.version)
    except ServerError as refused:
        if refused.result_reason == ResultReason.ITEM_NOT_FOUND:
            return None
        raise
    except KmipError as error:
        print(error.kind.name, error.message, error.hint)
        raise
```

## More than the fields of a request

`Call` says what a request is sent with besides its fields; every method takes
it as `call=`:

```python
from kmipkit import Call, Client, Item, Pending
from kmipkit.constants import AsynchronousIndicator


def later(client: Client, key: str, vendor_field: Item) -> None:
    call = Call(
        asynchronous=AsynchronousIndicator.OPTIONAL,  # the server may do it later
        extensions=[vendor_field],                    # a vendor's fields, after the request's
        values_as_given=True,                         # enumerations sent unchecked
    )
    try:
        client.destroy(unique_identifier=key, call=call)
    except Pending as pending:
        client.poll(asynchronous_correlation_value=pending.correlation_value)
```

`client.send_raw(request)` returns the payload of the response as an `Item`
without reading it, for a server that does not answer as KMIP says.
`client.validate_request(request)` says whether the request can be written in
the version of the connection, and `client.preview_request(request)` shows the
message that would be sent; neither sends anything.

## Settings

`Options` has every setting of `kmip_options`; what is 0, empty or `None` is
the default of the library, which
[`docs/configuration.md`](configuration.md) lists. Durations are in
milliseconds (`timeout_ms`); a negative one waits for ever.

```python
from kmipkit import Options, Retry, Vendor
from kmipkit.constants import Encoding, Operation, Version

options = Options(
    host="kms.example.com",
    port=9998,
    https=True,
    encoding=Encoding.JSON,
    versions=[Version.V2_1],          # this version, without asking
    ca_file="ca.pem",
    pkcs12=open("client.p12", "rb").read(),
    pkcs12_password="secret",
    timeout_ms=10_000,
    retry=Retry(attempts=3, delay_ms=100, also=[Operation.ENCRYPT]),
    vendors=[Vendor("Cosmian KMS", (5, 30, 0))],
)
print(options)                         # the password and the archive are not printed
```

A client's settings can change after it connected: `add_credential`,
`add_vendor`, `set_unreadable_attributes`, `set_trace`.

## Seeing what happens

`trace` is a function given every `Event`: a request or a response (with the
message as text, without its secrets), a reconnection, a retry, a failure. It
runs on the thread that uses the client (or the pool's thread). Its `text`,
`error` and `hint` name things as Python does, like the errors (see
[Errors](#errors)):

```python
import logging

from kmipkit import Client, Event, Options

log = logging.getLogger("kmip")


def trace(event: Event) -> None:
    log.debug("%s", event.text)


client = Client(Options(host="kms.example.com", trace=trace))
```

An exception raised by the trace function does not reach the client: Python
reports it as an unraisable exception and the request goes on.

## Batches

```python
from kmipkit import Attributes, Batch, Client, Id
from kmipkit.constants import BatchErrorContinuationOption, CryptographicAlgorithm, ObjectType, Tag


def create_and_activate(client: Client) -> str:
    batch = Batch(error_continuation=BatchErrorContinuationOption.STOP)
    created = batch.create(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    )
    batch.activate(unique_identifier=Id.placeholder())  # the object of the previous one
    results = client.send_batch(batch)
    return str(results.get(created).unique_identifier)  # raises the error of that request
```

A batch is a list of requests: `batch.add(request)` or the method of the
operation return a `Receipt`, which `results.get(receipt)` takes to give that
request's response, typed, or raise its error; `results.error(receipt)` gives
the error without raising. `results.raw_ttlv` (`raw_json`, `raw_xml`) is the
response message as it arrived.

## Several threads: a pool

```python
from concurrent.futures import ThreadPoolExecutor

from kmipkit import Options, Pool

with Pool(Options(host="kms.example.com", pool_wait_ms=5_000), 4) as pool:

    def fetch(key: str) -> object:
        with pool.get() as client:   # waits for a free connection; closing gives it back
            return client.get(unique_identifier=key).object

    with ThreadPoolExecutor(8) as threads:
        objects = list(threads.map(fetch, ["key-1", "key-2"]))
```

`pool.try_get()` returns `None` instead of waiting. Closing the pool closes
the clients it lent first.

## Without waiting: the asynchronous pool

```python
import asyncio

from kmipkit import AsyncPool, Options


async def fetch_all(keys: list[str]) -> list[object]:
    async with await AsyncPool.connect(Options(host="kms.example.com"), 4) as pool:
        responses = await asyncio.gather(*(pool.get(unique_identifier=key) for key in keys))
        return [response.object for response in responses]
```

Every operation is a coroutine of the pool, as `send` and `send_batch` are.
A request is handed to the pool's own thread, which sends it and reads the
answer while every other request advances; the answer is converted there and
given to the event loop that awaits it (`loop.call_soon_threadsafe`). Nothing
of the event loop is blocked meanwhile.

- A coroutine that is cancelled does not cancel the request: it is still sent
  and answered, and the answer is dropped.
- If the answer cannot be read, the awaiting coroutine gets the exception.
- If the event loop is closed while requests are in flight, their answers are
  dropped; nothing is left registered.
- `aclose()` (or the end of `async with`) waits for every request in flight,
  on another thread; `close()` does the same blocking.

## What a server sends to the client

A server sends *Put*, *Notify* and *Query* to the client: over a connection it
opens to a `Listener`, or over the client's own connection after exchanging
roles (`client.serve(handler)`). The client answers with a `Handler`:

```python
from kmipkit import Handler, Listener, ListenerOptions, Refusal
from kmipkit.constants import ResultReason, Tag
from kmipkit.operations import PutRequest


class Keys(Handler):
    def on_put(self, request: PutRequest) -> None:
        if request.object is None or request.object.tag != Tag.SYMMETRIC_KEY:
            raise Refusal(ResultReason.INVALID_FIELD, "only symmetric keys")
        print("received", request.unique_identifier)


options = ListenerOptions(
    address="0.0.0.0:5697", certificate_file="listener.pem", key_file="listener.key", ca_file="ca.pem"
)
with Listener(options) as listener, listener.accept() as server:
    print("a server connected from", server.peer)
    server.serve(Keys())
```

A method the handler does not define is refused as not supported (*Put*,
*Notify*) or answered by the library (*Query*). Any other exception the
handler raises is answered as *General Failure* with a fixed message: its
text is not sent to the server, which might learn from it what it should not;
it is logged to the logger `kmipkit`. A `Refusal`'s message is sent as text
(a zero byte becomes a space), and a reason that is not a number of 32 bits
becomes *General Failure*. Whatever happens in the handler, the library gets
a defined answer. `respond(handler, message)` answers one message given as bytes, for
a program that receives them its own way.

## Vendors' extensions

`kmipkit.vendors` has a class per vendor KMIPKit has tables for, with its
product name, its tags and the values it adds to enumerations; the functions
`vendor_tag`, `vendor_value`, `vendor_product` and `vendor_products` look them
up by name. A vendor's item is built like any other:

```python
from kmipkit import Attributes, Item, Options, Vendor
from kmipkit.constants import ExtensionNames, Tag
from kmipkit.vendors import Cosmian

subject = Item.structure(
    Cosmian.Tag.CERTIFICATE_ATTRIBUTES, Item.text(Tag.CERTIFICATE_SUBJECT_CN, "web")
)
attributes = Attributes().add_item(subject)
options = Options(
    host="kms.example.com",
    vendors=[Vendor(Cosmian.PRODUCT)],
    extension_names=ExtensionNames.BY_NAME,   # write its items by name in JSON and XML
)
```

## A transport of your own

`Client.over(transport, version)` makes a client that hands each message to an
object with a method `exchange(request: bytes) -> bytes`: to carry KMIP over
something the library does not have. An exception raised by `exchange` fails
that request as a connection failure (`ConnectionFailure`). A method
`close()`, if the object has one, is called when the client is closed.

```python
from collections.abc import Callable

from kmipkit import Client
from kmipkit.constants import Version


class Tunnel:
    """Carries each message over a channel of the program's own."""

    def __init__(self, send: Callable[[bytes], bytes]) -> None:
        self.send = send

    def exchange(self, request: bytes) -> bytes:
        return self.send(request)  # the whole response message, in TTLV


def through(send: Callable[[bytes], bytes]) -> Client:
    return Client.over(Tunnel(send), Version.V2_1)
```

## How it is made

Nothing of KMIP is written by hand in the package. `cargo xtask python`
generates five modules of `bindings/python/src/kmipkit` from the C headers
(which are generated themselves) and the tables of the specification:

| Module | What it has | From |
|---|---|---|
| `_ffi.py` | The structures, the types of the functions and the signature of every exported function, for `ctypes`. | `crates/kmipkit-ffi/include/*.h` |
| `constants.py` | `Tag`, every enumeration and mask, and the library's numbers (`Status`, `Encoding`, `Version`...). | `spec/`, `kmipkit.h` |
| `vendors.py` | A class per vendor. | `vendors/` |
| `operations.py` | The request and response dataclasses of every operation, and the methods of the client, the asynchronous pool and the batch. | the headers and `crates/kmipkit-ffi/src/generated.rs` |
| `_names.py` | What Python calls each function, structure, field and constant of the headers, for the messages and hints of the library: a function is the public method that calls it (directly or through private helpers), a structure the class of the same name. | the headers and the modules written by hand |

`cargo xtask python --check` fails if one of them is out of date. The rest
(the client, items, errors, the conversion of a field to and from C) is
written once for every operation, driven by the kind of each field the
generated modules declare.

## How it is tested

```bash
cd bindings/python
uv venv && uv pip install -e . pytest ruff mypy
.venv/bin/pytest                    # builds the library and kmipkit-test-server with cargo if needed
# or, with both already built: KMIPKIT_LIBRARY=... KMIPKIT_TEST_SERVER=... .venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy
```

- `tests/test_offline.py`: every function of the C header is used by the
  package (or listed with the reason it needs no wrapper), the generated
  operations match the C structures, items in every type and encoding,
  attributes, vendors, names, that secrets are not printed, and that hints
  name what Python has.
- `tests/test_server.py`: the fake servers of the Rust tests
  (`crates/kmipkit/tests`), run by the workspace program
  `kmipkit-test-server` that the tests of every binding share, over TLS
  and HTTPS, TTLV and JSON, KMIP 2.1 and 3.0:
  operations, refusals, batches, the pool from threads, the asynchronous pool,
  a transport and a handler of Python, a listener. Without `cargo` these tests
  are skipped.
- `tests/test_safety.py`: what must never happen: an item or attribute read
  before its parent grows, the answer to *Query* freed before it is read, a
  borrower's trace after the loan, closing under a call in progress (pools,
  listeners, at the exit of the interpreter), callbacks that use or close
  their caller, handlers and transports that fail in any way, numbers out of
  range, secrets printed or left unerased, objects that refer to themselves
  through their callbacks. What could crash runs in a new interpreter.
  Warnings fail the suite.
- `tests/test_docs.py`: the Python blocks of this page and of the package's
  README are type-checked.
- The battery [`verifications/python`](../verifications/python) runs every
  check of the Rust battery against a real server, with this package.

## Stability

The package follows the C ABI: what is stable there is stable here. Names
come from the specification and from the Rust library, and do not change.
`kmipkit._ffi` and the other modules whose name starts with `_` are not part
of the interface.
