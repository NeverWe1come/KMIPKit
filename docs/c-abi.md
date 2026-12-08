# The C ABI

KMIPKit can be used from C, and from any language that can call C, through
the library `kmipkit_c` and the header `kmipkit.h`. Everything the Rust
library does is there: every operation of KMIP 2.0, 2.1 and 3.0, every
setting of a connection, pools, batches, traces, vendors' extensions, the
requests a server sends to the client, and requests that do not block.

This document is the guide. The header is the reference: every function,
structure and field is documented there, and it is generated from the Rust
source, so it is always what the library exports. Why the ABI has this shape
is in [decision 0019](decisions/0019-the-c-abi.md).

| | |
|---|---|
| Crate | [`crates/kmipkit-ffi`](../crates/kmipkit-ffi) |
| Headers | `crates/kmipkit-ffi/include/kmipkit.h` (includes `kmipkit_operations.h` and `kmipkit_constants.h`) |
| Library | `libkmipkit_c.so` / `.dylib` / `kmipkit_c.dll`, and `libkmipkit_c.a` |
| Examples | [`crates/kmipkit-ffi/examples`](../crates/kmipkit-ffi/examples/README.md), one per task, the same ones Rust has |
| Verification of a server | [`verifications/c`](../verifications/c/README.md), the same battery as `verifications/rust` |

## Building and linking

Installed, the library is found with pkg-config:

```bash
make -C crates/kmipkit-ffi install PREFIX=/usr/local
```

```bash
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit)
```

`make install` builds the library for release and installs the three
headers, the shared library with its version in its name
(`libkmipkit_c.so.0.1.0`, which programs look for as `libkmipkit_c.so.0`),
the static one and `kmipkit.pc`. `PREFIX`, `LIBDIR`, `INCLUDEDIR` and
`DESTDIR` say where; `make uninstall` removes it. To link the static
library, `pkg-config --static` adds what it needs (OpenSSL and the system's
libraries).

Without installing, from the repository:

```text
cargo build --release -p kmipkit-ffi
cc -std=c11 program.c -I crates/kmipkit-ffi/include \
   -L target/release -lkmipkit_c -Wl,-rpath,$PWD/target/release
```

On Windows `cargo build` gives `kmipkit_c.dll` and its import library
`kmipkit_c.dll.lib`; the `CMakeLists.txt` of the examples shows how a
program is built with them.

The library needs OpenSSL, like the Rust one
([decision 0008](decisions/0008-tls-with-openssl.md)). The header is C99,
and a C++ program (C++11 or later) includes it as it is: the `_INIT` macros
and the functions written in the header are valid in both.

Built with `--no-default-features` (`make FEATURES=""`), the library has no
`kmip_async_*` functions and no tokio. A program that uses such a library
defines `KMIP_NO_ASYNC` before including the header, which then declares
none of them.

## A first program

```c
static int first_program(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "kms.example.com";
    options.ca_file = "ca.pem";
    options.certificate_file = "client.pem";
    options.key_file = "client.key";

    kmip_error *error = NULL;
    kmip_client *client = NULL;
    if (kmip_connect(&options, &client, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        kmip_error_free(error);
        return 1;
    }

    /* An AES key of 256 bits. */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response response;
    kmip_status status = kmip_create(client, &request, &response, &error);
    kmip_attributes_free(attributes);
    if (status == KMIP_STATUS_OK) {
        printf("created %s\n", response.unique_identifier.text);
        kmip_response_free(&response);
    } else {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        kmip_error_free(error);
    }
    kmip_client_free(client);
    return status == KMIP_STATUS_OK ? 0 : 1;
}
```

## The shape

**One function per operation.** `kmip_<operation>(client, &request,
&response, &error)`: `kmip_create`, `kmip_get`, `kmip_encrypt`,
`kmip_locate`... The request is a structure the caller fills; the response
is a structure the library fills. Their fields are the fields of the
operation in the specification, with the names and the documentation of the
Rust structures (`kmipkit::protocol::operations`).

**A handle only where a structure cannot do.**

| Handle | What it is | Freed with |
|---|---|---|
| `kmip_client` | A connection to a server. | `kmip_client_free` |
| `kmip_pool` | Connections shared by several threads. | `kmip_pool_free` |
| `kmip_async_pool` | Connections for requests that do not block. | `kmip_async_pool_free` |
| `kmip_attributes` | A list of attributes. | `kmip_attributes_free` |
| `kmip_item` | An item of a message: a value with its tag, or a structure of items. | `kmip_item_free` |
| `kmip_batch`, `kmip_batch_results` | Several operations in one message, and their results. | `kmip_batch_free`, `kmip_batch_results_free` |
| `kmip_listener`, `kmip_connection` | Where servers connect to, and one that did. | `kmip_listener_free`, `kmip_connection_free` |
| `kmip_error` | The details of a failure. | `kmip_error_free` |

## The rules

They are few and have no exceptions; the header states them at its top.

1. **A structure the caller fills starts from its `_INIT` macro**, which
   sets its size and leaves the rest at zero: `KMIP_GET_REQUEST_INIT`,
   `KMIP_OPTIONS_INIT`. The size is how a program compiled against an older
   header keeps working with a newer library.
2. **Zero or null means "not given"**: the default of the library, or an
   optional field that is absent.
3. **What the caller gives is only read during the call.** Nothing is kept:
   a request, its texts and its attribute list can be freed as soon as the
   function returns (even `kmip_async_*`, which copies what it needs).
   The exceptions say so in their name or documentation: `kmip_item_add`
   and `kmip_attributes_add_item` take the item given, and the functions of
   a trace, a transport or a handler must stay valid while they are in use.
4. **What the library gives belongs to an object the caller frees.** The
   fields of a response belong to the response: one `kmip_response_free`
   frees everything they point to. A `kmip_buffer` is freed with
   `kmip_buffer_free`, a `char *` with `kmip_string_free`. A `const`
   pointer returned by a getter belongs to the object it was got from.
5. **Every `_free` accepts null.** Memory that may hold a secret (a key, a
   plaintext, a password) is erased before it is freed
   ([secrets.md](secrets.md)).
6. **Text is UTF-8 and ends with a zero byte.** Bytes are a pointer and a
   length (`kmip_bytes`).
7. **One thread at a time** for a client, a batch, a connection, an item
   and a list of attributes. A pool, an asynchronous pool and a listener
   can be shared between threads.

## How the fields of an operation look in C

| In the specification | In C | Absent when |
|---|---|---|
| *Unique Identifier* | `kmip_id` (`.text` is the identifier) | `.text` is null |
| Text String | `const char *` | null |
| Byte String | `kmip_bytes` (`.data`, `.len`) | `.data` is null |
| Enumeration | `uint32_t`, a `KMIP_<ENUMERATION>_<VALUE>` | 0 |
| Integer, Long Integer, Interval, Date Time, Boolean (required) | `int32_t`, `int64_t`, `uint32_t`, `int64_t`, `bool` | — |
| the same, optional | a pointer to one | null |
| Bit mask, optional | `const uint32_t *` | null |
| Attributes | `const kmip_attributes *` | null |
| *Data* of a cryptographic operation | `kmip_data` (`.data`, `.len`) | `.data` is null |
| Any other structure, an object, one attribute | `const kmip_item *` | null |
| Several of something | a list: `.items`, `.count` | `.items` is null |

A response has the same shape, and besides its fields: `raw_ttlv`,
`raw_json`, `raw_xml` (the message as it arrived), `extensions` (the fields
with a vendor's tag) and `unread_attributes`.

An identifier is almost always the text a server returned. The other forms
the specification allows are the other kinds of `kmip_id`:
`KMIP_ID_PLACEHOLDER` (the object of the previous operation of a batch),
`KMIP_ID_INDEX`, and in KMIP 3.0 `KMIP_ID_REFERENCE` and `KMIP_ID_NAME`.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = id;
request.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;

kmip_get_response response;
if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
    /* The object is an item: a Symmetric Key, a Certificate... */
    kmip_buffer key = {0};
    if (kmip_object_key_bytes(response.object, kmip_client_version(client), &key, NULL) ==
        KMIP_STATUS_OK) {
        printf("%zu bytes of key\n", key.len);
        kmip_buffer_free(&key);
    }
    kmip_response_free(&response);
}
```

## Attributes

An attribute is a value with the tag that says which attribute it is. A
list is built with the tag and the value:

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_name(attributes, "payments-2026", 0);
kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true);
kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, 1798761600);
```

The library checks each attribute against the specification (its type, and
whether the version of KMIP in use has it) when the request that carries the
list is read, before anything is sent: a mistake is
`KMIP_STATUS_INVALID_REQUEST` with a message that names the attribute.

An attribute given with `kmip_attributes_add_raw` is the exception: it is
sent as it is, unchecked. It is for what a server accepts and KMIP does not
say (an attribute written as another version writes it, a value of an
enumeration the version in use does not have), and for testing servers.

A vendor's attribute is an *Attribute* structure, given with
`kmip_attributes_add_item`: its *Vendor Identification*, its *Attribute
Name* and its *Attribute Value*.

A list in a response is read with `kmip_attributes_get` (by tag),
`kmip_attributes_count` and `kmip_attributes_at`, which return items:

```c
kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
request.unique_identifier.text = id;
kmip_get_attributes_response response;
if (kmip_get_attributes(client, &request, &response, &error) == KMIP_STATUS_OK) {
    uint32_t state = 0;
    if (kmip_item_get_enumeration(kmip_attributes_get(response.attributes, KMIP_TAG_STATE),
                                  &state) &&
        state == KMIP_STATE_ACTIVE) {
        puts("the key is active");
    }
    kmip_response_free(&response);
}
```

## Items: any structure of KMIP

A field that is a structure is given as an item, built with its tag and the
items inside it. This is what makes the ABI complete: there is nothing in
the protocol that cannot be written this way.

```c
/* AES-GCM with a tag of 16 bytes. */
kmip_item *parameters = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
bool built = true;
built &= kmip_item_add(parameters, kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE,
                                                         KMIP_BLOCK_CIPHER_MODE_GCM));
built &= kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16));

kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
request.unique_identifier.text = id;
request.cryptographic_parameters = parameters;
request.data.data = (const uint8_t *)"attack at dawn";
request.data.len = 14;

kmip_encrypt_response response;
if (built && kmip_encrypt(client, &request, &response, &error) == KMIP_STATUS_OK) {
    printf("%zu bytes of ciphertext\n", response.data.len);
    kmip_response_free(&response);
}
kmip_item_free(parameters);
```

`kmip_item_add` takes the item it is given, whatever happens, and returns
whether it was added: the calls can be nested and checked once.

An item is read with `kmip_item_tag`, `kmip_item_type`, `kmip_item_child`
(by tag), `kmip_item_find` (by tag, at any depth), `kmip_item_at` and the
`kmip_item_get_*` functions. `kmip_item_describe` writes one as text for a
person, and `kmip_item_encode` / `kmip_item_decode` convert between an item
and TTLV, JSON or XML.

The items inside a structure can be added in any order: the library writes
them in the order of the specification.

The item of a structure must be the one the version of KMIP in use
expects. It is only different between versions for the few fields whose
type changed in KMIP 3.0: an identifier inside a structure is a Text String
in 2.x and an Identifier in 3.0, and `kmip_item_unique_identifier` builds
the right one from the version `kmip_client_version` says.

Some items that are often needed:

| What | How |
|---|---|
| An *Attribute Reference* (the fields of Get Attributes, Delete Attribute...) | `kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, KMIP_TAG_STATE)`: an enumeration whose value is the tag of the attribute |
| A bit mask | `kmip_item_mask(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN)` |
| The identifier of a key inside *Encryption Key Information* | `kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, id, kmip_client_version(client))` |

`kmip_tag_name` and `kmip_value_name` give the names the specification
uses, for messages to a person: `kmip_value_name(KMIP_TAG_STATE,
KMIP_STATE_ACTIVE)` is `"Active"`. (A trace, a preview and
`kmip_item_describe` write the names of the JSON and XML encodings instead:
`SymmetricKey`.) `kmip_mask_describe` names every bit of a mask
(`"Encrypt | Decrypt"`). `kmip_tag_in_version` says whether a version of KMIP has a
tag, `kmip_vendor_product` the full name of a product the library has the
extensions of, and `kmip_library_version` the version of the library.

## Errors

A function that can fail returns a `kmip_status`. Its last parameter, which
may be null, receives the details.

| Status | Means | Was anything sent? |
|---|---|---|
| `KMIP_STATUS_OK` | It worked. | |
| `KMIP_STATUS_CONFIGURATION` | The settings cannot work: a file that is not there, a certificate that cannot be read. | No |
| `KMIP_STATUS_CONNECTION` | The server cannot be reached, or the connection broke. | Maybe |
| `KMIP_STATUS_TIMEOUT` | The server did not answer in time. | Maybe |
| `KMIP_STATUS_TLS` | The TLS handshake failed. | No |
| `KMIP_STATUS_INVALID_REQUEST` | The request is not valid KMIP in the version in use. | No |
| `KMIP_STATUS_INVALID_RESPONSE` | The answer is not a valid KMIP response. | Yes |
| `KMIP_STATUS_SERVER` | The server refused or failed: see its *Result Reason*. | Yes |
| `KMIP_STATUS_PENDING` | The server is doing it asynchronously: Poll with the correlation value. | Yes |
| `KMIP_STATUS_NOT_PERFORMED` | In a batch: not done because an earlier operation failed. | Yes |
| `KMIP_STATUS_POOL_TIMEOUT` | Every connection of the pool was in use. | No |
| `KMIP_STATUS_NO_COMMON_VERSION` | The server speaks none of the versions asked for. | |
| `KMIP_STATUS_HTTP` | The HTTPS server did not answer with a KMIP message. | Maybe |
| `KMIP_STATUS_INVALID_ARGUMENT` | The caller gave something the ABI cannot use. | No |
| `KMIP_STATUS_INTERNAL` | The library panicked: a defect, to report. | Unknown |

The numbers are those of `ErrorKind` in Rust
([diagnostics.md](diagnostics.md), [decision
0018](decisions/0018-errors-have-a-kind-with-a-number.md)) and never change.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = id;
kmip_get_response response;
kmip_status status = kmip_get(client, &request, &response, &error);
if (status == KMIP_STATUS_SERVER &&
    kmip_error_result_reason(error) == KMIP_RESULT_REASON_ITEM_NOT_FOUND) {
    puts("no such object");
} else if (status != KMIP_STATUS_OK) {
    fprintf(stderr, "%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    if (kmip_error_hint(error) != NULL) {
        fprintf(stderr, "hint: %s\n", kmip_error_hint(error));
    }
    if (kmip_error_nothing_was_sent(error)) {
        fputs("(the server received nothing)\n", stderr);
    }
} else {
    kmip_response_free(&response);
}
kmip_error_free(error);
error = NULL;
```

When a call fails nothing is written to its other outputs. An error that
is only lent (the one a completion function receives) is kept with
`kmip_error_clone`.

`kmip_error_is_not_in_version` says whether a
`KMIP_STATUS_INVALID_REQUEST` is about something the version of KMIP in use
does not have. A server that undid an operation (*Operation Undone*) is a
`KMIP_STATUS_SERVER` whose `kmip_error_result_status` says so.

A request can be checked, or read as the message it would be, without
sending it: `kmip_request_validate` makes every check that needs no server
(the same ones sending makes first), and `kmip_request_preview` gives the
whole message as text, with the values that may be secret masked.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = id;
char *text = NULL;
if (kmip_request_preview(client, KMIP_OPERATION_GET, &request, NULL, &text, &error) ==
    KMIP_STATUS_OK) {
    puts(text);
    kmip_string_free(text);
}
kmip_error_free(error);
error = NULL;
```

## More than the fields of a request

Two things travel with a request that are not fields of its payload:
whether the server may perform it asynchronously, and fields of a vendor
after those of KMIP. They are given in a `kmip_call`, to `kmip_send_with`
(and `kmip_async_send_with`), which is `kmip_send` with one parameter more.
`kmip_request_validate` and `kmip_request_preview` take it too.

```c
kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
kmip_create_response response;

kmip_call call = KMIP_CALL_INIT;
call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
kmip_status status =
    kmip_send_with(client, KMIP_OPERATION_CREATE, &request, &call, &response, &error);
if (status == KMIP_STATUS_PENDING) {
    /* Not done yet: the value to give to Poll later. */
    kmip_bytes correlation = kmip_error_correlation_value(error);
    printf("pending, %zu bytes to ask with\n", correlation.len);
} else if (status == KMIP_STATUS_OK) {
    kmip_response_free(&response);
}
kmip_error_free(error);
error = NULL;
```

A `kmip_call` also says how strictly the request is written. With
`values_as_given`, the values of enumerations are sent as the numbers
given, wherever they are in the request, without checking that the version
of KMIP in use defines them: the way to send a value of KMIP 3.0 on a 2.1
connection to a server that accepts it. It is off unless asked for, like
everything that is not strictly the standard.

And `kmip_send_raw` sends a request and gives the payload of the response as
the server wrote it, as an item, without reading it: for the response the
library refuses (`KMIP_STATUS_INVALID_RESPONSE`), to see what a server that
does not follow KMIP answered.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = id;
kmip_item *payload = NULL;
if (kmip_send_raw(client, KMIP_OPERATION_GET, &request, NULL, &payload, &error) ==
    KMIP_STATUS_OK) {
    char *text = kmip_item_describe(payload);
    puts(text);
    kmip_string_free(text);
    kmip_item_free(payload);
}
kmip_error_free(error);
error = NULL;
```

## Settings

`kmip_options` has every setting of the Rust builder
([configuration.md](configuration.md)), with the same defaults: only `host`
is required.

```c
static const uint32_t versions[] = {KMIP_VERSION_2_1, KMIP_VERSION_2_0};
static const kmip_vendor vendors[] = {{.product = "Cosmian KMS"}};
kmip_retry retry = {.attempts = 3, .delay_ms = 100};

kmip_options options = KMIP_OPTIONS_INIT;
options.host = "kms.example.com";
options.port = 9998;
options.https = true;                    /* KMIP in HTTPS POST requests */
options.encoding = KMIP_ENCODING_JSON;   /* TTLV, JSON or XML */
options.versions.items = versions;       /* the newest the server also has */
options.versions.count = 2;
options.timeout_ms = 5000;
options.retry = &retry;
options.vendors.items = vendors;
options.vendors.count = 1;
options.username = "alice";
options.password = "secret";
options.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
```

A credential other than user and password (device, attestation, ticket) is
a *Credential* item given to `kmip_client_add_credential`.

## Seeing what happens

A trace function is told every request and response, as text for a person
with the secrets masked, and every reconnection, retry and failure
([diagnostics.md](diagnostics.md)):

```c
static void on_event(void *user, const kmip_event *event)
{
    FILE *log = user;
    fprintf(log, "%s\n", event->text);
    if (event->kind == KMIP_EVENT_REQUEST || event->kind == KMIP_EVENT_RESPONSE) {
        fprintf(log, "%s\n", event->message);
    }
}

static kmip_status connect_traced(kmip_client **client, kmip_error **error)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "kms.example.com";
    options.trace = on_event;
    options.trace_user = stderr;
    return kmip_connect(&options, client, error);
}
```

## Batches

Several operations in one message. The requests are added with the
structure of each operation; each gives a receipt to ask its result with.

```c
kmip_batch *batch = kmip_batch_new(client);
kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
activate.unique_identifier.text = id;
kmip_get_attributes_request attributes = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
/* The object of the previous operation of the batch. */
attributes.unique_identifier.kind = KMIP_ID_PLACEHOLDER;
attributes.unique_identifier.number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER;

size_t first, second;
kmip_batch_add_activate(batch, &activate, &first, &error);
kmip_batch_add_get_attributes(batch, &attributes, &second, &error);

kmip_batch_results *results = NULL;
if (kmip_batch_send(batch, &results, &error) == KMIP_STATUS_OK) {
    kmip_get_attributes_response response;
    if (kmip_batch_get_get_attributes(results, second, &response, &error) == KMIP_STATUS_OK) {
        printf("%zu attributes\n", kmip_attributes_count(response.attributes));
        kmip_response_free(&response);
    }
    kmip_batch_results_free(results);
}
kmip_batch_free(batch);
```

Each result fails as the operation alone would have; one that the server
did not do because an earlier one failed is `KMIP_STATUS_NOT_PERFORMED`.

## Several threads: a pool

```c
kmip_pool *pool = NULL;
if (kmip_pool_new(&options, 4, &pool, &error) == KMIP_STATUS_OK) {
    /* In each thread: */
    kmip_client *lent = NULL;
    if (kmip_pool_get(pool, &lent, &error) == KMIP_STATUS_OK) {
        /* ... kmip_get(lent, ...) ... */
        kmip_client_free(lent); /* back to the pool */
    }
    kmip_pool_free(pool);
}
```

A client of a pool is a client like any other. What a pool does when a
connection breaks, and what is sent again, is in
[connections.md](connections.md).

## Without waiting: the asynchronous pool

`kmip_async_<operation>` returns as soon as the request is read. The answer
is given to a function of the caller, on a thread the pool owns, where all
the requests in flight advance: a hundred requests are one thread, not a
hundred.

```c
static void on_created(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    (void)user;
    const kmip_create_response *created = response;
    if (status == KMIP_STATUS_OK) {
        /* The response lives only during this call: copy what is kept. */
        printf("created %s\n", created->unique_identifier.text);
    } else {
        fprintf(stderr, "%s\n", kmip_error_message(error));
    }
}

static void create_without_waiting(const kmip_options *options,
                                   const kmip_create_request *request)
{
    kmip_async_pool *pool = NULL;
    if (kmip_async_pool_new(options, 4, &pool, NULL) != KMIP_STATUS_OK) {
        return;
    }
    for (int i = 0; i < 100; i++) {
        kmip_async_create(pool, request, on_created, NULL, NULL);
    }
    /* Waits for the hundred answers. */
    kmip_async_pool_free(pool);
}
```

A completion function may start more requests. It must not block for long
(every other answer waits for it) and must not free the pool.
`kmip_async_pool_size`, `kmip_async_pool_idle` and
`kmip_async_pool_in_flight` say how the pool is doing.

`kmip_async_request_validate` and `kmip_async_request_preview` check and
describe a request as the pool would send it. They wait for a connection of
the pool, so they are not for a completion function.

## What a server sends to the client

A server can send *Put*, *Notify* and *Query* to a client: over a
connection it opens to a listener of the client, or over the client's own
connection after exchanging roles (`kmip_client_serve`). The client answers
with a `kmip_handler`: one function per operation, which returns 0 to accept
or the *Result Reason* to refuse with.

```c
static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    if (kmip_item_tag(put->object) != KMIP_TAG_SYMMETRIC_KEY) {
        kmip_refusal_set_message(refusal, "only symmetric keys are accepted");
        return KMIP_RESULT_REASON_INVALID_FIELD;
    }
    printf("received %s\n", put->unique_identifier.text);
    return 0;
}

static kmip_status listen_once(kmip_error **error)
{
    kmip_listener_options options = KMIP_LISTENER_OPTIONS_INIT;
    options.address = "0.0.0.0:5697";
    options.certificate_file = "client.pem";
    options.key_file = "client.key";
    options.ca_file = "ca.pem";
    kmip_listener *listener = NULL;
    kmip_status status = kmip_listener_bind(&options, &listener, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    kmip_connection *server = NULL;
    status = kmip_listener_accept(listener, &server, error);
    if (status == KMIP_STATUS_OK) {
        kmip_handler handler = {.on_put = on_put};
        status = kmip_connection_serve(server, &handler, NULL, error);
        kmip_connection_free(server);
    }
    kmip_listener_free(listener);
    return status;
}
```

## Vendors' extensions

Telling the client which product the server is (`options.vendors`) gives
names to what the product adds to KMIP ([vendors.md](vendors.md)). Its tags
and values are numbers like the standard ones, looked up by name:

```c
uint32_t tag = kmip_vendor_tag("Cosmian KMS", "CertificateAttributes");
if (tag != 0) {
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_text(attributes, tag, "value");
    kmip_attributes_free(attributes);
}
```

In a response, the fields with a vendor's tag are in `extensions`.

The header also has a constant for each of them
(`KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES`,
`KMIP_COSMIAN_BLOCK_CIPHER_MODE_GCM_SIV`), generated from the same tables
as the Rust ones (`vendors/`), and the range KMIP leaves to vendors
(`KMIP_TAG_EXTENSION_FIRST`, `KMIP_TAG_EXTENSION_LAST`,
`KMIP_ENUMERATION_EXTENSION_FIRST`). `kmip_vendor_product_count` and
`kmip_vendor_product_at` list the products the library knows.

In JSON and XML a vendor's item is written in hexadecimal unless told
otherwise. `kmip_item_encode_naming` and `kmip_item_decode_naming` take a
`kmip_naming` that says which products' names are understood, whether they
are written, and whether the values of KMIP's own enumerations are written
as numbers:

```c
static const char *const products[] = {"Cosmian KMS"};
kmip_naming naming = KMIP_NAMING_INIT;
naming.vendors.items = products;
naming.vendors.count = 1;
naming.vendor_names = true;

kmip_item *item = kmip_item_structure(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
kmip_buffer json = {0};
if (kmip_item_encode_naming(item, KMIP_ENCODING_JSON, &naming, &json, &error) ==
    KMIP_STATUS_OK) {
    printf("%.*s\n", (int)json.len, (const char *)json.data);
    kmip_buffer_free(&json);
}
kmip_item_free(item);
```

## A transport of your own

`kmip_client_over` makes a client that carries its messages through a
function of the caller instead of TLS: a tunnel, a test double. The
function receives a request message in TTLV and gives the response with
`kmip_reply_set`. `kmip_respond` is the other half: it answers one request
of a server with a handler, for who carries those messages on its own.

## For who writes a binding

A binding for another language does not need the `static inline` functions
of `kmipkit_operations.h`: `kmip_send(client, operation, &request,
&response, &error)` is the one function behind all of them, with the
operation as a `KMIP_OPERATION_*` and the two structures of that operation.
`kmip_batch_add`, `kmip_batch_get` and `kmip_async_send` are the same for
batches and for requests that do not block.

## How it is made

`crates/kmipkit-ffi` adds no behaviour: each function converts what C gives
into the types of `kmipkit`, calls it and converts the answer back.

| File | What it has |
|---|---|
| `src/status.rs` | Statuses, the error object, and the guard that turns a failure or a panic into a status. |
| `src/memory.rs` | The plain C types, how what C gives is read, and the owner of what a response points to. |
| `src/item.rs`, `src/attributes.rs` | `kmip_item` and `kmip_attributes`. |
| `src/convert.rs` | One function per kind of field, in each direction. |
| `src/generated.rs` | *Generated.* The C structure of every request and response and its conversion to and from the Rust payload. |
| `src/operations.rs`, `src/batch.rs`, `src/aio.rs` | Sending: alone, in a batch, without waiting. |
| `src/client.rs`, `src/serve.rs` | Connections, pools, a transport of the caller; listeners and handlers. |
| `include/*.h` | *Generated.* |

`cargo xtask ffi` generates the three headers and `generated.rs`:

- the structures of the operations, from the declarations of the payloads
  in `crates/kmipkit/src/protocol/operations` (name, type and documentation
  of each field);
- `kmipkit.h`, from the `extern "C"` functions, `repr(C)` structures and
  `KMIP_*` constants of the crate, with their documentation;
- `kmipkit_constants.h`, from the tables of `spec/`
  ([codegen.md](codegen.md)).

So adding an operation to the library adds it to the ABI
([adding-an-operation.md](adding-an-operation.md)), and adding a function
to the ABI is writing it in Rust with its documentation. `cargo xtask ffi
--check` fails in CI if the generated files are not the ones committed.

The generator reads Rust as `rustfmt` leaves it and knows only the types
the ABI uses. A field of a type it has no C form for stops it with an error
that says so: the place to teach it is `crossing` in
`crates/xtask/src/ffi.rs` and a function in `src/convert.rs`.

## How it is tested

`cargo test -p kmipkit-ffi` compiles the C program `tests/c/abi.c` against
the header and the library, with `-Wall -Wextra -Wpedantic -Werror` and the
address and undefined-behaviour sanitizers, and runs it against the fake
server of the Rust tests on the loopback interface: connections and their
errors, operations, batches, a pool from several threads, the trace, a
transport of the caller, a listener with its handler, and the asynchronous
pool, in KMIP 2.1 over TLS and in KMIP 3.0 in JSON over HTTPS. It also
compiles every C example of this document, and the header as C++ and
without the asynchronous pool ([testing.md](testing.md)). A C compiler is
needed (`cc`, or `CC`).

Against a real server, the examples and `verifications/c` do what their
Rust counterparts do ([interop.md](interop.md)).

## Stability

Until the first release the ABI can change. From then on: the numbers of
the statuses and of the constants never change; a structure only grows at
its end; a function keeps its signature.
