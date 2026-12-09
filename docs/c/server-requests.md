# Answering the server: Put, Notify, Query

Part of the [C guide](../c-abi.md). KMIP has five *server-to-client*
operations, in which the server sends the request and the client answers:

| Operation | The server | Who answers |
|---|---|---|
| *Put* | pushes an object to the client, new or replacing another. | Your `on_put`. |
| *Notify* | says attributes of an object changed or were deleted. | Your `on_notify`. |
| *Query* | asks what the client supports. | The library; your `on_query` to say more. |
| *Discover Versions* | asks which KMIP versions the client speaks. | The library: 3.0, 2.1 and 2.0. |
| *Set Endpoint Role* | exchanges the roles of the two ends of a connection. | The library. |

Any other operation the server sends is refused with *Operation Not
Supported*.

## A program that listens

A server opens connections to clients that listen for it. This program
accepts them and prints what arrives. It is
[`listener.c`](../../crates/kmipkit-ffi/examples/listener.c), and like the
first program of the guide it uses nothing of the other examples.

<!-- c-example: crates/kmipkit-ffi/examples/listener.c -->
```c
/*
 * Be the end a KMIP server sends requests to: accept the connections it
 * opens and answer its *Put*, *Notify*, *Query* and *Discover Versions*.
 *
 * A server pushes objects (*Put*) and tells that attributes changed
 * (*Notify*) to clients that listen for it. The program says what to do
 * with those two; the library answers the rest and writes the responses.
 *
 *   KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
 *       ./listener
 *
 *   KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
 *   KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
 *                          end presents and its key.
 *   KMIP_CA                PEM file with the authority that        required
 *                          signed the certificates of the servers
 *                          to accept.
 *
 * It runs until it is stopped. Like quickstart.c, it uses nothing of the
 * other examples.
 */

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS /* getenv, for the C library of Windows */
#endif

#include <stdio.h>
#include <stdlib.h>

#include "kmipkit.h"

static const char *name_or(const char *name, const char *otherwise)
{
    return name != NULL ? name : otherwise;
}

/*
 * What this program does with what a server sends: it prints it. A real
 * one would store the object, or drop its copy of what changed. Each
 * function returns 0 to accept the request, or the Result Reason
 * (KMIP_RESULT_REASON_*) to refuse it with.
 */
static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    /*
     * `put->object` holds the key material. Like everything the request
     * points to, it lives only during this call (the library erases it
     * afterwards): what is to be kept is copied here.
     */
    kmip_bytes key = kmip_item_get_bytes(kmip_item_find(put->object, KMIP_TAG_KEY_MATERIAL));
    printf("put: %s (%s, %s, %zu bytes of key)\n", name_or(put->unique_identifier.text, "?"),
           name_or(kmip_value_name(KMIP_TAG_PUT_FUNCTION, put->put_function), "?"),
           name_or(kmip_tag_name(kmip_item_tag(put->object)), "?"), key.len);
    fflush(stdout);
    /* Returning 0 tells the server we have it. */
    return 0;
}

static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    printf("notify: %s (%zu attributes changed, %zu deleted)\n",
           name_or(notification->unique_identifier.text, "?"),
           kmip_attributes_count(notification->attributes),
           notification->deleted_attributes.count);
    fflush(stdout);
    return 0;
}

static const char *required(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "error: %s is not set\n", name);
        exit(EXIT_FAILURE);
    }
    return value;
}

int main(void)
{
    /*
     * Like any TLS server, the listener presents a certificate. It accepts
     * only servers whose own certificate is signed by the authority given:
     * what arrives here is key material to trust.
     */
    kmip_listener_options options = KMIP_LISTENER_OPTIONS_INIT;
    options.address = name_or(getenv("KMIP_LISTEN"), "127.0.0.1:5696");
    options.certificate_file = required("KMIP_CERT");
    options.key_file = required("KMIP_KEY");
    options.ca_file = required("KMIP_CA");

    kmip_listener *listener = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_listener_bind(&options, &listener, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", name_or(kmip_error_message(error), "no details"));
        kmip_error_free(error);
        return EXIT_FAILURE;
    }
    /* The port is the one asked for, or the one the system chose for port 0. */
    printf("listening on %s (port %u)\n", options.address,
           (unsigned)kmip_listener_port(listener));
    fflush(stdout);

    /* on_query is left null: the library answers Query itself. */
    kmip_handler handler = {.on_put = on_put, .on_notify = on_notify};
    for (;;) {
        kmip_connection *connection = NULL;
        status = kmip_listener_accept(listener, &connection, &error);
        if (status == KMIP_STATUS_TLS) {
            /* A peer that was not accepted: the listener is still usable. */
            fprintf(stderr, "not accepted: %s\n", name_or(kmip_error_message(error), "?"));
            kmip_error_free(error);
            error = NULL;
            continue;
        }
        if (status != KMIP_STATUS_OK) {
            break;
        }
        char *peer = kmip_connection_peer(connection);
        printf("connection from %s\n", name_or(peer, "?"));
        fflush(stdout);
        kmip_string_free(peer);

        /* Answers every request until the server closes the connection. */
        uint32_t how = 0;
        status = kmip_connection_serve(connection, &handler, &how, &error);
        if (status == KMIP_STATUS_OK) {
            printf("the connection ended: %s\n",
                   how == KMIP_SERVE_END_ROLES_RESTORED ? "RolesRestored" : "Closed");
            fflush(stdout);
        } else {
            fprintf(stderr, "the connection failed: %s\n",
                    name_or(kmip_error_message(error), "?"));
            kmip_error_free(error);
            error = NULL;
        }
        kmip_connection_free(connection);
    }

    fprintf(stderr, "error: %s\n", name_or(kmip_error_message(error), "no details"));
    kmip_error_free(error);
    kmip_listener_free(listener);
    return EXIT_FAILURE;
}
```

```bash
make -C crates/kmipkit-ffi/examples listener
KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
    crates/kmipkit-ffi/examples/listener
```

When a server connects, sends a *Put* with a 256-bit key and then a
*Notify*, and closes:

<!-- c-output: listener -->
```text
listening on 127.0.0.1:39953 (port 39953)
connection from 127.0.0.1:46236
put: key-1 (New, Symmetric Key, 32 bytes of key)
notify: key-1 (1 attributes changed, 1 deleted)
the connection ended: Closed
```

That output is from the tests, where this library's own client plays the
server's part on the loopback interface: the address and the port are the
test's.

### The handler

A `kmip_handler` is three functions and a `user` pointer given to each.
A function that is null is answered by the library: *Put* and *Notify*
are refused as not supported, *Query* gets the library's own answer.

```c
static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    if (kmip_item_tag(put->object) != KMIP_TAG_SYMMETRIC_KEY) {
        /* Refused: the Result Reason is what is returned, the message is optional. */
        kmip_refusal_set_message(refusal, "only symmetric keys are accepted");
        return KMIP_RESULT_REASON_INVALID_FIELD;
    }
    /* ... store a copy of put->object ... */
    return 0; /* accepted */
}
```

| | |
|---|---|
| Return 0 | The request is accepted: the server is told *Success*. |
| Return a `KMIP_RESULT_REASON_*` | The request is refused with that *Result Reason*, and with the *Result Message* given to `kmip_refusal_set_message`, if any. |
| The request (`put`, `notification`) | The same structure a client would fill to send that operation, filled by the library. It is lent: it and everything it points to live only during the call ([memory](memory.md#what-is-lent)). The key material of a *Put* is erased afterwards. |
| To keep an object | `kmip_item_clone(put->object)`: a copy to free with `kmip_item_free`. |
| The thread | The functions are called by the thread that is inside `kmip_connection_serve`, one at a time. |

A handler function for *Put* and *Notify* is not told the KMIP version of
the request, so `kmip_object_key_bytes`, which needs it, is not what to
use there: the example reads the *Key Material* straight from the item
with `kmip_item_find`.

### What the listener accepts

A listener is a TLS server. It must be given a certificate to present and
the authority that signed the certificates of the servers it accepts;
without either, `kmip_listener_bind` fails with
`KMIP_STATUS_CONFIGURATION`. **Only a server with a certificate of that
authority gets in**: what arrives here is key material to trust.

| Field of `kmip_listener_options` | Default | What it decides |
|---|---|---|
| `address` | none: required | Where to listen: `"0.0.0.0:5696"`. Port 0 lets the system choose; `kmip_listener_port` says which it chose. |
| `certificate_file` and `key_file`, or `certificate_pem` and `key_pem`, or `pkcs12` and `pkcs12_password` | none: required | The certificate and private key this end presents. |
| `key_passphrase` | null: an encrypted PEM key is `KMIP_STATUS_CONFIGURATION` | The passphrase of the private key, if it is encrypted. Nothing asks for it on the terminal. |
| `ca_file`, `ca_pem` | none: required | The authorities whose servers are accepted. |
| `encoding` | TTLV | The encoding of the messages, straight over TLS: a `KMIP_ENCODING_*`. |
| `https`, `https_path` | straight over TLS; `/kmip` | Messages arrive as HTTPS `POST` requests to that path. |
| `timeout_ms` | 30 seconds | How long to wait for a server to speak, and so for its next request. Negative: for ever. |
| `accept_timeout_ms` | 0: for as long as it takes | How long `kmip_listener_accept` waits for a server to connect before it returns `KMIP_STATUS_TIMEOUT`. Negative is the same as 0. |
| `max_message_size`, `max_depth` | 16 MiB, 64 levels | The largest and most deeply nested request read. |
| `naming` | null: the forms of the standard | In JSON and XML, a `kmip_naming`: the forms the answers are written in, how strictly the requests are read, and which products' names are understood ([options](options.md#names-in-json-and-xml-kmip_naming)). |
| `insecure_accept_anyone` | `false` | Accepts any peer, with or without a certificate. Whoever reaches the port can then push keys to the program. Only for tests. |

| Function | What it does |
|---|---|
| `kmip_listener_bind` | Starts listening. |
| `kmip_listener_port` | The port it listens at. |
| `kmip_listener_accept` | Waits for a server to connect and does the TLS handshake with it. It waits for as long as it takes, or for `accept_timeout_ms` and then returns `KMIP_STATUS_TIMEOUT`. |
| `kmip_connection_peer` | The address of the server that connected, to free with `kmip_string_free`. |
| `kmip_connection_peer_certificate` | The certificate it presented, in DER, in a `kmip_buffer`: to tell servers apart. |
| `kmip_connection_serve` | Answers what the server sends until it closes the connection or gives the roles back. `how` receives which: `KMIP_SERVE_END_CLOSED` or `KMIP_SERVE_END_ROLES_RESTORED`. |
| `kmip_connection_free`, `kmip_listener_free` | Close the connection; stop listening. |

A server that is not accepted makes `kmip_listener_accept` fail with
`KMIP_STATUS_TLS`; the listener is still usable, and the example goes on
to the next connection.

**Stopping.** The listener must not be freed while a thread waits in
`kmip_listener_accept`. The simplest way to stop such a thread is to give
the listener an `accept_timeout_ms`: the call then returns
`KMIP_STATUS_TIMEOUT` when no server connected in that time (no other
failure of `kmip_listener_accept` has that status), the listener is still
usable, and the thread looks at a flag of the program before it accepts
again:

```c
static void accept_until_told(kmip_listener *listener, const volatile int *stop)
{
    /* The listener was bound with `accept_timeout_ms = 500`. */
    while (!*stop) {
        kmip_connection *connection = NULL;
        kmip_status status = kmip_listener_accept(listener, &connection, NULL);
        if (status == KMIP_STATUS_TIMEOUT) {
            continue; /* nobody connected: look at the flag again */
        }
        if (status == KMIP_STATUS_OK) {
            /* ... kmip_connection_serve(connection, &handler, NULL, NULL) ... */
            kmip_connection_free(connection);
        }
    }
}
```

Without `accept_timeout_ms`, nothing interrupts the call. A program then
sets its flag, connects to the port itself and closes that connection: the
call returns `KMIP_STATUS_TLS`, as for any peer that was not accepted, and
the thread sees the flag. Either way, the listener is freed when the call
has returned.

### More than one server at a time

`kmip_listener_accept` hands out one connection, and
`kmip_connection_serve` stays on it until it ends. The listener can be
shared between threads; a connection is for one thread. To serve several
servers at once, give each connection to a thread:

```c
#include <pthread.h>

static uint32_t on_put_for_all(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    (void)put;
    (void)refusal;
    return 0;
}

static void *serve_one(void *argument)
{
    kmip_connection *connection = argument;
    /* The handler is read on every request: it lives as long as the call. */
    kmip_handler handler = {.on_put = on_put_for_all};
    kmip_connection_serve(connection, &handler, NULL, NULL);
    kmip_connection_free(connection);
    return NULL;
}

static void accept_all(const kmip_listener *listener)
{
    kmip_connection *connection = NULL;
    while (kmip_listener_accept(listener, &connection, NULL) == KMIP_STATUS_OK) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, serve_one, connection) == 0) {
            pthread_detach(thread);
        } else {
            kmip_connection_free(connection);
        }
        connection = NULL;
    }
}
```

The functions of a handler shared by several threads are then called by
several threads at once: what they share needs a lock.

## On the client's own connection

A server can also send its requests on a connection the client opened,
after the two exchange roles with *Set Endpoint Role*. `kmip_client_serve`
asks for the exchange and answers until the server gives the role back or
closes:

```c
static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    printf("%s changed\n", notification->unique_identifier.text);
    return 0;
}

static kmip_status wait_for_news(kmip_client *client, kmip_error **error)
{
    kmip_handler handler = {.on_notify = on_notify};
    uint32_t how = 0;
    kmip_status status = kmip_client_serve(client, &handler, &how, error);
    if (status == KMIP_STATUS_OK && how == KMIP_SERVE_END_ROLES_RESTORED) {
        /* The client can send requests again. */
    }
    return status;
}
```

It needs a persistent connection (the default), and waiting for each
request is subject to the client's timeout: connect with a negative
`timeout_ms` to wait for as long as it takes.

## Saying more to Query

By default the library answers *Query* with the five operations above and
every object type of the request's KMIP version. `on_query` receives that
answer already filled and changes what it wants:

```c
static const char *const namespaces[] = {"example"};

static uint32_t on_query(void *user, const kmip_query_request *query, uint32_t version,
                         kmip_query_response *response, kmip_refusal *refusal)
{
    (void)user;
    (void)query;   /* what the server asked for: query->query_functions */
    (void)version; /* the KMIP version of the request, a KMIP_VERSION_* */
    (void)refusal;
    response->vendor_identification = "Example Client 1.0";
    response->application_namespaces.items = namespaces;
    response->application_namespaces.count = 1;
    return 0;
}
```

This is the one function where memory goes the other way: what it puts
in the response is read by the library **after** the function returns. It
must stay valid until the request has been answered, that is, until the
next function of the handler is called or the serving call returns. Text
and arrays that live as long as the program, as here, are the simple way.
The fields the library filled belong to the library: replace their
pointers, do not free them.

## Carrying the messages yourself

`kmip_respond` turns one request message of a server into its response,
without touching a connection: for a program that receives the bytes some
other way.

```c
static kmip_status answer_one(const kmip_handler *handler, const uint8_t *message, size_t len,
                              kmip_error **error)
{
    kmip_bytes request = {message, len};   /* one whole request message, in TTLV */
    kmip_buffer reply = {0};
    uint32_t role = 0;                     /* KMIP_ENDPOINT_ROLE_* after this request */
    kmip_status status = kmip_respond(handler, request, &reply, &role, error);
    if (status == KMIP_STATUS_OK) {
        /* ... send reply.data, reply.len back to the server ... */
    }
    kmip_buffer_free(&reply);
    return status;
}
```

A request the library cannot read is still answered: the reply is then a
KMIP error response for the server, and the call succeeds.

## Limits

- **Blocking only.** The asynchronous pool does not answer the server's
  requests; a listener runs on a thread of the program.
- **Credentials in the server's requests are not looked at.** The server
  is authenticated by TLS when the connection is opened.
- **Vendor fields in a request the server sends are not kept**
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests
  was at hand: the tests play the server's part with the library's own
  client, over real TLS on the loopback interface. `cargo test -p
  kmipkit-ffi` runs `listener.c` that way, and compares what it prints
  with this page.
