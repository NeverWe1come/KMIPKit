# Answering the server: Put, Notify, Query

Part of the [Rust guide](../rust.md). KMIP has five *server-to-client*
operations, in which the server sends the request and the client answers:

| Operation | The server | Who answers |
|---|---|---|
| *Put* | pushes an object to the client, new or replacing another. | Your `Handler::on_put`. |
| *Notify* | says attributes of an object changed or were deleted. | Your `Handler::on_notify`. |
| *Query* | asks what the client supports. | The library; `Handler::on_query` to say more. |
| *Discover Versions* | asks which KMIP versions the client speaks. | The library: 3.0, 2.1 and 2.0. |
| *Set Endpoint Role* | exchanges the roles of the two ends of a connection. | The library. |

Any other operation the server sends is refused with *Operation Not
Supported*. The module is `kmipkit::s2c`.

## A program that listens

Program: [`listener.rs`](../../crates/kmipkit/examples/listener.rs).

```bash
KMIP_LISTEN=127.0.0.1:15696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
    cargo run -p kmipkit --example listener
```

```text
listening on 127.0.0.1:15696
connection from 127.0.0.1:48718
put: key-1 (New, Symmetric Key, 32 bytes of key)
notify: key-1 (1 attributes changed, 0 deleted)
the connection ended: Closed
not accepted: the handshake failed: error:0A0000C7:SSL routines:tls_process_client_certificate:peer did not return a certificate:../ssl/statem/statem_srvr.c:3751:
```

That is what it printed when a peer pushed a key and a notification, and
another connected without a certificate. The first peer was the library's
own client playing the server: no KMIP server that sends these requests
was at hand ([Limits](#limits)).

The application says what to do with what arrives by implementing
`Handler`:

```rust
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::spec::ResultReason;

struct Store;

impl Handler for Store {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        if put.object.key_bytes().is_none() {
            // What the server reads as Result Reason and Result Message.
            return Err(Refusal::new(ResultReason::InvalidField, "only keys are kept"));
        }
        // ... store put.object under put.unique_identifier ...
        Ok(())                // tells the server the client has it
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        // notification.attributes: the new values; .deleted_attributes: what went.
        Ok(())
    }
}
```

and accepts the connections the server opens:

```rust
use kmipkit::s2c;
use kmipkit::transport::listener::{Listener, ListenerConfig};

let config = ListenerConfig::new()
    .identity_files("client.pem", "client.key")   // the certificate this end presents
    .ca_file("kms-ca.pem");                       // who signed the servers to accept
let listener = Listener::bind("0.0.0.0:5696", &config)?;
loop {
    let mut connection = listener.accept()?;      // waits for a server
    let end = s2c::serve(&mut connection, &mut handler)?;   // until it closes
}
```

`s2c::serve` reads each request, calls the handler, writes the response and
returns when the server closes the connection. An object that arrives in a
*Put* is key material: its bytes are erased from memory when the request is
dropped ([secrets.md](../secrets.md)).

### What the listener accepts

A listener is a TLS server. It must be given a certificate to present and
the authority that signed the certificates of the servers it accepts;
without either, `Listener::bind` fails. **Only a server with a certificate
of that authority gets in**: what arrives here is key material to trust.

| Setting (`ListenerConfig`) | Default | What it decides |
|---|---|---|
| `.identity_files(..)`, `.identity_pem(..)`, `.identity_pkcs12(..)` | none: required | The certificate and private key this end presents. |
| `.key_passphrase(text)` | none: an encrypted PEM key is an error of `bind` | The passphrase of the private key, if it is encrypted. Nothing asks for it on the terminal. |
| `.ca_file(..)`, `.ca_pem(..)` | none: required | The authorities whose servers are accepted. May be called several times. |
| `.encoding(Encoding::..)` | TTLV | The encoding of the messages, straight over TLS. |
| `.https()`, `.https_path(path)` | straight over TLS | Messages arrive as HTTPS `POST` requests to `/kmip` or `path`, each in the encoding its `Content-Type` says. |
| `.timeout(Some(d))` / `None` | 30 seconds | How long to wait for each read and write, and so for a server's next request. `None` waits for ever. |
| `.accept_timeout(Some(d))` / `None` | `None`: for as long as it takes | How long `listener.accept()` waits for a server to connect before it fails with a timeout. The listener is still usable. |
| `.limits(Limits { .. })` | 16 MiB, 64 levels | The largest and most deeply nested request read. |
| `.insecure_accept_anyone()` | off | Accepts any peer, with or without a certificate. Whoever reaches the port can then push keys to the program. Only for tests. |

TLS is 1.2 or later, with the cipher suites of Mozilla's "intermediate"
recommendation for servers, as the `openssl` crate has them.

A server that is not accepted makes `listener.accept()` return
`transport::Error::Handshake`; the listener is still usable, and the
example goes on to the next connection. `connection.peer_addr()` and
`connection.peer_certificate()` (DER) tell servers apart.

### More than one server at a time

`accept` hands out one connection, and `serve` stays on it until it ends.
To serve several at once, give each connection to a thread with a handler
of its own:

```rust
use kmipkit::s2c;

loop {
    let mut connection = listener.accept()?;
    std::thread::spawn(move || {
        let mut handler = new_handler();
        let _ = s2c::serve(&mut connection, &mut handler);
    });
}
```

### Stopping

`accept` waits for as long as it takes, unless the listener has an
`accept_timeout`: it then fails when no server connected in that time, the
listener is still usable, and the loop can look at a flag before it
accepts again. `is_accept_timeout` tells that failure from the others:

```rust
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kmipkit::s2c;
use kmipkit::transport::listener::{Listener, ListenerConfig, is_accept_timeout};

let config = ListenerConfig::new()
    .identity_files("client-cert.pem", "client-key.pem")
    .ca_file("kms-ca.pem")
    .accept_timeout(Some(Duration::from_millis(500)));
let listener = Listener::bind("0.0.0.0:5696", &config)?;
let stop = AtomicBool::new(false); // another thread sets it
while !stop.load(Ordering::Relaxed) {
    let mut connection = match listener.accept() {
        Ok(connection) => connection,
        Err(error) if is_accept_timeout(&error) => continue, // nobody connected
        Err(kmipkit::transport::Error::Handshake(_)) => continue, // not accepted
        Err(error) => return Err(error.into()),
    };
    s2c::serve(&mut connection, &mut handler)?;
}
```

Inside a `kmipkit::Error` (`Error::Transport`, as the C ABI and the
bindings see it), the timeout is of the [kind](errors.md) `Timeout`, and no
other failure of `accept` is. Without an `accept_timeout`, a program that must
stop a thread waiting in `accept` connects to the port itself.

## On the client's own connection

A server can also send its requests on a connection the client opened,
after the two exchange roles with *Set Endpoint Role*. `Client::serve` asks
for the exchange and answers until the server gives the role back or closes:

```rust
use kmipkit::s2c::End;

match client.serve(&mut handler)? {
    End::RolesRestored => { /* the client can send requests again */ }
    End::Closed => { /* the server closed the connection */ }
}
```

It needs a persistent connection (the default), and waiting for each
request is subject to the client's timeout: build the client with
`.timeout(None)` to wait for as long as it takes.

## Saying more to Query

By default the library answers *Query* with the five operations above and
every object type of the connection's KMIP version. Override
`Handler::on_query` to say more (a *Vendor Identification*, profiles) or
less; `s2c::default_query` is the default answer to start from.

## Limits

- **Synchronous only.** The asynchronous client (`kmipkit::aio`) does not
  answer the server's requests yet; a tokio program runs a listener on a
  blocking thread.
- **Credentials in the server's requests are not looked at.** The server is
  authenticated by TLS when the connection is opened.
- **Vendor fields in a request the server sends are not kept**
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests was
  at hand: the tests play the server's part with the library's own client,
  over real TLS and HTTPS on the loopback interface
  (`crates/kmipkit/tests/s2c.rs`).

To do the I/O yourself, `s2c::respond(handler, request_bytes, now)` turns
one encoded request message into its encoded response, without touching a
connection.
