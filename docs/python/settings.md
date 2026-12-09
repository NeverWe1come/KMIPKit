# Settings

Every setting of the package, with its default. The settings are dataclasses
with keyword arguments; a field left as it is (`0`, `None`, `False`, empty)
takes the library's default, the same in every language. Why each default
is what it is, and when to change it, is in
[configuration.md](../configuration.md).

| Class | Says | Given to |
|---|---|---|
| [`Options`](#options) | Everything about a connection to a server. | `Client`, `Pool`, `AsyncPool` |
| [`Retry`](#retry) | When to send a request again after the connection failed. | `Options.retry` |
| [`Vendor`](#vendor) | A product the server is. | `Options.vendors`, `Client.add_vendor` |
| [`Call`](#call) | What one request is sent with besides its fields. | `call=` of every operation |
| [`Batch`](#batch) | What the server does with a batch. | `Client.send_batch` |
| [`ListenerOptions`](server-requests.md#what-the-listener-accepts) | Where servers connect to. | `Listener` |

`Options` is not frozen (a program may build it step by step), but a client
reads it once, when it is made: changing it afterwards changes nothing.
`dataclasses.replace(options, ...)` makes a changed copy for another client.
Values of the wrong type or out of range are refused when the client is
made, before anything is sent ([values](safety.md#values)).

## Options

### Where, and the TLS of the connection

| Field | Default | Says |
|---|---|---|
| `host` | required | The server: a name or an address. |
| `port` | `0`: 5696 | Its port (KMIP's). |
| `ca_file` | `None` | A PEM file of the authorities to trust. With neither this nor `ca_pem`, the system's. |
| `ca_pem` | `None` | The same, as `bytes`. |
| `certificate_file` | `None` | The client's certificate (and its chain), a PEM file. |
| `key_file` | `None` | Its private key, a PEM file. |
| `certificate_pem` | `None` | The certificate, as `bytes`. |
| `key_pem` | `None` | The key, as `bytes`. Not in the `repr`. |
| `pkcs12` | `None` | Certificate and key as the bytes of a PKCS #12 archive. Not in the `repr`. |
| `pkcs12_password` | `None` | The password of the archive. Not in the `repr`. |
| `key_passphrase` | `None`: an encrypted key is a `ConfigurationError` when connecting | The passphrase of the PEM private key, if it is encrypted. Nothing asks for it on the terminal. Not in the `repr`. |
| `server_name` | `None`: `host` | The name the server's certificate must have. |
| `insecure_skip_verification` | `False` | Do not verify the server's certificate. For tests only. |
| `minimum_tls_version` | `0`: TLS 1.2 | `TlsVersion.TLS_1_2` or `TlsVersion.TLS_1_3`. |
| `cipher_list` | `None`: OpenSSL's | The TLS 1.2 ciphers, in OpenSSL's syntax. |
| `cipher_suites` | `None`: OpenSSL's | The TLS 1.3 suites, in OpenSSL's syntax. |

How to use them: [connecting](connecting.md).

### The protocol

| Field | Default | Says |
|---|---|---|
| `https` | `False` | Send the messages in HTTPS POST requests, not straight over TLS. |
| `https_path` | `None`: `/kmip` | The path of those requests. |
| `encoding` | `0`: TTLV | `Encoding.TTLV`, `Encoding.JSON` or `Encoding.XML`. |
| `versions` | empty: the newest that both have | The KMIP versions to accept (`Version`). One: that one, without asking the server. |
| `username` | `None` | The *Username* of a credential sent with every request. |
| `password` | `None` | Its *Password*. Not in the `repr`. |
| `connection` | `0`: persistent | `Connection.PERSISTENT`, or `Connection.PER_REQUEST`: one connection per request. |

### Waiting

| Field | Default | Says |
|---|---|---|
| `timeout_ms` | `0`: 30 seconds | How long to wait for each read and each write. Negative: for ever. |
| `connect_timeout_ms` | `0`: `timeout_ms` | How long to wait for the connection to open. Negative: for ever. |
| `pool_wait_ms` | `0`: for ever | How long `Pool.get` waits for a free connection before `PoolTimeout`. Negative: for ever too. |
| `retry` | `None`: once more, at once, the operations that only read | When to send again after the connection failed ([`Retry`](#retry)). |

Nothing else bounds a call: a call cannot be interrupted from Python
([concurrency](concurrency.md#a-call-cannot-be-interrupted)).

### How the library behaves with a server

| Field | Default | Says |
|---|---|---|
| `max_message_size` | `0`: 16 MiB | The largest response read, in bytes. |
| `max_depth` | `0`: 64 | The deepest nesting of structures read. |
| `unreadable_attributes` | `0`: `UnreadableAttributes.FAIL` | An attribute of a response that is not as KMIP defines it fails the response; with `UnreadableAttributes.KEEP` the response is read without it, and the attribute is kept, as it came, in `unread_attributes`. `Client.set_unreadable_attributes` changes it later. |
| `enumeration_names` | `0`: `EnumerationNames.BY_NAME` | In JSON and XML, whether enumeration values are written by name or (`EnumerationNames.HEXADECIMAL`) as numbers. Both are always read. |
| `extension_names` | `0`: `ExtensionNames.HEXADECIMAL` | In JSON and XML, whether the items of the `vendors` are written as numbers or (`ExtensionNames.BY_NAME`) by their names. |
| `vendors` | empty | The products the server is ([`Vendor`](#vendor), or the name): [vendors](vendors.md). `Client.add_vendor` adds one later. |
| `trace` | `None` | A function given an `Event` for every exchange ([diagnostics](diagnostics.md#a-trace-of-every-exchange)). `Client.set_trace` changes it later. |

### What `repr` shows

<!-- python-example: bindings/python/tests/guide.py#repr -->
```python
settings = Options(
    host="kms.example.com",
    username="backup-job",
    password="correct horse",
    pkcs12=b"...the archive...",
    pkcs12_password="battery staple",
)
print(settings)
```

<!-- python-output: guide#repr -->
```text
Options(host='kms.example.com', port=0, ca_file=None, ca_pem=None, certificate_file=None, key_file=None, certificate_pem=None, server_name=None, insecure_skip_verification=False, cipher_list=None, cipher_suites=None, minimum_tls_version=0, https=False, https_path=None, encoding=0, versions=(), timeout_ms=0, connect_timeout_ms=0, max_message_size=0, max_depth=0, pool_wait_ms=0, username='backup-job', vendors=(), extension_names=0, enumeration_names=0, unreadable_attributes=0, retry=None, connection=0, trace=None)
```

## Retry

| Field | Default | Says |
|---|---|---|
| `attempts` | `0`: never | How many times more, at most. |
| `delay_ms` | `0`: at once | How long to wait before the first, in milliseconds. |
| `backoff` | `0`: 2 | By how much the wait is multiplied each time. |
| `max_delay_ms` | `0`: 30 seconds | The longest wait. |
| `also` | empty | Operations (`Operation`) sent again besides those that only read. |

`Options(retry=None)`, the default, is one more attempt at once; a `Retry`
given replaces it, so `Retry()` with its own defaults is **never**. What is
sent again, and why only what only reads: [connections.md](../connections.md#what-is-sent-again-and-what-is-not).

## Vendor

| Field | Default | Says |
|---|---|---|
| `product` | required | `"Cosmian KMS"`, or its first word, `"cosmian"`. |
| `version` | `None`: any | The version of the product, `(major, minor, patch)`. With it, what that version does not have is refused before it is sent. |

## Call

| Field | Default | Says |
|---|---|---|
| `asynchronous` | `0`: not said (a server takes it as Prohibited) | `AsynchronousIndicator`: whether the server may answer later ([batches](batches.md#a-server-that-answers-later)). |
| `extensions` | empty | Items with a vendor's tag, sent after the request's fields. |
| `values_as_given` | `False` | Send enumeration values as given, without checking that the version has them. |

## Batch

| Field | Default | Says |
|---|---|---|
| `error_continuation` | `0`: not said (KMIP: stop) | `BatchErrorContinuationOption`: `STOP`, `CONTINUE` or `UNDO` after a request fails. |
| `asynchronous` | `0`: not said | `AsynchronousIndicator`, for the whole batch. |

## Environment variables

The package reads one: `KMIPKIT_LIBRARY`, the path of the native library
([install](install.md#how-the-library-is-found)). The examples read their
own (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`, `KMIP_CERT`, `KMIP_KEY`, ...;
[examples](../../bindings/python/examples/README.md)), and the tests read
`KMIPKIT_TEST_SERVER` ([internals](internals.md#the-tests)). OpenSSL reads
its own (`SSL_CERT_FILE`, `SSL_CERT_DIR`) when no authority is given.
