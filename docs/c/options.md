# Every option and its default

Part of the [C guide](../c-abi.md). Every setting the header has, with
its default. What each setting decides, and when to change it, is said
once for every language in [configuration.md](../configuration.md); this
page says how each is written in C and links there.

Four rules hold for every structure on this page:

- It starts from its `_INIT` macro, where it has one.
- **Zero or null is the default.** A program sets only what it wants
  different.
- Times are in milliseconds. In the fields that are an `int64_t`, 0 is
  the default and a negative number means "for ever".
- The library copies what it needs during the call
  ([memory](memory.md#what-you-give)). The exception is `trace` and
  `trace_user`.

The library reads no environment variable and no file of its own, and
writes nothing anywhere by itself. OpenSSL reads `SSL_CERT_FILE` and
`SSL_CERT_DIR` to find the system's authorities.

## A connection: `kmip_options`

Given to `kmip_connect`, `kmip_pool_new` and `kmip_async_pool_new`. With
only the host and the certificates set, a program gets: port 5696, TTLV
straight over TLS 1.2 or later, the newest KMIP version the server also
speaks, a connection that stays open and is opened again when lost, 30
seconds of patience, and one repetition of the requests that only read.

```c
static const uint32_t versions[] = {KMIP_VERSION_2_1, KMIP_VERSION_2_0};
static const kmip_vendor vendors[] = {{.product = "Cosmian KMS"}};
kmip_retry retry = {.attempts = 3, .delay_ms = 100};

kmip_options settings = KMIP_OPTIONS_INIT;
settings.host = "kms.example.com";
settings.port = 9998;
settings.https = true;                    /* KMIP in HTTPS POST requests */
settings.encoding = KMIP_ENCODING_JSON;
settings.versions.items = versions;
settings.versions.count = 2;
settings.timeout_ms = 5000;
settings.retry = &retry;
settings.vendors.items = vendors;
settings.vendors.count = 1;
settings.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
```

### Where the server is, and who the client is

| Field | Default | In [configuration.md](../configuration.md#where-the-server-is-and-who-the-client-is) |
|---|---|---|
| `host` | none: required | `Client::builder(host)` |
| `port` | 5696 | `.port` |
| `ca_file`, `ca_pem` | The system's authorities | `TlsConfig::ca_file`, `ca_pem` |
| `certificate_file` and `key_file` | No client certificate | `TlsConfig::identity_files` |
| `certificate_pem` and `key_pem` | | `TlsConfig::identity_pem` |
| `pkcs12` and `pkcs12_password` | | `TlsConfig::identity_pkcs12` |
| `key_passphrase` | Null: an encrypted PEM key is `KMIP_STATUS_CONFIGURATION` | `TlsConfig::key_passphrase` |
| `server_name` | `host` | `TlsConfig::server_name` |
| `insecure_skip_verification` | `false`: verify | `TlsConfig::insecure_skip_verification` |
| `username` and `password` | No credential | `.credential`, for a user name and password. Any other credential: `kmip_client_add_credential`. |

Guide: [connecting](connecting.md).

### Waiting

| Field | Default | In [configuration.md](../configuration.md#waiting) |
|---|---|---|
| `timeout_ms` | 30 seconds | `.timeout` |
| `connect_timeout_ms` | As `timeout_ms` | `.connect_timeout` |
| `pool_wait_ms` | For as long as it takes (0 and negative are the same) | `.pool_wait` |

### Trying again: `kmip_retry`

| Field | Default | In [configuration.md](../configuration.md#trying-again) |
|---|---|---|
| `retry` of `kmip_options` | Null: once, for the operations that only read | `.retry`. A pointer to a `kmip_retry`, read during the call. |
| `attempts` | 0: never | `Retry::times` |
| `delay_ms` | 0: no wait | `Retry::delay` |
| `backoff` | 0: the default, 2 | `Retry::backoff` |
| `max_delay_ms` | 0: the default, 30 seconds | `Retry::max_delay` |
| `also` | None | `Retry::also`: a list of `KMIP_OPERATION_*` |

`kmip_retry` has no `_INIT` macro: `{0}`, or the fields wanted, is how it
starts. A `kmip_retry` with every field zero means "never try again",
which is not the default: the default is a null `retry`.

What is sent again and what is not:
[connections.md](../connections.md#what-is-sent-again-and-what-is-not).

### Connections

| Field | Default | In [configuration.md](../configuration.md#connections) |
|---|---|---|
| `connection` | `KMIP_CONNECTION_PERSISTENT` | `.connection`. The other is `KMIP_CONNECTION_PER_REQUEST`. |
| `https` | `false`: straight over TLS | `.https` |
| `https_path` | `/kmip` | `.https_path`. Ignored without `https`. |
| `encoding` | `KMIP_ENCODING_TTLV` | `.encoding`. The others are `KMIP_ENCODING_JSON` and `KMIP_ENCODING_XML`. |
| The size of a pool | No pool | The second argument of `kmip_pool_new` and `kmip_async_pool_new` ([pools](pools.md)). |

### What is accepted

| Field | Default | In [configuration.md](../configuration.md#what-is-accepted) |
|---|---|---|
| `versions` | 2.0, 2.1 and 3.0 | `.versions`; with one version, `.version`: that one, without asking the server. A list of `KMIP_VERSION_*`. |
| `max_message_size` | 16 MiB | `.limits`: the largest response read, in bytes |
| `max_depth` | 64 levels | `.limits`: the deepest nesting read |
| `minimum_tls_version` | `KMIP_TLS_1_2` | `TlsConfig::minimum_version`. The other is `KMIP_TLS_1_3`. |
| `cipher_list`, `cipher_suites` | OpenSSL's | `TlsConfig::cipher_list`, `cipher_suites` |

### How the library behaves with a server

Off by default, because the default is what KMIP says.

| Field | Default | In [configuration.md](../configuration.md#how-the-library-behaves-with-a-server) |
|---|---|---|
| `enumeration_names` | `KMIP_ENUMERATION_NAMES_BY_NAME` | `.enumeration_names`. The other is `KMIP_ENUMERATION_NAMES_HEXADECIMAL`. |
| `unreadable_attributes` | `KMIP_UNREADABLE_ATTRIBUTES_FAIL` | `.unreadable_attributes`. With `KMIP_UNREADABLE_ATTRIBUTES_KEEP` they are in `unread_attributes` of the response. Also `kmip_client_set_unreadable_attributes`. |
| `vendors` | None | `.vendor`: a list of `kmip_vendor` ([vendors](vendors.md#telling-the-client-which-product-the-server-is)). Also `kmip_client_add_vendor`. |
| `extension_names` | `KMIP_EXTENSION_NAMES_HEXADECIMAL` | `.extension_names`. The other is `KMIP_EXTENSION_NAMES_BY_NAME`. |

### What it tells

| Field | Default | In [configuration.md](../configuration.md#what-it-tells) |
|---|---|---|
| `trace` | Null: nothing | `.trace`: a `kmip_trace_function` ([diagnostics](diagnostics.md#a-trace-of-every-exchange)). Also `kmip_client_set_trace`. |
| `trace_user` | Null | What that function is given as its first argument. It must stay valid as long as the client or the pool. |

### A product: `kmip_vendor`

| Field | Default | Meaning |
|---|---|---|
| `product` | none: required | The product, by full name or first word. |
| `versioned` | `false`: any version | Whether the version below is given. |
| `major`, `minor`, `patch` | | The version of the product. |

## One request: `kmip_call`

Given to `kmip_send_with` and the functions like it; null is the same as
`KMIP_CALL_INIT` ([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)).

| Field | Default | Meaning |
|---|---|---|
| `asynchronous` | 0: nothing is said | The *Asynchronous Indicator*: a `KMIP_ASYNCHRONOUS_INDICATOR_*` ([batches](batches.md#a-server-that-answers-later)). |
| `extensions` | None | Fields of a vendor after those of the request ([vendors](vendors.md#sending)). |
| `values_as_given` | `false` | Enumeration values sent as given, unchecked ([vendors](vendors.md#what-a-server-accepts-and-kmip-does-not-say)). |

A batch has its two settings as functions:
`kmip_batch_set_error_continuation` and `kmip_batch_set_asynchronous`
([batches](batches.md)).

## Names in JSON and XML: `kmip_naming`

Given to `kmip_item_encode_naming` and `kmip_item_decode_naming`; null is
the names of the specification only ([vendors](vendors.md#json-and-xml)).

| Field | Default | Meaning |
|---|---|---|
| `vendors` | None | The products whose names are understood when reading: a list of texts. |
| `vendor_names` | `false`: hexadecimal | Whether their items are written by name. |
| `hexadecimal_enumerations` | `false`: by name | Whether the enumeration values of KMIP are written as numbers. |

## A listener: `kmip_listener_options`

Given to `kmip_listener_bind`
([what the listener accepts](server-requests.md#what-the-listener-accepts)).

| Field | Default |
|---|---|
| `address` | none: required |
| `certificate_file` and `key_file`, or `certificate_pem` and `key_pem`, or `pkcs12` and `pkcs12_password` | none: one of the three is required |
| `key_passphrase` | null: an encrypted PEM key is `KMIP_STATUS_CONFIGURATION` |
| `ca_file`, `ca_pem` | none: required, unless `insecure_accept_anyone` |
| `insecure_accept_anyone` | `false` |
| `encoding` | `KMIP_ENCODING_TTLV` |
| `https`, `https_path` | `false`; `/kmip` |
| `timeout_ms` | 30 seconds |
| `accept_timeout_ms` | 0: `kmip_listener_accept` waits for as long as it takes |
| `max_message_size`, `max_depth` | 16 MiB, 64 levels |

## The structures of functions

Three structures hold functions of the program instead of settings. They
have no `_INIT` macro: a designated initialiser leaves the rest null.

| Structure | Fields | Guide |
|---|---|---|
| `kmip_transport` | `user`, `exchange`, `close` | [A transport of your own](connecting.md#a-transport-of-your-own) |
| `kmip_handler` | `user`, `on_put`, `on_notify`, `on_query` | [The handler](server-requests.md#the-handler) |
| `kmip_event` | `kind`, `text`, `message`, `elapsed_us`, `host`, `port`, `attempt`, `attempts`, `error`, `hint`: filled by the library, read by a trace function | [A trace of every exchange](diagnostics.md#a-trace-of-every-exchange) |

## What is not a setting

The same things as in every language
([what is not a setting](../configuration.md#what-is-not-a-setting)). One
more is the header's:

- **The thread of an asynchronous pool.** There is one, and the library
  starts it; its name, priority and affinity are not settings.
