# Every setting

Part of the [C++ guide](../cpp.md). For what each option means across every
language and when to change it, see [configuration.md](../configuration.md).

## `ClientOptions`

| Field | Type | Default | Meaning |
|---|---|---|---|
| `host` | `std::string` | `""` | Server hostname or IP address. |
| `port` | `std::uint16_t` | `5696` | TCP port (`5696` for TLS, or server HTTPS port). |
| `ca_file` / `ca_pem` | `std::optional<std::string>` / `std::vector<std::uint8_t>` | empty | CA bundle authenticating the server certificate. |
| `certificate_file` / `certificate_pem` | `std::optional<std::string>` / `std::vector<std::uint8_t>` | empty | Client certificate for mTLS. |
| `key_file` / `key_pem` | `std::optional<std::string>` / `Secret` | empty | Client private key for mTLS. |
| `key_passphrase` | `std::optional<Secret>` | `std::nullopt` | Passphrase for an encrypted PEM private key. |
| `pkcs12` / `pkcs12_password` | `Secret` / `std::optional<Secret>` | empty | PKCS#12 identity bundle and passphrase. |
| `server_name` | `std::optional<std::string>` | `std::nullopt` | TLS SNI and hostname verification override. |
| `insecure_skip_verification` | `bool` | `false` | Skip TLS server certificate verification (testing only). |
| `minimum_tls_version` / `maximum_tls_version` | `std::optional<TlsVersion>` | library default | Allowed TLS protocol version range. |
| `cipher_list` / `cipher_suites` | `std::optional<std::string>` | library default | TLS 1.2 cipher list and TLS 1.3 cipher suites. |
| `groups` | `std::optional<std::string>` | OpenSSL's | The key exchange groups to offer, in OpenSSL's format (`"X25519MLKEM768:x25519"`); `Client::tls_details` says which one was agreed on ([post-quantum TLS](connecting.md#key-exchange-groups-and-post-quantum-tls)). |
| `https` / `https_path` | `bool` / `std::optional<std::string>` | `false` / `"/kmip"` | Use HTTPS transport and request path. |
| `encoding` | `Encoding` | `Encoding::Ttlv` | Wire encoding (`Ttlv`, `Json`, `Xml`). |
| `versions` | `std::vector<Version>` | `{}` (all) | Allowed KMIP protocol versions ; the server's preference decides among them. |
| `timeout` / `connect_timeout` / `exchange_timeout` | `std::optional<std::chrono::milliseconds>` | library default | Overall, connect, and per-exchange timeouts. Negative: no limit. Zero is refused. |
| `pool_wait` | `std::optional<std::chrono::milliseconds>` | library default | Maximum wait in `Pool::get()`. Negative: for ever. Zero: one millisecond, the shortest wait; `Pool::try_get()` does not wait. |
| `max_message_size` / `max_depth` | `std::size_t` | `0` (library default) | Incoming message size and TTLV nesting limits. |
| `username` / `password` | `std::optional<std::string>` / `std::optional<Secret>` | `std::nullopt` | Username/password KMIP credential. |
| `vendors` | `std::vector<Vendor>` | `{}` | Vendor extension tables enabled on the connection. |
| `connection` | `std::optional<ConnectionMode>` | library default | Connection reuse / reconnect mode. |
| `retry` / `connect_retry` | `std::optional<RetryPolicy>` | library default | Retry policies for requests and initial connect. A negative delay is refused. |
| `trace` | `TraceCallback` | empty | Per-connection trace event callback. |
| `request_hook` | `RequestHook` | empty | A function asked about every request before it leaves: send it, refuse it, or send it with fields added ([checking requests](request-hook.md)). `set_request_hook` of a `Client` or an `AsyncPool` changes it later. |
| `profile_product` / `profile_version` | `std::optional<std::string>` | `std::nullopt` | Server profile (`with_profile(Profile)` sets both). |

## Server compatibility

Both `ClientOptions` and `CallOptions` (and the reusable `Settings` bundle)
expose all 12 server-compatibility settings: `tag_names`, `enumeration_names`,
`mask_names`, `extension_names`, `json_numbers`, `json_date_times`,
`structure_types`, `xml_namespace`, `text_reading`, `unreadable_attributes`,
`keep_unread_answer`, and `identifier_check` (plus `negotiation` on
`ClientOptions`). `set_settings` changes them on a connected `Client` or an
`AsyncPool` ([changing the pool](concurrency.md#changing-the-asynchronous-pool));
a `Pool` has nothing to change once made. Precedence is `CallOptions` > `ClientOptions` > `Profile` >
standard KMIP defaults.

## `CallOptions`

Per-request overrides passed to `client.send(req, call)`,
`client.send_raw(req, call)`, `batch.call_options(call)`, or
`.call(call)` on any shortcut:

- `asynchronous` (`std::optional<spec::AsynchronousIndicator>`) — whether the server may answer later: `Optional`, `Mandatory` or `Prohibited`.
- `extensions` (`std::vector<Item>`) — vendor extension items appended to the payload.
- `values_as_given` (`bool`) — preserve supplied enum/mask integers verbatim.
- `exchange_timeout` (`std::optional<std::chrono::milliseconds>`) — per-call timeout; zero is refused. `Client::over` refuses it, since its transport cannot limit one exchange; `AsyncPool::over` does limit it.
- All 12 `Settings` fields (or apply a bundle via `call.with_settings(s)`).
