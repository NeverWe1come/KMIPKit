# Changelog

All notable changes to the C++ binding (`kmipkit-cpp`) are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Initial C++20 binding (`kmipkit::cpp`) over the `kmipkit_c` C ABI with zero external runtime dependencies.
- Code generator (`cargo xtask cpp`) producing KMIP 2.0/2.1/3.0 specification constants, vendor constants, all 66 typed operation request/response structs, client/async-pool/batch methods, and C-to-C++ diagnostic name translations.
- Full runtime API: RAII `Client`, `Pool`, `AsyncPool` (`std::future` + `std::stop_token`), `Batch` with typed `Receipt<T>`, all 24 fluent shortcuts, `Item`, `Attributes`, `Structures`, Cosmian vendor helpers, `Profile`/`Settings`/`CallOptions`, typed `Error` hierarchy with `ErrorOrigin` and `UnreadAnswer`, `Logs`/`Trace`, `Listener`/`Handler` server-request support, `Probe`, and `CustomTransport`.
- Request hook: `ClientOptions::request_hook` and `Client::set_request_hook` give a client, a pool or an asynchronous pool a `RequestHook`, asked about every request before it leaves. Its `Verdict` sends the request, refuses it (`RefusedError`, `ErrorKind::Refused`, nothing sent) or sends it with fields added. A hook that throws refuses.
- An `AsyncPool` can be changed while it is used: `add_credential`, `remove_credential`, `add_vendor`, `set_unreadable_attributes`, `set_settings` (and `settings`), `set_trace` and `set_request_hook`. They do not wait, and hold for the requests that take a connection after them. A replaced trace or hook is let go once the requests sent before are answered.
- `AsyncPool::over`: an asynchronous pool of one connection over an `AsyncTransport` of the program, which gives each answer to an `AsyncReply` from any thread. An exchange that fails, is never answered or runs out of time closes the transport.
- `ClientOptions::groups`, the key exchange groups TLS offers (`X25519MLKEM768`), and `Client::tls_details`, with the version, cipher suite and group agreed on.
- `Batch::ephemeral(receipt)`: the server keeps the output of that request instead of returning it, so a key is changed under encrypted data without the plaintext reaching the program.
- `ListenerOptions::handshake_timeout`, the bound of the whole TLS handshake with a server that connects (by default, `timeout`).
- What a function of a `Handler` throws, other than a `Refusal`, is a line of the logs at `LogLevel::Error` with the target `kmipkit`, as in the other bindings; the server is still told only that it failed.
- CMake package config (`find_package(kmipkit-cpp)`), `pkg-config` (`kmipkit-cpp.pc`), CTest integration suite, 16 runnable examples, verification battery (`verifications/cpp`), and full documentation.

### Fixed

- `AsyncPool::close` was refused in any function the library calls, such as a
  trace of a `Client`. Now only in those an `AsyncPool` calls and in a logger,
  where it could wait for itself.
- Hints name `Listener::close`, `Error::unread_answer`, `Attributes::add_item`
  and `vendors::cosmian::CertificateAttributes`, not the functions of C.

### Changed

- A batch of requests of a server stops at the first that fails, as KMIP
  says, unless it says *Continue*; *Undo* is refused (*Feature Not
  Supported*). Before, the rest was always performed.
- A client's whole TLS handshake is bounded by its `timeout`, not only each
  read and write of it. `Client::serve` is refused at once on a client that
  opens a connection per request or uses HTTPS.

### Fixed

- A `Handler` changed while it serves goes on with the functions it had: one
  that replaced itself was destroyed while it ran.
- The profile of a version is asked with that version: `Profile::find`,
  `check`, `from_file` and `from_string` require it, and `load` and
  `load_text` return nothing. Without one, the first two always failed and the
  others gave an empty profile.
- Two `set_logger` at once, one from inside a callback, no longer leave the
  level of one with the callback of the other.
- Bytes of length zero reach the library as such (`Item::decode`, `respond`,
  `Structures::key_block`, `Structures::certificate`), and an empty answer of a
  transport of the program is an invalid response, as in the other bindings.
- `CryptographicParameters::input_key_material` and `random` are a `Secret`,
  wiped when freed.
- `ProbeOptions::connection` starts with the port a probe asks for, 0.
- Nothing leaks, and a key is still wiped, when memory runs out while what the
  library gives is copied.
- The functions the library calls have C linkage.
- The `encrypt` example asks for a tag of 16 bytes, not of 128.
- `RetryPolicy` has the defaults of the library, as in every other binding: it
  repeated three times where they repeat none.
