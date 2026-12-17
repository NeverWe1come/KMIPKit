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

- `AsyncPool::close()` in a trace or a request hook of a `Client` could be
  refused as if it were on the pool's thread, in a program linked by MSVC in
  Release.
- With this version of the native library, a request that is not repeated (*Create*, *Encrypt*, *Sign*...) no longer
  fails because the server closed the connection while it was idle: that is
  seen before it is written, and it goes on a new connection
  ([connections](../../docs/connections.md#a-lost-connection-is-opened-again)).
- A shortcut that is kept is sent where its client was open when it was made,
  or throws: it used freed memory if the client had been destroyed, and went to
  the other server if another had taken its place.
- The `send` of a shortcut of a `Client` looks at its `std::stop_token`, which
  it ignored. `nothing_was_sent()` is true of a call cancelled before sending.
- A `Pool`, an `AsyncPool` or a `Client` may be moved or destroyed by a function
  that one of its own calls runs, and the options of a probe by its progress.
  A logger that closes the `Pool` that is closing no longer waits for itself.
- `set_logger` lets the previous function go without holding its lock: one
  whose captures change the logs when destroyed waited for itself.
- A failure inside the function of the logs is not given to that function
  again, without end.
- A `Refusal` with no reason (0) is *General Failure*: the server was told that
  the operation had succeeded.
- The extensions (`info.extensions`) of the answer a `Handler` gives to a
  *Query* are sent: they were left out.
- A moved-from `ProbeStop` is refused: the probe ran with nothing to stop it.
- An `AsyncPool` destroyed when no thread can be made no longer ends the
  program.
- What cannot be written of a request of an `AsyncPool` is an error of its
  future, as every other, not of the call.
- Bytes that a request must have are sent also when they are empty, and an empty
  list of masks is not the same as none: the fields that are an optional list of
  masks are now `std::optional<std::vector<...>>`.
- `Attributes::unique_identifier` takes the version, for KMIP 3.0.
- A short password does not stay in the memory of an `Item` assigned to.
- When memory runs out, no error, attributes or unread answer of the library
  leaks, `Attributes` stays whole, and a request whose receipt was not given
  is not in the batch.
- The text of a server in the error of a trace is as the server wrote it.
- `<kmipkit/types.hpp>` can be included alone.
- The installed CMake package and `kmipkit-cpp.pc` hold no path of the machine
  that built them. CMake 3.21 is needed, not 3.20.
- The examples check what they show: what is decrypted is what was encrypted,
  the signature is *Valid*, the rule of `request_hook` lets no key but AES be
  made, and text of a server is escaped.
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
- `Pool::get()` in a function that a client of that pool calls throws
  `LibraryError`: it could wait for ever for the connection of that call.
