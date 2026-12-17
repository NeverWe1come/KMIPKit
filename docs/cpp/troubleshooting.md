# Troubleshooting

Part of the [C++ guide](../cpp.md). The messages of the errors are those of
the C library, with the names of C++ in their hints:
[the C page](../c/troubleshooting.md) lists them by message, with the cause of
each.

## `kmipkit_c` not found at configure or link time

Pass `-DKMIPKIT_C_INCLUDE_DIR=...` and `-DKMIPKIT_C_LIBRARY=...` explicitly to
CMake, or run `cargo build -p kmipkit-ffi --release --locked` first when
building inside the KMIPKit repository. From 1.1.0 on,
`-DKMIPKIT_CPP_FETCH_C=ON` downloads the release archive instead
([install](install.md#fetching-the-c-library-with-cmake)).

## Downloading the C library fails

With `KMIPKIT_CPP_FETCH_C`, CMake stops at configure time and says why:
`SHA256SUMS: ... (is there such a release?)` when GitHub cannot be reached
or the release does not exist; `HASH mismatch` when the archive is not the
one the release's `SHA256SUMS` lists (a proxy that rewrites downloads, or a
damaged file: nothing is unpacked); `outside the archive's directory:
refused` for an archive that is not one of a release. Behind a proxy,
CMake reads `https_proxy`. Or download and check the archive yourself
([from a release archive](install.md#from-a-release-archive)).

## Shared library not found at runtime

- **Linux**: `error while loading shared libraries: libkmipkit_c.so: cannot open shared object file`: set `LD_LIBRARY_PATH` to the directory containing `libkmipkit_c.so`, install it under `/usr/local/lib` and run `ldconfig`, or link with `-Wl,-rpath,<dir>`.
- **macOS**: `dyld: Library not loaded`: set `DYLD_LIBRARY_PATH` or embed `@rpath`.
- **Windows**: exit code `0xc0000135`: ensure `kmipkit_c.dll` and OpenSSL DLLs are in the executable directory or on `PATH`.

## ABI version mismatch

`kmipkit::check_abi()` throws `LibraryError` if the loaded `kmipkit_c` library
reports a different ABI version than `kmipkit::kExpectedAbiVersion`. Upgrade
or rebuild `kmipkit_c` and `kmipkit::cpp` from matching releases.

## TLS handshake failures

Check `err.hint()` on the caught `kmipkit::Error`:

- Self-signed / unknown CA: set `opts.ca_file` (or `opts.ca_pem`) to the CA that signed the server certificate.
- Hostname mismatch: set `opts.server_name` to a DNS SAN present in the server certificate.
- Mutual TLS rejection: provide both `opts.certificate_file` and `opts.key_file` (plus `opts.key_passphrase` if the private key is encrypted).

## Server refuses standard KMIP encodings

Some KMS products require non-standard attribute encodings or version quirks.
Check `client.detect_profile()` or apply a built-in profile with
`opts.with_profile(kmipkit::Profile::find(product, version))`. If the server is
not listed yet, run `kmipkit::Probe::run` ([probe](probe.md)) to measure it.

## Debugging wire traffic

Enable structured logs via `kmipkit::ScopedLogger` / `kmipkit::set_logger`,
attach `ClientOptions::trace`, or preview requests with
`client.preview_request(req)` ([diagnostics](diagnostics.md)).
