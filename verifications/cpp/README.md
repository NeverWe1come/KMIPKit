# kmipkit-verify-cpp

The verification battery of KMIPKit, written in C++20 on the C++ binding
(`bindings/cpp`, `kmipkit::cpp`). It is the counterpart of `verifications/rust`:
the same command line, the same claims files (`verifications/claims`), the same
catalogue of checks and the same Markdown report, so that reports from every
language can be compared row by row. What the battery is and how to read its
report is in [`../README.md`](../README.md).

Its second purpose is to exercise the C++ binding end to end against real KMIP
servers: every check uses `kmipkit::Client`, `kmipkit::Batch`, `kmipkit::Item`,
`kmipkit::Attributes`, `kmipkit::Structures`, `kmipkit::Profile`, and
`kmipkit::spec::*`.

## Building

```sh
cargo build -p kmipkit-ffi --locked
cmake -S verifications/cpp -B verifications/cpp/build
cmake --build verifications/cpp/build
```

With AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cmake -S verifications/cpp -B verifications/cpp/build -DKMIPKIT_VERIFY_SANITIZE=ON
cmake --build verifications/cpp/build
```

It needs a C++20 compiler, CMake 3.20+, the KMIPKit C library (`kmipkit_c`),
and OpenSSL 3 (`libcrypto` and headers) for local cryptographic cross-checking.

## Running

```sh
C=/path/to/certs
verifications/cpp/build/kmipkit-verify-cpp \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims verifications/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.30.0 --output reports
```

`--help` lists every option; each one can also be passed via the environment
(`KMIPKIT_INTEROP_<OPTION>`). The report is written to
`<output>/<name>-results.md`.

## Sources

| File | Purpose |
|---|---|
| `main.cpp` | Entry point, transport/version loop, server identification, report writing |
| `options.cpp` | Command-line flags, `KMIPKIT_INTEROP_*` environment variables, `--profile` |
| `claims.cpp` | Claims file parser (`verifications/claims/*.claims`) |
| `catalogue.cpp` | The 17 report tables and all rows (checked against Rust by `cargo xtask check`) |
| `harness.cpp` | `Session`, Standard vs Flexible ways, outcomes, automatic cleanup |
| `kit.hpp`, `kit.cpp` | Shared KMIP steps (create, activate, register, inspect, retire) |
| `local.hpp`, `local.cpp` | Local OpenSSL 3 cryptography for cross-checking server outputs |
| `report.cpp` | Markdown report generator |
| `checks_*.cpp` | Connection, messages, operations, objects, algorithms, attributes, versions |
