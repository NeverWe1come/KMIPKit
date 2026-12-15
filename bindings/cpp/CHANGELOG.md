# Changelog

All notable changes to the C++ binding (`kmipkit-cpp`) are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Initial C++20 binding (`kmipkit::cpp`) over the `kmipkit_c` C ABI with zero external runtime dependencies.
- Code generator (`cargo xtask cpp`) producing KMIP 2.0/2.1/3.0 specification constants, vendor constants, all 66 typed operation request/response structs, client/async-pool/batch methods, and C-to-C++ diagnostic name translations.
- Full runtime API: RAII `Client`, `Pool`, `AsyncPool` (`std::future` + `std::stop_token`), `Batch` with typed `Receipt<T>`, all 24 fluent shortcuts, `Item`, `Attributes`, `Structures`, Cosmian vendor helpers, `Profile`/`Settings`/`CallOptions`, typed `Error` hierarchy with `ErrorOrigin` and `UnreadAnswer`, `Logs`/`Trace`, `Listener`/`Handler` server-request support, `Probe`, and `CustomTransport`.
- CMake package config (`find_package(kmipkit-cpp)`), `pkg-config` (`kmipkit-cpp.pc`), CTest integration suite, 14 runnable examples, verification battery (`verifications/cpp`), and full documentation.
