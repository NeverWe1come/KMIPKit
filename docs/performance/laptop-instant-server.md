# KMIPKit performance against a server

> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on 2026-12-12 08:30 UTC. Run it again rather than edit it.

| | |
|---|---|
| Measured against | the instant server of kmipkit-bench, in the same process, over the loopback interface |
| Processor | 12th Gen Intel(R) Core(TM) i7-12700H, 20 logical cores |
| Memory | 7.6 GB |
| System | Ubuntu 26.04.1 LTS, kernel 6.18.58.1-microsoft-standard-WSL2 |
| KMIPKit | 0.3.0, built in release |
| Each scenario | 1000.00 ms of warm-up, not counted, then 5000.00 ms measured |

To measure it again:

```bash
cargo run --release -p kmipkit-bench -- local --output docs/performance/laptop-instant-server.md
```

*Operations per second* counts KMIP operations (a batch of 100 is 100). The times are of one call, from the moment the application makes it to the moment it has the typed response: the median (p50), the 95th and 99th percentiles, and the longest.

## Operations

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get (AES-256 key) | TTLV/TLS | 1 | 20045 | 46.0 µs | 69.1 µs | 119.8 µs | 848.6 µs | 0 |
| Encrypt 64 bytes (AES-GCM) | TTLV/TLS | 1 | 20242 | 45.5 µs | 68.4 µs | 117.6 µs | 769.5 µs | 0 |
| Encrypt 1 KiB (AES-GCM) | TTLV/TLS | 1 | 19214 | 48.5 µs | 71.9 µs | 114.3 µs | 737.3 µs | 0 |
| Encrypt 64 KiB (AES-GCM) | TTLV/TLS | 1 | 4657 | 201.3 µs | 280.3 µs | 361.9 µs | 1.11 ms | 0 |
| Create (AES-256 key) | TTLV/TLS | 1 | 20671 | 45.6 µs | 62.9 µs | 100.8 µs | 854.7 µs | 0 |

## Transports

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get | TTLV/TLS | 1 | 20013 | 46.9 µs | 66.4 µs | 107.4 µs | 616.8 µs | 0 |
| Get | TTLV/HTTPS | 1 | 17508 | 53.5 µs | 77.8 µs | 122.9 µs | 703.6 µs | 0 |
| Get | JSON/HTTPS | 1 | 11641 | 78.6 µs | 126.0 µs | 196.3 µs | 1.89 ms | 0 |
| Get | XML/HTTPS | 1 | 12204 | 75.7 µs | 117.4 µs | 178.6 µs | 2.75 ms | 0 |

## Profiles

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, standard KMIP (no profile) | TTLV/TLS | 1 | 19912 | 46.8 µs | 67.7 µs | 112.8 µs | 986.4 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/TLS | 1 | 19425 | 47.5 µs | 73.2 µs | 120.1 µs | 617.6 µs | 0 |
| Get, standard KMIP (no profile) | TTLV/HTTPS | 1 | 17279 | 53.3 µs | 82.2 µs | 137.4 µs | 1.56 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/HTTPS | 1 | 17142 | 54.2 µs | 80.6 µs | 133.7 µs | 831.9 µs | 0 |
| Get, standard KMIP (no profile) | JSON/HTTPS | 1 | 11797 | 78.8 µs | 118.1 µs | 183.1 µs | 1.40 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | JSON/HTTPS | 1 | 11676 | 79.6 µs | 120.0 µs | 181.1 µs | 1.70 ms | 0 |
| Get, standard KMIP (no profile) | XML/HTTPS | 1 | 12294 | 75.6 µs | 114.7 µs | 176.1 µs | 778.0 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | XML/HTTPS | 1 | 12238 | 76.1 µs | 112.5 µs | 177.9 µs | 1.58 ms | 0 |

## Connections

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, connection kept open | TTLV/TLS | 1 | 19959 | 46.9 µs | 66.6 µs | 108.6 µs | 930.8 µs | 0 |
| Get, a new connection per request | TTLV/TLS | 1 | 186 | 5.34 ms | 5.73 ms | 5.98 ms | 6.24 ms | 0 |

## Batches

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Batch of 1 Get | TTLV/TLS | 1 | 20019 | 46.4 µs | 66.8 µs | 114.9 µs | 1.36 ms | 0 |
| Batch of 10 Get | TTLV/TLS | 1 | 130434 | 71.2 µs | 109.1 µs | 164.6 µs | 939.8 µs | 0 |
| Batch of 100 Get | TTLV/TLS | 1 | 300340 | 323.9 µs | 401.6 µs | 495.6 µs | 1.02 ms | 0 |

## Concurrency

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, synchronous pool (threads) | TTLV/TLS | 1 | 19615 | 47.5 µs | 68.8 µs | 116.4 µs | 1.57 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 1 | 18759 | 49.7 µs | 70.7 µs | 122.6 µs | 753.4 µs | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 4 | 62888 | 60.6 µs | 86.9 µs | 103.2 µs | 2.98 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 4 | 57291 | 63.9 µs | 112.0 µs | 149.0 µs | 555.5 µs | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 16 | 186276 | 69.1 µs | 185.0 µs | 297.2 µs | 13.59 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 16 | 121074 | 117.4 µs | 237.1 µs | 375.4 µs | 11.95 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 64 | 455212 | 114.2 µs | 285.4 µs | 426.6 µs | 6.08 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 64 | 168150 | 318.2 µs | 801.1 µs | 2.05 ms | 7.84 ms | 0 |
