# KMIPKit performance against a server

> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on 2026-12-12 08:52 UTC. Run it again rather than edit it.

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
| Get (AES-256 key) | TTLV/TLS | 1 | 18817 | 47.2 µs | 83.5 µs | 120.4 µs | 690.7 µs | 0 |
| Encrypt 64 bytes (AES-GCM) | TTLV/TLS | 1 | 19555 | 46.6 µs | 76.1 µs | 124.5 µs | 824.4 µs | 0 |
| Encrypt 1 KiB (AES-GCM) | TTLV/TLS | 1 | 16221 | 50.5 µs | 110.0 µs | 181.1 µs | 2.37 ms | 0 |
| Encrypt 64 KiB (AES-GCM) | TTLV/TLS | 1 | 4595 | 202.3 µs | 285.9 µs | 360.0 µs | 858.8 µs | 0 |
| Create (AES-256 key) | TTLV/TLS | 1 | 20587 | 45.5 µs | 63.7 µs | 105.5 µs | 2.06 ms | 0 |

## Transports

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get | TTLV/TLS | 1 | 17761 | 47.5 µs | 93.2 µs | 142.5 µs | 1.23 ms | 0 |
| Get | TTLV/HTTPS | 1 | 16808 | 53.4 µs | 94.4 µs | 141.7 µs | 762.0 µs | 0 |
| Get | JSON/HTTPS | 1 | 10915 | 79.8 µs | 146.4 µs | 209.3 µs | 855.2 µs | 0 |
| Get | XML/HTTPS | 1 | 11649 | 75.3 µs | 135.9 µs | 194.8 µs | 732.6 µs | 0 |

## Profiles

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, standard KMIP (no profile) | TTLV/TLS | 1 | 17026 | 48.1 µs | 105.0 µs | 175.8 µs | 2.72 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/TLS | 1 | 17503 | 48.3 µs | 99.8 µs | 152.5 µs | 1.05 ms | 0 |
| Get, standard KMIP (no profile) | TTLV/HTTPS | 1 | 14985 | 54.7 µs | 119.7 µs | 189.9 µs | 1.16 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/HTTPS | 1 | 15483 | 54.8 µs | 109.2 µs | 162.7 µs | 1.62 ms | 0 |
| Get, standard KMIP (no profile) | JSON/HTTPS | 1 | 10741 | 80.7 µs | 146.9 µs | 212.2 µs | 1.12 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | JSON/HTTPS | 1 | 10903 | 80.6 µs | 143.1 µs | 252.7 µs | 2.97 ms | 0 |
| Get, standard KMIP (no profile) | XML/HTTPS | 1 | 11789 | 75.1 µs | 133.5 µs | 217.5 µs | 898.6 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | XML/HTTPS | 1 | 11883 | 75.3 µs | 132.7 µs | 209.8 µs | 852.0 µs | 0 |

## Connections

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, connection kept open | TTLV/TLS | 1 | 19015 | 46.9 µs | 84.8 µs | 137.4 µs | 801.8 µs | 0 |
| Get, a new connection per request | TTLV/TLS | 1 | 593 | 1.64 ms | 1.90 ms | 2.65 ms | 7.80 ms | 0 |

## Batches

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Batch of 1 Get | TTLV/TLS | 1 | 19958 | 47.1 µs | 65.4 µs | 111.7 µs | 823.2 µs | 0 |
| Batch of 10 Get | TTLV/TLS | 1 | 130672 | 72.4 µs | 101.4 µs | 150.8 µs | 816.1 µs | 0 |
| Batch of 100 Get | TTLV/TLS | 1 | 299760 | 325.2 µs | 398.1 µs | 487.5 µs | 1.13 ms | 0 |

## Concurrency

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, synchronous pool (threads) | TTLV/TLS | 1 | 19711 | 48.3 µs | 62.6 µs | 104.1 µs | 667.2 µs | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 1 | 18979 | 50.0 µs | 65.3 µs | 108.5 µs | 702.4 µs | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 4 | 62564 | 61.0 µs | 89.0 µs | 105.0 µs | 2.03 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 4 | 58518 | 63.7 µs | 105.9 µs | 137.9 µs | 1.82 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 16 | 206432 | 69.8 µs | 161.8 µs | 217.2 µs | 7.64 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 16 | 108298 | 127.1 µs | 276.3 µs | 501.8 µs | 10.99 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 64 | 424803 | 118.5 µs | 315.4 µs | 561.1 µs | 12.79 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 64 | 176193 | 307.2 µs | 761.1 µs | 1.84 ms | 8.48 ms | 0 |
