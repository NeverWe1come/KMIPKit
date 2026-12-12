# KMIPKit performance against a server

> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on 2026-12-12 09:38 UTC. Run it again rather than edit it.

| | |
|---|---|
| Measured against | the instant server of kmipkit-bench, in the same process, over the loopback interface |
| Processor | Intel(R) Xeon(R) Platinum 8488C, 2 logical cores |
| Memory | 3.7 GB |
| System | Ubuntu 24.04.5 LTS, kernel 7.0.0-1021-aws |
| KMIPKit | 0.3.0, built in release |
| Each scenario | 1000.00 ms of warm-up, not counted, then 5000.00 ms measured |

To measure it again:

```bash
cargo run --release -p kmipkit-bench -- local --seconds 5 --warmup 1 --output local.md
```

*Operations per second* counts KMIP operations (a batch of 100 is 100). The times are of one call, from the moment the application makes it to the moment it has the typed response: the median (p50), the 95th and 99th percentiles, and the longest.

## Operations

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get (AES-256 key) | TTLV/TLS | 1 | 30160 | 33.0 µs | 37.1 µs | 43.9 µs | 450.0 µs | 0 |
| Encrypt 64 bytes (AES-GCM) | TTLV/TLS | 1 | 31111 | 32.0 µs | 35.7 µs | 42.5 µs | 550.7 µs | 0 |
| Encrypt 1 KiB (AES-GCM) | TTLV/TLS | 1 | 28847 | 34.1 µs | 39.1 µs | 46.0 µs | 524.8 µs | 0 |
| Encrypt 64 KiB (AES-GCM) | TTLV/TLS | 1 | 4679 | 214.3 µs | 230.4 µs | 237.5 µs | 1.24 ms | 0 |
| Create (AES-256 key) | TTLV/TLS | 1 | 31433 | 31.7 µs | 35.4 µs | 42.3 µs | 1.10 ms | 0 |

## Transports

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get | TTLV/TLS | 1 | 30353 | 32.9 µs | 36.5 µs | 43.3 µs | 500.7 µs | 0 |
| Get | TTLV/HTTPS | 1 | 24718 | 40.4 µs | 45.5 µs | 51.8 µs | 473.1 µs | 0 |
| Get | JSON/HTTPS | 1 | 15740 | 63.4 µs | 71.5 µs | 77.6 µs | 806.1 µs | 0 |
| Get | XML/HTTPS | 1 | 16775 | 59.3 µs | 67.2 µs | 73.3 µs | 791.2 µs | 0 |

## Profiles

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, standard KMIP (no profile) | TTLV/TLS | 1 | 29946 | 33.2 µs | 37.3 µs | 44.3 µs | 609.9 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/TLS | 1 | 29591 | 33.7 µs | 37.7 µs | 44.5 µs | 469.2 µs | 0 |
| Get, standard KMIP (no profile) | TTLV/HTTPS | 1 | 24720 | 40.4 µs | 45.3 µs | 51.7 µs | 631.0 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/HTTPS | 1 | 24105 | 41.4 µs | 46.6 µs | 53.0 µs | 1.73 ms | 0 |
| Get, standard KMIP (no profile) | JSON/HTTPS | 1 | 15765 | 63.2 µs | 71.3 µs | 77.7 µs | 776.3 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | JSON/HTTPS | 1 | 15488 | 64.4 µs | 72.8 µs | 79.0 µs | 590.4 µs | 0 |
| Get, standard KMIP (no profile) | XML/HTTPS | 1 | 17083 | 58.3 µs | 66.1 µs | 72.4 µs | 724.9 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | XML/HTTPS | 1 | 16737 | 59.8 µs | 67.3 µs | 73.4 µs | 462.1 µs | 0 |

## Connections

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, connection kept open | TTLV/TLS | 1 | 30051 | 33.2 µs | 36.9 µs | 43.6 µs | 475.7 µs | 0 |
| Get, a new connection per request | TTLV/TLS | 1 | 468 | 2.14 ms | 2.24 ms | 2.27 ms | 2.61 ms | 0 |

## Batches

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Batch of 1 Get | TTLV/TLS | 1 | 29771 | 33.5 µs | 37.7 µs | 44.4 µs | 581.6 µs | 0 |
| Batch of 10 Get | TTLV/TLS | 1 | 168004 | 59.6 µs | 66.9 µs | 73.1 µs | 644.7 µs | 0 |
| Batch of 100 Get | TTLV/TLS | 1 | 271080 | 368.1 µs | 396.1 µs | 403.1 µs | 688.4 µs | 0 |

## Concurrency

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, synchronous pool (threads) | TTLV/TLS | 1 | 29410 | 33.9 µs | 37.8 µs | 44.5 µs | 546.2 µs | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 1 | 27902 | 35.8 µs | 40.2 µs | 46.4 µs | 574.4 µs | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 4 | 68721 | 57.3 µs | 82.3 µs | 97.0 µs | 656.8 µs | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 4 | 70987 | 27.5 µs | 56.9 µs | 956.5 µs | 2.67 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 16 | 69241 | 223.1 µs | 342.8 µs | 424.0 µs | 1.27 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 16 | 73384 | 26.8 µs | 1.08 ms | 5.11 ms | 14.75 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 64 | 53242 | 1.08 ms | 1.68 ms | 2.12 ms | 62.35 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 64 | 69262 | 27.6 µs | 8.03 ms | 17.65 ms | 44.44 ms | 0 |
