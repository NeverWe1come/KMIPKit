# KMIPKit performance against a server

> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on 2026-12-12 09:44 UTC. Run it again rather than edit it.

| | |
|---|---|
| Measured against | the instant server of kmipkit-bench, server m7i-flex.large at 172.31.90.41, client c7i-flex.large |
| Processor | Intel(R) Xeon(R) Platinum 8488C, 2 logical cores |
| Memory | 3.7 GB |
| System | Ubuntu 24.04.5 LTS, kernel 7.0.0-1021-aws |
| KMIPKit | 0.3.0, built in release |
| Each scenario | 1000.00 ms of warm-up, not counted, then 5000.00 ms measured |

To measure it again:

```bash
cargo run --release -p kmipkit-bench -- run --seconds 5 --warmup 1 --host 172.31.90.41 --server-name localhost --ca certs/instant/ca.pem --cert certs/instant/client.pem --key certs/instant/client.key --name 'the instant server of kmipkit-bench, server m7i-flex.large at 172.31.90.41, client c7i-flex.large' --output instant.md
```

*Operations per second* counts KMIP operations (a batch of 100 is 100). The times are of one call, from the moment the application makes it to the moment it has the typed response: the median (p50), the 95th and 99th percentiles, and the longest.

## Operations

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get (AES-256 key) | TTLV/TLS | 1 | 7640 | 122.0 µs | 166.7 µs | 375.0 µs | 874.0 µs | 0 |
| Encrypt 64 bytes (AES-GCM) | TTLV/TLS | 1 | 7617 | 121.5 µs | 178.2 µs | 372.7 µs | 902.3 µs | 0 |
| Encrypt 1 KiB (AES-GCM) | TTLV/TLS | 1 | 7559 | 122.3 µs | 188.8 µs | 362.1 µs | 801.0 µs | 0 |
| Encrypt 64 KiB (AES-GCM) | TTLV/TLS | 1 | 2512 | 393.2 µs | 477.6 µs | 647.7 µs | 1.04 ms | 0 |
| Create (AES-256 key) | TTLV/TLS | 1 | 8034 | 116.3 µs | 159.4 µs | 345.8 µs | 1.90 ms | 0 |

## Transports

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get | TTLV/TLS | 1 | 7751 | 119.9 µs | 180.7 µs | 359.1 µs | 795.1 µs | 0 |
| Get | TTLV/HTTPS | 1 | 6537 | 145.7 µs | 198.4 µs | 341.3 µs | 1.26 ms | 0 |
| Get | JSON/HTTPS | 1 | 6253 | 149.7 µs | 205.1 µs | 381.6 µs | 781.9 µs | 0 |
| Get | XML/HTTPS | 1 | 6331 | 147.8 µs | 204.7 µs | 348.0 µs | 1.19 ms | 0 |

## Profiles

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, standard KMIP (no profile) | TTLV/TLS | 1 | 8102 | 116.0 µs | 151.1 µs | 348.6 µs | 971.0 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/TLS | 1 | 8157 | 114.9 µs | 151.7 µs | 353.4 µs | 1.46 ms | 0 |
| Get, standard KMIP (no profile) | TTLV/HTTPS | 1 | 6507 | 147.2 µs | 198.3 µs | 329.8 µs | 903.2 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/HTTPS | 1 | 6347 | 148.1 µs | 218.1 µs | 373.3 µs | 1.72 ms | 0 |
| Get, standard KMIP (no profile) | JSON/HTTPS | 1 | 6377 | 148.0 µs | 209.9 µs | 410.8 µs | 832.2 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | JSON/HTTPS | 1 | 6445 | 147.6 µs | 202.7 µs | 402.9 µs | 1.15 ms | 0 |
| Get, standard KMIP (no profile) | XML/HTTPS | 1 | 6637 | 146.6 µs | 201.8 µs | 388.4 µs | 968.4 µs | 0 |
| Get, profile Cosmian KMS 5.30.0 | XML/HTTPS | 1 | 6626 | 146.5 µs | 202.4 µs | 405.2 µs | 1.06 ms | 0 |

## Connections

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, connection kept open | TTLV/TLS | 1 | 8083 | 116.1 µs | 152.7 µs | 344.9 µs | 998.0 µs | 0 |
| Get, a new connection per request | TTLV/TLS | 1 | 419 | 2.37 ms | 2.61 ms | 2.80 ms | 4.68 ms | 0 |

## Batches

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Batch of 1 Get | TTLV/TLS | 1 | 7445 | 124.7 µs | 186.2 µs | 380.1 µs | 835.2 µs | 0 |
| Batch of 10 Get | TTLV/TLS | 1 | 61290 | 151.4 µs | 223.3 µs | 438.2 µs | 947.5 µs | 0 |
| Batch of 100 Get | TTLV/TLS | 1 | 207240 | 464.6 µs | 586.2 µs | 797.0 µs | 1.51 ms | 0 |

## Concurrency

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, synchronous pool (threads) | TTLV/TLS | 1 | 7851 | 117.9 µs | 180.2 µs | 363.3 µs | 836.4 µs | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 1 | 7419 | 126.7 µs | 176.4 µs | 355.7 µs | 966.2 µs | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 4 | 27396 | 146.9 µs | 180.8 µs | 258.6 µs | 1.01 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 4 | 27584 | 146.3 µs | 184.5 µs | 242.0 µs | 869.5 µs | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 16 | 81730 | 191.6 µs | 256.8 µs | 328.4 µs | 1.21 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 16 | 81960 | 192.2 µs | 254.3 µs | 301.2 µs | 1.29 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 64 | 88026 | 612.5 µs | 1.26 ms | 1.76 ms | 25.40 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 64 | 91419 | 698.9 µs | 994.4 µs | 1.11 ms | 3.81 ms | 0 |
