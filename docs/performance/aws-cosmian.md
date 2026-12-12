# KMIPKit performance against a server

> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on 2026-12-12 09:41 UTC. Run it again rather than edit it.

| | |
|---|---|
| Measured against | Cosmian KMS 5.30.0 in Docker, server m7i-flex.large at 172.31.90.41, client c7i-flex.large |
| Processor | Intel(R) Xeon(R) Platinum 8488C, 2 logical cores |
| Memory | 3.7 GB |
| System | Ubuntu 24.04.5 LTS, kernel 7.0.0-1021-aws |
| KMIPKit | 0.3.0, built in release |
| Each scenario | 1000.00 ms of warm-up, not counted, then 5000.00 ms measured |

To measure it again:

```bash
cargo run --release -p kmipkit-bench -- run --seconds 5 --warmup 1 --host 172.31.90.41 --server-name localhost --wires ttlv-tls,ttlv-https,json-https --profile 'Cosmian KMS 5.30.0' --ca certs/cosmian/ca.crt --cert certs/cosmian/client.crt --key certs/cosmian/client.key --name 'Cosmian KMS 5.30.0 in Docker, server m7i-flex.large at 172.31.90.41, client c7i-flex.large' --output cosmian.md
```

*Operations per second* counts KMIP operations (a batch of 100 is 100). The times are of one call, from the moment the application makes it to the moment it has the typed response: the median (p50), the 95th and 99th percentiles, and the longest.

## Operations

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get (AES-256 key) | TTLV/TLS | 1 | 3331 | 283.9 µs | 396.7 µs | 612.7 µs | 1.41 ms | 0 |
| Encrypt 64 bytes (AES-GCM) | TTLV/TLS | 1 | 4471 | 208.4 µs | 292.9 µs | 513.3 µs | 2.24 ms | 0 |
| Encrypt 1 KiB (AES-GCM) | TTLV/TLS | 1 | 3954 | 234.4 µs | 379.9 µs | 568.5 µs | 1.25 ms | 0 |
| Encrypt 64 KiB (AES-GCM) | TTLV/TLS | 1 | 661 | 1.49 ms | 1.73 ms | 1.93 ms | 2.22 ms | 0 |
| Create (AES-256 key) | TTLV/TLS | 1 | 1370 | 462.5 µs | 785.4 µs | 14.75 ms | 17.55 ms | 0 |

## Transports

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get | TTLV/TLS | 1 | 3198 | 293.8 µs | 472.9 µs | 632.2 µs | 1.08 ms | 0 |
| Get | TTLV/HTTPS | 1 | 2949 | 326.8 µs | 388.2 µs | 668.6 µs | 1.26 ms | 0 |
| Get | JSON/HTTPS | 1 | 2440 | 397.1 µs | 473.6 µs | 709.8 µs | 1.05 ms | 0 |

## Profiles

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, standard KMIP (no profile) | TTLV/TLS | 1 | 3262 | 288.2 µs | 465.2 µs | 629.4 µs | 1.15 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/TLS | 1 | 3314 | 286.8 µs | 374.6 µs | 606.7 µs | 1.20 ms | 0 |
| Get, standard KMIP (no profile) | TTLV/HTTPS | 1 | 2985 | 325.7 µs | 376.8 µs | 626.4 µs | 1.36 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | TTLV/HTTPS | 1 | 2901 | 335.5 µs | 387.9 µs | 636.0 µs | 1.12 ms | 0 |
| Get, standard KMIP (no profile) | JSON/HTTPS | 1 | 2496 | 388.5 µs | 455.1 µs | 704.0 µs | 1.51 ms | 0 |
| Get, profile Cosmian KMS 5.30.0 | JSON/HTTPS | 1 | 2372 | 404.9 µs | 527.7 µs | 759.4 µs | 1.47 ms | 0 |

## Connections

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, connection kept open | TTLV/TLS | 1 | 3257 | 286.7 µs | 474.0 µs | 645.1 µs | 1.93 ms | 0 |
| Get, a new connection per request | TTLV/TLS | 1 | 395 | 2.51 ms | 2.80 ms | 2.97 ms | 3.85 ms | 0 |

## Batches

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Batch of 1 Get | TTLV/TLS | 1 | 3145 | 294.5 µs | 503.5 µs | 640.4 µs | 1.20 ms | 0 |
| Batch of 10 Get | TTLV/TLS | 1 | 8884 | 1.06 ms | 1.38 ms | 1.58 ms | 3.00 ms | 0 |
| Batch of 100 Get | TTLV/TLS | 1 | 11780 | 8.49 ms | 8.93 ms | 9.12 ms | 9.61 ms | 0 |

## Concurrency

| Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Get, synchronous pool (threads) | TTLV/TLS | 1 | 3163 | 296.6 µs | 482.9 µs | 638.3 µs | 2.08 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 1 | 3279 | 288.0 µs | 432.5 µs | 624.9 µs | 1.33 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 4 | 6510 | 597.2 µs | 916.5 µs | 1.09 ms | 2.27 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 4 | 6573 | 594.2 µs | 904.5 µs | 1.07 ms | 2.93 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 16 | 6667 | 2.13 ms | 5.31 ms | 7.09 ms | 14.90 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 16 | 6719 | 1.97 ms | 5.77 ms | 8.09 ms | 17.46 ms | 0 |
| Get, synchronous pool (threads) | TTLV/TLS | 64 | 6475 | 8.54 ms | 28.59 ms | 40.30 ms | 87.52 ms | 0 |
| Get, asynchronous pool (tokio tasks) | TTLV/TLS | 64 | 6451 | 8.50 ms | 30.50 ms | 43.18 ms | 101.58 ms | 0 |
