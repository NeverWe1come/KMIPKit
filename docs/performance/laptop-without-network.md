# KMIPKit performance without a network

> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on 2026-12-12 08:27 UTC. Run it again rather than edit it.

| | |
|---|---|
| Measured against | nothing: a server in the same process |
| Processor | 12th Gen Intel(R) Core(TM) i7-12700H, 20 logical cores |
| Memory | 7.6 GB |
| System | Ubuntu 26.04.1 LTS, kernel 6.18.58.1-microsoft-standard-WSL2 |
| KMIPKit | 0.3.0, built in release |
| Each scenario | 500.00 ms of warm-up, not counted, then 2000.00 ms measured |

To measure it again:

```bash
cargo run --release -p kmipkit-bench -- codec --seconds 2 --warmup 0.5 --output docs/performance/laptop-without-network.md
```

A call made against a server in the same process, which answers at once from a cache: what is left is the library, from the application's call to its typed response. Then each step of writing a request and of reading a response, on its own.

## Whole calls

| Call | Time of one call | Calls per second, one thread |
|---|---:|---:|
| Get (AES-256 key) | 2.19 µs | 455996 |
| Encrypt 1 KiB | 2.94 µs | 340252 |
| Encrypt 64 KiB | 111.3 µs | 8981 |
| Create (AES-256 key) | 1.71 µs | 585823 |
| Batch of 100 Get | 212.8 µs | 4698 |

## Steps

| Message | TTLV size | Step | Time | Throughput |
|---|---:|---|---:|---:|
| Get, request | 120 B | typed message to tree | 0.16 µs | 750 MB/s |
| Get, request | 120 B | tree to TTLV bytes | 0.09 µs | 1304 MB/s |
| Get, request | 120 B | tree to JSON text | 1.55 µs | 77 MB/s |
| Get, request | 120 B | tree to XML text | 2.04 µs | 59 MB/s |
| Get, response | 280 B | TTLV bytes to tree | 0.53 µs | 525 MB/s |
| Get, response | 280 B | JSON text to tree | 10.8 µs | 26 MB/s |
| Get, response | 280 B | XML text to tree | 9.25 µs | 30 MB/s |
| Get, response | 280 B | tree to typed message | 0.36 µs | 778 MB/s |
| Encrypt 1 KiB, request | 1152 B | typed message to tree | 0.33 µs | 3534 MB/s |
| Encrypt 1 KiB, request | 1152 B | tree to TTLV bytes | 0.13 µs | 8930 MB/s |
| Encrypt 1 KiB, request | 1152 B | tree to JSON text | 3.61 µs | 319 MB/s |
| Encrypt 1 KiB, request | 1152 B | tree to XML text | 5.45 µs | 211 MB/s |
| Encrypt 1 KiB, response | 1184 B | TTLV bytes to tree | 0.48 µs | 2446 MB/s |
| Encrypt 1 KiB, response | 1184 B | JSON text to tree | 9.95 µs | 119 MB/s |
| Encrypt 1 KiB, response | 1184 B | XML text to tree | 8.00 µs | 148 MB/s |
| Encrypt 1 KiB, response | 1184 B | tree to typed message | 0.41 µs | 2902 MB/s |
| Encrypt 64 KiB, request | 65664 B | typed message to tree | 11.3 µs | 5798 MB/s |
| Encrypt 64 KiB, request | 65664 B | tree to TTLV bytes | 1.33 µs | 49187 MB/s |
| Encrypt 64 KiB, request | 65664 B | tree to JSON text | 115.4 µs | 569 MB/s |
| Encrypt 64 KiB, request | 65664 B | tree to XML text | 211.5 µs | 311 MB/s |
| Encrypt 64 KiB, response | 65696 B | TTLV bytes to tree | 11.3 µs | 5796 MB/s |
| Encrypt 64 KiB, response | 65696 B | JSON text to tree | 189.5 µs | 347 MB/s |
| Encrypt 64 KiB, response | 65696 B | XML text to tree | 123.0 µs | 534 MB/s |
| Encrypt 64 KiB, response | 65696 B | tree to typed message | 11.3 µs | 5797 MB/s |
| Batch of 100 Get, request | 6472 B | typed message to tree | 15.7 µs | 413 MB/s |
| Batch of 100 Get, request | 6472 B | tree to TTLV bytes | 4.71 µs | 1374 MB/s |
| Batch of 100 Get, request | 6472 B | tree to JSON text | 80.0 µs | 81 MB/s |
| Batch of 100 Get, request | 6472 B | tree to XML text | 102.4 µs | 63 MB/s |
| Batch of 100 Get, response | 20888 B | TTLV bytes to tree | 50.0 µs | 417 MB/s |
| Batch of 100 Get, response | 20888 B | JSON text to tree | 806.4 µs | 26 MB/s |
| Batch of 100 Get, response | 20888 B | XML text to tree | 694.7 µs | 30 MB/s |
| Batch of 100 Get, response | 20888 B | tree to typed message | 38.0 µs | 550 MB/s |
