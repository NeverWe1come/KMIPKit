# KMIPKit performance without a network

> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on 2026-12-12 09:35 UTC. Run it again rather than edit it.

| | |
|---|---|
| Measured against | nothing: a server in the same process |
| Processor | Intel(R) Xeon(R) Platinum 8488C, 2 logical cores |
| Memory | 3.7 GB |
| System | Ubuntu 24.04.5 LTS, kernel 7.0.0-1021-aws |
| KMIPKit | 0.3.0, built in release |
| Each scenario | 1000.00 ms of warm-up, not counted, then 5000.00 ms measured |

To measure it again:

```bash
cargo run --release -p kmipkit-bench -- codec --seconds 5 --warmup 1 --output codec.md
```

A call made against a server in the same process, which answers at once from a cache: what is left is the library, from the application's call to its typed response. Then each step of writing a request and of reading a response, on its own.

## Whole calls

| Call | Time of one call | Calls per second, one thread |
|---|---:|---:|
| Get (AES-256 key) | 3.31 µs | 302024 |
| Encrypt 1 KiB | 4.13 µs | 242014 |
| Encrypt 64 KiB | 126.8 µs | 7888 |
| Create (AES-256 key) | 2.63 µs | 380807 |
| Batch of 100 Get | 298.4 µs | 3352 |

## Steps

| Message | TTLV size | Step | Time | Throughput |
|---|---:|---|---:|---:|
| Get, request | 120 B | typed message to tree | 0.20 µs | 591 MB/s |
| Get, request | 120 B | tree to TTLV bytes | 0.11 µs | 1101 MB/s |
| Get, request | 120 B | tree to JSON text | 1.91 µs | 63 MB/s |
| Get, request | 120 B | tree to XML text | 2.30 µs | 52 MB/s |
| Get, response | 280 B | TTLV bytes to tree | 0.64 µs | 436 MB/s |
| Get, response | 280 B | JSON text to tree | 11.9 µs | 24 MB/s |
| Get, response | 280 B | XML text to tree | 10.0 µs | 28 MB/s |
| Get, response | 280 B | tree to typed message | 0.45 µs | 621 MB/s |
| Encrypt 1 KiB, request | 1152 B | typed message to tree | 0.38 µs | 3040 MB/s |
| Encrypt 1 KiB, request | 1152 B | tree to TTLV bytes | 0.14 µs | 8113 MB/s |
| Encrypt 1 KiB, request | 1152 B | tree to JSON text | 4.30 µs | 268 MB/s |
| Encrypt 1 KiB, request | 1152 B | tree to XML text | 7.58 µs | 152 MB/s |
| Encrypt 1 KiB, response | 1184 B | TTLV bytes to tree | 0.57 µs | 2077 MB/s |
| Encrypt 1 KiB, response | 1184 B | JSON text to tree | 12.2 µs | 97 MB/s |
| Encrypt 1 KiB, response | 1184 B | XML text to tree | 9.36 µs | 127 MB/s |
| Encrypt 1 KiB, response | 1184 B | tree to typed message | 0.49 µs | 2431 MB/s |
| Encrypt 64 KiB, request | 65664 B | typed message to tree | 13.5 µs | 4861 MB/s |
| Encrypt 64 KiB, request | 65664 B | tree to TTLV bytes | 1.59 µs | 41298 MB/s |
| Encrypt 64 KiB, request | 65664 B | tree to JSON text | 137.1 µs | 479 MB/s |
| Encrypt 64 KiB, request | 65664 B | tree to XML text | 332.6 µs | 197 MB/s |
| Encrypt 64 KiB, response | 65696 B | TTLV bytes to tree | 13.5 µs | 4861 MB/s |
| Encrypt 64 KiB, response | 65696 B | JSON text to tree | 261.0 µs | 252 MB/s |
| Encrypt 64 KiB, response | 65696 B | XML text to tree | 174.0 µs | 378 MB/s |
| Encrypt 64 KiB, response | 65696 B | tree to typed message | 13.4 µs | 4911 MB/s |
| Batch of 100 Get, request | 6472 B | typed message to tree | 19.8 µs | 327 MB/s |
| Batch of 100 Get, request | 6472 B | tree to TTLV bytes | 5.64 µs | 1147 MB/s |
| Batch of 100 Get, request | 6472 B | tree to JSON text | 95.4 µs | 68 MB/s |
| Batch of 100 Get, request | 6472 B | tree to XML text | 111.6 µs | 58 MB/s |
| Batch of 100 Get, response | 20888 B | TTLV bytes to tree | 58.6 µs | 357 MB/s |
| Batch of 100 Get, response | 20888 B | JSON text to tree | 1.02 ms | 21 MB/s |
| Batch of 100 Get, response | 20888 B | XML text to tree | 659.7 µs | 32 MB/s |
| Batch of 100 Get, response | 20888 B | tree to typed message | 49.7 µs | 420 MB/s |
