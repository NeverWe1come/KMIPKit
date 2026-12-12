# Performance

How fast KMIPKit is, and where the time of a call goes: in the library, in
TLS and the network, or in the server. Everything here was measured with
`kmipkit-bench` (`crates/kmipkit-bench`), which anyone can run again
([below](#measuring-it-yourself)).

> **These are the first numbers, from a laptop.** Client and server ran on
> one machine (WSL 2, 8 logical cores), so they took processor time from
> each other, and there was no real network. Compare the rows with each
> other; do not take the absolute numbers as what a production machine
> gives. On this machine two runs of the same scenario differ by up to 10%.
> The numbers from two machines in a cloud, client and server apart,
> against a real KMS, will replace them.

## Three ways of measuring

A call to a KMS takes the time of the library, of TLS and the network, and
of the server. To tell them apart, the same calls are measured three ways:

| | What answers | What is measured |
|---|---|---|
| **Without a network** | A server in the same process, which answers at once from a cache | The library alone: building the request, writing it, reading the response, checking it |
| **An instant server** | `kmipkit-bench`'s own server, over TLS, which answers at once from a cache | The library, TLS and the network: everything but a key manager |
| **A real KMS** | Cosmian KMS, in Docker | What an application sees |

Each scenario warms up for a second, not counted, and is then measured for
five. The times are of one call, from the moment the application makes it
to the moment it has the typed response: the median (p50) and the 95th and
99th percentiles.

## In short

| | Result |
|---|---|
| The library's own time for a *Get* of a key | **2.2 µs** |
| One connection, one request after another, against the instant server | **18,800 *Get* per second**, p50 47 µs, p99 120 µs |
| The same, in batches of 100 requests | **300,000 *Get* per second** |
| 64 connections at once (synchronous pool, 64 threads) | **425,000 *Get* per second** |
| A new TLS connection for every request | 593 per second, 1.6 ms each |

Against the instant server, the library is about 5% of a call; the rest is
TLS, the kernel and the server's side. Against a real KMS, which does work
of its own and stores keys, the library's share is smaller still.

## Where the time goes

### The library

| Call, without a network | Time |
|---|---:|
| *Get* of an AES-256 key | 2.2 µs |
| *Create* of an AES-256 key | 1.7 µs |
| *Encrypt* of 1 KiB | 2.9 µs |
| *Encrypt* of 64 KiB | 111 µs |
| A batch of 100 *Get* | 213 µs (2.1 µs each) |

Most of a call is writing and reading the message. In TTLV, the encoding of
KMIP, a *Get* response of 280 bytes is read in 0.5 µs; the rest of the
2.2 µs is building the typed request and response and checking them
(identifiers, versions, the attributes of the answer).

The 64 KiB of *Encrypt* are copied a few times (into the request, the
message, the response): about 110 µs, which a real server's encryption and
network outweigh.

### The transport and the encoding

| *Get*, one connection | p50 | Per second |
|---|---:|---:|
| TTLV over TLS | 48 µs | 17,800 |
| TTLV over HTTPS | 53 µs | 16,800 |
| JSON over HTTPS | 80 µs | 10,900 |
| XML over HTTPS | 75 µs | 11,600 |

HTTPS adds its headers, about 6 µs. JSON and XML add the most: a text is
longer than TTLV and is parsed, and every name in it is looked up (the
*Get* response is read in 11 µs from JSON, against 0.5 µs from TTLV). Byte
strings (keys, data) are written as hexadecimal: twice the size, and 64 KiB
of data takes 0.1 to 0.2 ms to write, and as much to read.

**TTLV over TLS is the fastest. Use JSON or XML when the server needs them.**

### Profiles

A [profile](profiles.md) costs nothing that can be measured: with the
profile of Cosmian KMS 5.30.0 a *Get* takes the same time, over every
transport, within 3%.

### Connections

| *Get*, TTLV over TLS | p50 | Per second |
|---|---:|---:|
| The connection kept open (the default) | 47 µs | 19,000 |
| A new connection for each request (`Connection::PerRequest`) | 1.6 ms | 593 |

A new connection costs a TCP connection and a TLS handshake. OpenSSL's
context (the authorities, the client's certificate and key) is made once,
on a client's first connection, and kept: until 2026-12-12 it was made again
for each connection, reading the system's authorities each time, and a new
connection took 5.3 ms. **Keep the connection open** (the default), or use
a pool; open one per request only when the network or the server does not
keep idle connections.

### Batches

| *Get*, one connection | Time of the message | *Get* per second |
|---|---:|---:|
| 1 per message | 47 µs | 20,000 |
| 10 per message | 72 µs | 131,000 |
| 100 per message | 325 µs | 300,000 |

A batch pays the round trip once. **When an application has many requests
ready at once, a batch is the cheapest way to send them**: Batches in
[Rust](rust/batches.md), [C](c/batches.md), [Java](java/batches.md),
[Python](python/batches.md) and [Go](go/batches.md).

### Concurrency

| *Get*, TTLV over TLS | At once | Per second | p50 | p99 |
|---|---:|---:|---:|---:|
| Synchronous pool, threads | 1 | 19,700 | 48 µs | 104 µs |
| | 4 | 62,600 | 61 µs | 105 µs |
| | 16 | 206,000 | 70 µs | 217 µs |
| | 64 | 425,000 | 119 µs | 561 µs |
| Asynchronous pool, tokio tasks | 1 | 19,000 | 50 µs | 109 µs |
| | 4 | 58,500 | 64 µs | 138 µs |
| | 16 | 108,000 | 127 µs | 502 µs |
| | 64 | 176,000 | 307 µs | 1.84 ms |

Each worker has a connection of its own. Throughput grows with the
connections until the machine runs out of processors: here, client and
server share 8 of them. The asynchronous pool did less with 16 and 64 tasks
than the synchronous one with as many threads; on one machine shared with
the server that is not yet a conclusion about either, and the measurement
on two machines will say.

## What to do

- Keep connections open, and share them with a pool between threads or
  tasks.
- Send requests that are ready together as a batch.
- Use TTLV over TLS unless the server needs HTTPS, JSON or XML.
- A profile can be used freely: it costs nothing measurable.
- For the shortest latency, the server is what matters: the library's 2 µs
  is a small part of a call to any real KMS.

## Measuring it yourself

`kmipkit-bench` is in the repository (it is not published):

```bash
cargo run --release -p kmipkit-bench -- codec
```

measures the library without a network;

```bash
cargo run --release -p kmipkit-bench -- local
```

the scenarios against the instant server on the loopback interface; and

```bash
cargo run --release -p kmipkit-bench -- run --host kms.example.com \
    --ca ca.pem --cert client.pem --key client.key --profile "Cosmian KMS 5.30.0"
```

the same against a KMS. `--help` lists the options: the window of each
scenario, the transports, how many connections at once, the profile.
`kmipkit-bench serve DIR` runs the instant server alone, to measure a
client on another machine. The report is Markdown, with the machine it ran
on.

[`crates/kmipkit-bench/cloud/run.sh`](../crates/kmipkit-bench/cloud/run.sh)
does all of it on two machines of a cloud, from yours: it builds there,
starts Cosmian KMS and then the instant server on one, on the same ports
(5696 and 9998, the only ones the client needs to reach), measures from
the other, and brings the reports back.

## The reports

| Report | Measured against |
|---|---|
| [Without a network](performance/laptop-without-network.md) | Nothing: the library alone, on the laptop |
| [The instant server](performance/laptop-instant-server.md) | The instant server, on the same laptop |
