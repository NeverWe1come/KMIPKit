# Ping (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

It does nothing else, and a server may leave it out of its log. It is
new in KMIP 2.1; in 2.0, *Query* or *Discover Versions* do as well.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.ping` |
| Request | `PingRequest` |
| Response | `PingResponse` |

<!-- /generated -->

## Basic example

Checks that the server answers.

```java
client.ping(new PingRequest());
System.out.println("the server answers");
```

The answer has no fields. If the server does not answer, `ping` throws.

## Advanced example

The health check of a service. It must end soon, so it has a client of its
own with short timeouts. It tells apart a server that cannot be reached from
one that answers with an error.

```java
static String health(ClientOptions forHealth) {
    ClientOptions quick = forHealth
        .connectTimeout(Duration.ofSeconds(2))
        .exchangeTimeout(Duration.ofSeconds(3))
        .retry(Retry.of(0, Duration.ZERO));
    try (Client client = Client.connect(quick)) {
        client.ping(new PingRequest());
        return "up";
    } catch (KmipServerException answered) {
        // It is there, but something is wrong: the permissions, or it has no Ping.
        return "answers with an error: " + answered.getMessage();
    } catch (KmipException failure) {
        return failure.isConnectionFailure()
            ? "down: " + failure.getMessage()
            : "not checked: " + failure.getMessage();
    }
}
```

Make `forHealth` for this check alone: the timeouts are of the options, and
the other clients need longer ones.

<!-- generated: reference -->

## The request

No fields.

## The response

No fields.

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It proves little**: that the server answers says nothing of what this client may do with a key.

## Related

[Query](query.md), [Discover Versions](discover-versions.md).

<!-- /generated -->
