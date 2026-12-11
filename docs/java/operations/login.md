# Login (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The client authenticates once, with its credentials, and gets a *Ticket*
to send instead of them. The request may limit its life: a date, a
number of requests, a kind of use.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.login` |
| Request | `LoginRequest` |
| Response | `LoginResponse` |

<!-- /generated -->

## Basic example

Gets a ticket and adds it to the client, which sends it with every request
from then on.

```java
Item ticket = client.login(new LoginRequest()).ticket();
client.addCredential(Item.structure(Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
    Item.structure(Tag.CREDENTIAL_VALUE, ticket)));
System.out.println(client.locate().send().uniqueIdentifiers().size() + " objects");
```

The server has to know who asks for the ticket: by the certificate of the
connection or by a [user name and
password](../connecting.md#user-names-passwords-and-other-credentials).

## Advanced example

A ticket for one short task: it lasts ten minutes and serves for twenty
requests, so it is worth little if somebody copies it. The task has a client
of its own, and the ticket ends with the task, whatever happens.

```java
static void withTicket(Client login, ClientOptions options, java.util.function.Consumer<Client> task) {
    Item ticket = login.login(new LoginRequest()
        .leaseTime(Item.interval(Tag.LEASE_TIME, (int) Duration.ofMinutes(10).toSeconds()))
        .requestCount(20)).ticket();
    try (Client worker = Client.connect(options)) {
        worker.addCredential(Item.structure(Tag.CREDENTIAL,
            Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
            Item.structure(Tag.CREDENTIAL_VALUE, ticket)));
        task.accept(worker);
    } finally {
        login.logout(new LogoutRequest().ticket(ticket));
    }
}
```

A client cannot forget a credential that was added to it. That is why the
task does not use the client that asked for the ticket.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `leaseTime` | `Item` | *Lease Time*: how long the ticket should last. An item with tag `LeaseTime`. |
| `requestCount` | `Integer` | *Request Count*: how many requests may be made with the ticket. |
| `usageLimits` | `Item` | *Usage Limits* for the operations performed with the ticket. An item with tag `UsageLimits`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Ticket`. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **Few servers have it**: most authenticate with the certificate of the TLS connection.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
