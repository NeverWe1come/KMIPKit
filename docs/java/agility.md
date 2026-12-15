# Crypto-agility in Java

The package `io.github.kmipkit:kmipkit-agility` (Java package
`io.github.kmipkit.agility`) brings [crypto-agility](../agility.md) to Java:
policies kept outside the program, applied to every request of a client,
keys made by recipe, and policies kept up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is apart from the core:
a program that does not use it does not load it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), next to the core's `kmipkit_c`, as the core
jar runs on `kmipkit_c`: the two libraries pass each other only the request
message, in TTLV, and what the policies say of it. It has what the C
library has: policies, signatures, the guard, keys by recipe, the store,
and the central server with its commands.

## Building and running

From the root of the repository (Rust, Java 22 or later, Maven 3.9 or
later):

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
mvn -q -f bindings/java/pom.xml install -DskipTests
mvn -q -f bindings/java-agility/pom.xml install
```

A program names both libraries, or puts them where the system finds
libraries:

```sh
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=target/debug/libkmipkit_c.so \
     -Dkmipkit.agility.library.path=target/debug/libkmipkit_agility_c.so \
     -cp bindings/java/target/kmipkit-0.4.0.jar:bindings/java-agility/target/kmipkit-agility-0.1.0.jar:. \
     Program
```

`-Dkmipkit.agility.library.path` (or the environment variable
`KMIPKIT_AGILITY_LIBRARY`) names the file of `kmipkit_agility_c`, as
`-Dkmipkit.library.path` names the core's
([installation](install.md)). Without it, the library is looked for by its
name where the system's loader looks, then in `java.library.path`.

## The pieces

| Class | What it is |
|---|---|
| `Policy` | A policy, read and checked: `Policy.fromYaml(text)`, `fromFile(path)`, `fromSignedYaml(text, keys)`; its `name()`, `version()`, `serial()`, `deprecated()` and `recipes()`. |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`sign(text)`), and a public key signed policies are checked with; both from PEM, of any algorithm. |
| `Guard` | Policies applied to every request: `Guard.of(policy, mode)` or `store.guard(mode)`; `hook()` for the client, `createKey`, `keyRequest`, `onFinding`, `setPolicy`, `setMode`, `setTag`, `policies()`. Its methods may be called from any thread, but `close()` must not run while another call on it does, nor while a client may still send through it; closed, it refuses every request. A guard of a store keeps the store alive. |
| `Mode` | `OFF`, `WARN` (only report), `ENFORCE`; `OTHER`, one of a later library this package does not know (a guard refuses it). |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `APPLICATION_SPECIFIC_INFORMATION` (the default), `VENDOR_ATTRIBUTE`, `DESCRIPTION`, `OFF` ([the mark](../agility.md#which-policies-each-object-was-made-under)); `OTHER`, as for `Mode`. |
| `Finding` | What a rule did or found: the policy, the rule, its kind (`REFUSED`, `WARNED`, `FILLED`, `UNAVAILABLE`, `NOT_MARKED`: the program wrote the attribute the mark goes in, and the object was sent unmarked; `OTHER`, a kind of a later library), the operation, a message, and whether it was applied. |
| `Created`, `KeyRequest` | The key `createKey` made; the request it sends, to send another way. |
| `Source`, `Connection`, `Store`, `Change` (its kind; `OTHER` for one of a later library), `Stored` | Policies kept outside the program, kept up to date. |
| `Profiles` | `load(path)` and `loadText(text)`: a [server profile](../profiles/format.md) loaded into the agility library, for `Connection.profile`. Each library has its own: one loaded with the core's `Profile.load` is not seen here, so a program that needs one in both loads it in both. |
| `CentralServer`, `Admin` | The central server, and the commands validate, deprecate, restore and check. |
| `KmsReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `AgilityException` | What went wrong: its `status()` (`INVALID_POLICY`, `IO`, `SIGNATURE`, `UNAVAILABLE`, `FAILED`, `REFUSED`, `INVALID_ARGUMENT`, `INVALID_REQUEST`, `INTERNAL`...), and for a policy that cannot be read, its `line()`, `column()` and `key()`. What the server or the connection says is the core's `KmipException`. |

Each class that holds something of the library (`Policy`, `Guard`,
`Store`...) is `AutoCloseable`: close it when done, or the library frees it
once it is no longer reachable. `close()` must not run while another call
on the same object does, and a `Guard` must not be closed while a client
may still send through it; a closed guard refuses every request. A guard
of a store keeps the store alive, so that it keeps following it.

What C cannot be given is refused before anything is called: a text with
a zero byte (C would cut it short there), a port out of 0-65535, a
negative duration or cap (`IllegalArgumentException`; a duration under a
millisecond is one), a `Connection` without `identityFiles`
(`IllegalStateException`). A verdict, or a kind of key request, of a
later library that this package does not know is a refusal
(`AgilityException.INTERNAL` for the key request), never a request sent
as written.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `ErrorKind.REFUSED`
([`PolicyExample.java`](../../bindings/java-agility/examples/PolicyExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyExample.java#guard -->
```java
Path path = Path.of(args.length > 0 ? args[0] : "docs/agility/samples/payments.yaml");
int outcome;
try (Policy policy = Policy.fromFile(path);
     Guard guard = Guard.of(policy, Mode.ENFORCE);
     // The guard is the hook of the client: every request goes through it.
     Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
    outcome = example(client, guard);
}
```

<!-- java-example: bindings/java-agility/examples/PolicyExample.java#example -->
```java
static int example(Client client, Guard guard) {
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    //    encrypt and decrypt. The program names no algorithm.
    Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
    System.out.println("made " + key.uniqueIdentifier() + " as the recipe payments-dek says");
    try {
        // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        String made = client.send(Common.symmetricKey(CryptographicAlgorithm.DES, 64))
            .uniqueIdentifier().text();
        System.err.println("the policy did not refuse a DES key");
        Common.retire(client, made);
        return 1;
    } catch (KmipException refused) {
        if (refused.kind() != ErrorKind.REFUSED) {
            throw refused;
        }
        System.out.println("refused, as the policy says: " + refused.getMessage());
        return 0;
    } finally {
        Common.retire(client, key.uniqueIdentifier());
    }
}
```

A recipe no policy in force has, or one of a deprecated policy, is an
`AgilityException` of status `REFUSED`, before anything is sent. To send the
request another way (in a batch, through a pool), `keyRequest` gives it:

```java
KeyRequest request = guard.keyRequest("payments-dek", "orders", client.version());
if (request instanceof KeyRequest.Key key) {
    client.send(key.create());
}
```

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program can see what would be:

```java
guard.onFinding(finding -> System.err.println(
    finding.policy() + "/" + finding.rule() + ": " + finding.message()
        + (finding.enforced() ? "" : " (only reported)")));
guard.setMode(Mode.WARN);
```

It is called on the thread that sends the request, maybe several at once:
it must be quick, must not block, and must be safe to call from several
threads. What it throws is ignored. `onFinding(null)` stops it: once that
returns, or once the guard is closed, it is called no more. It may use its
guard (a request of its own is decided, and its findings told, on the same
thread), but not change its own listener (`AgilityException` of status
`INVALID_ARGUMENT`) nor close its guard.

## Policies kept outside the program: the store

A `Store` reads its policies from a `Source`, puts them in force in the
guards it gives, and keeps them up to date:

| Source | What it reads |
|---|---|
| `Source.folder(path)` | Every policy of a folder, each the file that says its `name:`. |
| `Source.kmip(connection, names)` | The *Opaque Objects* of a KMS whose *Name* is each of `names`. |
| `Source.central(connection)` | What a central server gives the program, by the Common Name of its certificate, and each version it pushes. |

`Store.builder(source)` sets how: `every(duration)` (a thread of the
store's own; without it, the program calls `refresh()`), `floor(policy)`,
`signedBy(keys)`, `reconnect(shortest, longest)`, `rememberSerials(file)`,
`whenUnavailable(KEEP_LAST | REFUSE)`. A `Connection` is the store's own,
apart from the program's clients: host, port, `caFile`, `identityFiles`
(required: mutual TLS), `version`, `profile`, `timeout`.

A folder, changed while the program runs
([`StoreExample.java`](../../bindings/java-agility/examples/StoreExample.java)):

<!-- java-example: bindings/java-agility/examples/StoreExample.java#store -->
```java
// 1. A store of the folder, and a guard that applies every policy in
//    it. Without .every(...), no thread of its own: the program calls
//    refresh. The first guard reads every policy, and fails if one is
//    invalid.
try (Store store = Store.of(Source.folder(folder))) {
    store.onChange(StoreExample::told);
    try (Guard guard = store.guard(Mode.ENFORCE);
         Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
```

<!-- java-example: bindings/java-agility/examples/StoreExample.java#told -->
```java
/** What the store tells: on the thread that read the policy. */
static void told(Change change) {
    if (change.kind() == Change.Kind.APPLIED) {
        System.out.println("the store put a new version of " + change.policy() + " in force");
    } else {
        System.out.println("the store says of " + change.policy() + ": " + change.message());
    }
}
```

The listener of `onChange` is called on the thread that read the policy:
the store's, the program's (`refresh`, the first `guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same thread), but not change its own
listener (`INVALID_ARGUMENT`) nor close the store. Closing the store stops its thread; its guards keep the policies
they have.

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `CentralServer.builder(folder, certificate, key, caFile)` sets
`address`, `every`, `pingEvery`, `signedBy`, `clients`, `state`,
`handshakes`, `handshakeTimeout` and `maxConnections`; `start()` fails if
the folder or `clients.yaml` cannot be published. It has `address()`,
`port()`, `refresh()` (the names of the policies with a new version) and
`status()` (the JSON of its `status.json`). `Admin.validate`,
`Admin.deprecate` and `Admin.restore` are its commands.

A central server and a program of the same process that listens to it
([`CentralExample.java`](../../bindings/java-agility/examples/CentralExample.java)):

<!-- java-example: bindings/java-agility/examples/CentralExample.java#server -->
```java
// 1. The central server: its certificate, the authority the
//    programs' certificates are signed by, and its folder. Port 0 is
//    any free port.
try (CentralServer central = CentralServer.builder(folder, Common.required("CENTRAL_CERT"),
         Common.required("CENTRAL_KEY"), Common.required("KMIP_CA"))
         .address("127.0.0.1:0").start();
     // 2. The program: a store of the central server, which reads
     //    each policy from it and listens to what it pushes, on a
     //    connection of its own.
     Store store = Store.of(Source.central(new Connection("localhost").port(central.port())
         .caFile(Common.required("KMIP_CA"))
         .identityFiles(Common.required("KMIP_CERT"), Common.required("KMIP_KEY"))));
     Guard guard = store.guard(Mode.ENFORCE);
     Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
    System.out.println("the central server listens on " + central.address());
```

A new version, pushed:

<!-- java-example: bindings/java-agility/examples/CentralExample.java#push -->
```java
// 3. Whoever administers the policies writes a new version, which
//    also refuses ChaCha20, in the server's folder. The server
//    reads it within a second and pushes it; here it is asked to now.
Path path = folder.resolve("payments.yaml");
String next = Files.readString(path).replace("serial: 1", "serial: 2")
    .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
Path temporary = folder.resolve(".payments.yaml.new");
Files.writeString(temporary, next);
Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING);
System.out.println("the server pushed " + central.refresh().size() + " new version(s)");
// The program takes it as it arrives; a refresh makes sure it has.
store.refresh();
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.check(connection)` | Checks the KMS of a `Connection`, on a connection of its own. Returns a `KmsReport`. `AgilityException` with one of the core's statuses if the KMS cannot be asked. |
| `store.checkWith(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.check(policy, cn, wait)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait` (an hour at most; zero does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `INVALID_POLICY` if the text `policy` is not valid. |
| `Admin.checkWithServer(state, policy, cn, wait)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `FAILED`, and why, if the policy is not valid or no server answers. |
| `KmsReport` | What the server says it is (`vendorIdentification()`, `serverName()`, `productName()`, `serverVersion()`, null for what it does not say), the `version()` of KMIP, `measured()` (`MeasuredOn`: the product and the version whose verification it was compared with, or null) and `recipes()`, in the policy's order. |
| `RecipeCheck`, `Capability` | `recipe()` (its name), `can()` (`YES`, `NO` or `UNKNOWN`; an answer of a later library is `UNKNOWN`) and `why()`. |
| `CheckAnswer` | `cn()`, `connection()` (its number in the server's status, or null), `outcome()` and `hasTrouble()`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `KmsCheck` | `state()` (`CHECKED`, `NO_CONNECTIONS`, `INVALID`, `UNSUPPORTED`, `NOT_CONNECTED`, `NO_ANSWER`, `FAILED`; `OTHER`, one of a later library), `connections()` (with `CHECKED`, a `KmsCheck` for each: its `name()`, and its `report()` or the `error()` that says why there is none) and `why()` (with `INVALID` and `FAILED`). |

The names, `why()` and the `error()` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does, with a helper
of its own.
The `error()` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `can()`
the server does not know is `UNKNOWN`, a state `FAILED`, and a report it
cannot read an `error()` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`PolicyCheckExample.java`](../../bindings/java-agility/examples/PolicyCheckExample.java)):

<!-- java-example: bindings/java-agility/examples/PolicyCheckExample.java#alone -->
```java
try (Policy policy = Policy.fromYaml(NEXT)) {
    show("", policy.check(kms));
}
```

and the server:

<!-- java-example: bindings/java-agility/examples/PolicyCheckExample.java#ask -->
```java
// The program says which of its KMSs may be checked: here two names
// for one KMS.
store.checkWith("main", kms);
store.checkWith("backup", kms);
List<CheckAnswer> answers = List.of();
try (Guard guard = store.guard(Mode.ENFORCE)) {
    System.err.println("the program applies its policies: " + guard.mode());
    // The server asks every program, for 30 seconds at most. Just
    // started, the program may not listen yet: asked again, for 10
    // seconds.
    for (int tries = 0; tries < 100; tries++) {
        answers = central.check(NEXT, "*", Duration.ofSeconds(30));
        if (answers.stream().anyMatch(answer -> answer.outcome().state() == CheckOutcome.State.CHECKED)) {
            break;
        }
        Thread.sleep(100);
    }
}
for (CheckAnswer answer : answers) {
    System.out.println(Common.escaped(answer.cn()) + ": " + answer.outcome().state());
    for (KmsCheck checked : answer.outcome().connections()) {
        if (checked.report() == null) {
            System.out.println("  " + Common.escaped(checked.name()) + ": not checked: "
                + Common.escaped(checked.error()));
        } else {
            System.out.println("  " + Common.escaped(checked.name()) + ": KMIP " + checked.report().version());
            show("    ", checked.report());
        }
    }
}
```

## Running the examples

From the root of the repository, after building as above, against any KMS
named as for the core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`,
`KMIP_CERT`, `KMIP_KEY`):

```sh
cd bindings/java-agility
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=../../target/debug/libkmipkit_c.so \
     -Dkmipkit.agility.library.path=../../target/debug/libkmipkit_agility_c.so \
     -cp ../java/target/kmipkit-0.4.0.jar:target/kmipkit-agility-0.1.0.jar \
     examples/PolicyExample.java ../../docs/agility/samples/payments.yaml
```

`CentralExample.java` and `PolicyCheckExample.java` also need `CENTRAL_CERT` and `CENTRAL_KEY`, the
central server's certificate for `localhost` and its key, signed by the
authority of `KMIP_CA`, and the server's folder as its argument.
