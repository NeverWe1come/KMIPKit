# Connecting

Part of the [Java guide](../java.md). The program to start from is
[`Connect.java`](../../bindings/java/examples/Connect.java): it connects with
mutual TLS and prints which KMIP versions, operations and object types the
server offers. Run it first against a new server; if it works, the
certificates are right.

Everything about a connection is said once, in a `ClientOptions`, and
`Client.connect` reads it:

```java
static void connect() {
    ClientOptions options = new ClientOptions()
        .host("kms.example.com")
        .caFile(Path.of("ca.pem"))                   // whom to trust
        .certificateFile(Path.of("client.pem"))      // who we are
        .keyFile(Path.of("client.key"));
    try (Client client = Client.connect(options)) {
        System.out.println("speaking KMIP " + client.version());
    }
}
```

That is TTLV over TLS on port 5696, which every KMIP server offers. A
server that does not follow KMIP in everything also needs its profile, one
line more ([a server's profile](#a-servers-profile)):

```java
static Client toCosmian(ClientOptions options) {
    return Client.connect(options.profile(Profile.find("Cosmian KMS", "5.30.0")));
}
```

The rest of this page is what to add when the server wants something else. Every
setter, with its default, is in [settings](settings.md); when to change each
is in [configuration.md](../configuration.md).

The options are read when the client is made. Changing the `ClientOptions`
afterwards changes nothing in a client that exists; the same options can
make several clients.

## OpenSSL, not the JDK's TLS

TLS is done by OpenSSL inside the native library. So:

- `javax.net.ssl` takes no part: no `SSLContext`, `KeyStore`, `TrustManager`,
  and none of the `javax.net.ssl.*` or `jdk.tls.*` system properties.
- The JDK's trust store (`cacerts`) is not read. "The system's authorities"
  below are the ones OpenSSL finds on the machine (`SSL_CERT_FILE`,
  `SSL_CERT_DIR`, its default directory).
- Certificates and keys are given as PEM, or as a PKCS#12 archive. A JKS
  key store is not read: export it to PKCS#12 with `keytool`.
- A security provider registered in the JVM (a FIPS provider, an HSM
  provider) is not used. What OpenSSL does is configured as OpenSSL is.

## The server's certificate

The client verifies the server's certificate and that it is for the host it
connected to. That is always on; what can be said is against what:

| The server's certificate is signed by | Say |
|---|---|
| An authority the system trusts | Nothing. |
| Your own authority, in a PEM file | `.caFile(Path.of("ca.pem"))`. Then only that authority is trusted, not the system's. |
| The same, held in memory | `.caPem(bytes)` |

When the certificate is for another name than the one used to connect (an IP
address, a tunnel), say the name it is for:

```java
ClientOptions byAddress = new ClientOptions()
    .host("10.0.0.7")
    .caFile(Path.of("ca.pem"))
    .serverName("kms.internal");
```

`.insecureSkipVerification(true)` accepts any certificate. The connection is
then encrypted but not authenticated: whoever can intercept it reads and
changes every message. It is for tests against servers with throwaway
certificates, and for nothing else.

## Client certificates: mutual TLS

Most KMIP servers identify the user by the certificate the client presents.
The certificate and its private key are given in one of three forms:

```java
// Two PEM files: the certificate (followed by its chain, if any) and its
// private key.
ClientOptions files = new ClientOptions().host("kms.example.com")
    .certificateFile(Path.of("client.pem"))
    .keyFile(Path.of("client.key"));

// The same, held in memory.
byte[] certificatePem = Files.readAllBytes(Path.of("client.pem"));
byte[] keyPem = Files.readAllBytes(Path.of("client.key"));
ClientOptions memory = new ClientOptions().host("kms.example.com")
    .certificatePem(certificatePem)
    .keyPem(keyPem);

// A PKCS#12 archive (.p12, .pfx) and its password.
byte[] archive = Files.readAllBytes(Path.of("client.p12"));
ClientOptions pkcs12 = new ClientOptions().host("kms.example.com")
    .pkcs12(archive, "the password");
```

A PEM private key that is encrypted (`BEGIN ENCRYPTED PRIVATE KEY`) needs
its passphrase:

```java
ClientOptions encrypted = new ClientOptions().host("kms.example.com")
    .certificateFile(Path.of("client.pem"))
    .keyFile(Path.of("client-encrypted.key"))
    .keyPassphrase(System.getenv("KMIP_KEY_PASSPHRASE"));
```

Without `keyPassphrase`, an encrypted key is a `KmipException` of kind
`CONFIGURATION` at once, with a hint that names the setting: nothing asks
for the passphrase on the terminal. A key that is not encrypted ignores
it.

Files are read when connecting, not when the options are built, so a file
that is missing or not PEM is a `KmipException` of `Client.connect`, of the
kind `CONFIGURATION`.

`ClientOptions` keeps what it was given (the arrays are copied, the
password and the passphrase are `String`s) for as long as it is reachable,
and `toString()` shows none of it ([secrets](safety.md#secrets)).

## TLS versions and cipher suites

TLS 1.2 and 1.3 are accepted, with the cipher suites OpenSSL offers by
default. KMIP allows nothing older than 1.2, so nothing older can be asked
for.

```java
ClientOptions only13 = new ClientOptions().host("kms.example.com")
    .minimumTlsVersion(TlsVersion.TLS_1_3)
    .cipherSuites("TLS_AES_256_GCM_SHA384");                    // TLS 1.3
ClientOptions old = new ClientOptions().host("kms.example.com")
    .cipherList("ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256");   // TLS 1.2
```

Both lists are in OpenSSL's format, not the JDK's names. The library leaves
the default choice to OpenSSL
([decision 0008](../decisions/0008-tls-with-openssl.md)).

## HTTPS, JSON and XML

A server may take messages as HTTPS requests, and in JSON or XML instead of
TTLV. Each is one line, and nothing else in the program changes:

```java
ClientOptions overHttps = new ClientOptions().host("kms.example.com")
    .port(9998)
    .https(true)                   // POST to /kmip; .httpsPath("/other") for another
    .encoding(Encoding.JSON);      // or Encoding.XML; TTLV if not said
```

The library sends any of the three encodings either way. Which combinations
a server takes is the server's to say: Cosmian KMS 5.30.0, for one, takes
TTLV over both and JSON over HTTPS only ([interop.md](../interop.md)). A
combination the server does not offer shows as a closed connection, an HTTP
status or a timeout
([troubleshooting](troubleshooting.md#the-first-request-fails-or-hangs)).

The HTTPS requests are made by the native library too, not by
`java.net.http`: no proxy setting of the JVM applies.

A server that reads JSON or XML but not every form KMIP allows is talked to
with its profile, or with the setting it needs
([below](#a-servers-profile)).

## A server's profile

The library writes what KMIP says unless told otherwise. What a known
server needs beyond that is its **profile**: the settings that one product
at one version needs, each with its reason
([profiles.md](../profiles.md#profiles)). It is chosen per connection, by
the product and its version:

```java
static Client cosmian() {
    ClientOptions options = new ClientOptions()
        .host("kms.example.com")
        .port(9998).https(true).encoding(Encoding.JSON)
        .caFile(Path.of("ca.pem"))
        .certificateFile(Path.of("client.pem"))
        .keyFile(Path.of("client.key"))
        .profile(Profile.find("Cosmian KMS", "5.30.0"));
    return Client.connect(options);
}
```

`Profile.find` knows only the versions the profile was prepared for: any
other throws `KmipException` of kind `INVALID_ARGUMENT`, whose message
names the versions it knows, for the program to choose one explicitly. For
a program that reads the server from its configuration, it says so before
anything connects.

A program that talks to several servers makes one client for each, each
with its server's profile, and the same calls go to all of them: it never
asks which server it is talking to. A setting of the options comes before
the profile, and a [`Call`](requests.md#how-this-request-is-written) or a
[batch](batches.md#the-settings-of-a-batch) before the options:

```java
static void twoServers(ClientOptions cosmianOptions, ClientOptions otherOptions, CreateRequest request) {
    try (Client cosmian = Client.connect(cosmianOptions.profile(Profile.find("Cosmian KMS", "5.30.0")));
         Client other = Client.connect(otherOptions)) {          // no profile: the standard
        for (Client client : List.of(cosmian, other)) {
            client.create(request);                              // each as its server needs
        }
        // One request with its mask written as its number, whatever the connection says.
        other.send(request, new Call().maskNames(MaskNames.NUMBER));
    }
}
```

A whole program that does this is
[`examples/Profiles.java`](../../bindings/java/examples/Profiles.java): two
servers, one as KMIP says and one with the profile of Cosmian KMS 5.30.0,
the same code for both, and one request with a setting of its own. The
second server is named by `KMIP_PROFILE_PORT`, `KMIP_PROFILE_HTTPS` and
`KMIP_PROFILE` ([the examples](../../bindings/java/examples/README.md#running-them)):

<!-- java-example: bindings/java/examples/Profiles.java -->
```java
import io.github.kmipkit.Call;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Profile;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Talk to two servers that need different things, with the same code.
 *
 * <p>Each server gets its own {@code ClientOptions}; one of them a server
 * profile, the settings the library keeps for a product at a version (masks
 * written as numbers, enumeration values in hexadecimal... for Cosmian KMS
 * 5.30.0). The code that uses them never asks which server it talks to. One
 * request then says something of its own, before what its connection says.
 *
 * <pre>
 * KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
 *     java ... examples/Profiles.java
 * </pre>
 *
 * <p>The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
 * that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
 * (the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and
 * JSON), with the profile KMIP_PROFILE names: the product and its version
 * (Cosmian KMS 5.30.0 if not set).
 */
public final class Profiles {
    private Profiles() {}

    public static void main(String[] arguments) {
        try {
            for (Map.Entry<String, ClientOptions> server : servers().entrySet()) {
                System.out.println(server.getKey() + ":");
                try (Client client = Client.connect(server.getValue())) {
                    use(client);
                }
            }
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }

    /** Each server, by what the program calls it, with its options. */
    static Map<String, ClientOptions> servers() {
        Map<String, ClientOptions> servers = new LinkedHashMap<>();
        servers.put("the standard", Common.standardOptions());

        String named = Common.variable("KMIP_PROFILE");
        named = named != null ? named : "Cosmian KMS 5.30.0";
        int space = named.lastIndexOf(' ');
        // A profile the library does not have, or a version it was not
        // prepared for, is an error here, before anything is sent: its message
        // names the versions the library knows.
        Profile profile = Profile.find(named.substring(0, Math.max(space, 0)), named.substring(space + 1));
        ClientOptions profiled = Common.standardOptions().profile(profile);
        String port = Common.variable("KMIP_PROFILE_PORT");
        if (port != null) {
            profiled.port(Common.port(port));
        }
        if (Common.variable("KMIP_PROFILE_HTTPS") != null) {
            profiled.https(true).encoding(Encoding.JSON);
        }
        servers.put(profile.toString(), profiled);
        return servers;
    }

    /** The same work, whatever the server: create a key, read it back, destroy it. */
    static void use(Client client) {
        int usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
        String key = Common.createAesKey(client, Common.uniqueName("profiles"), usage);
        try {
            // One request may say more than its connection: this one keeps
            // apart the attributes of the answer it cannot read, instead of
            // failing (UnreadableAttributes.KEEP), whatever the server's profile
            // says.
            GetResponse got = client.get(key)
                .keyFormat(KeyFormatType.RAW)
                .call(new Call().unreadableAttributes(UnreadableAttributes.KEEP))
                .send();
            int length = got.object() != null ? client.keyBytes(got.object()).length : 0;
            System.out.println("  created a key of " + 8 * length + " bits and read it back");
        } finally {
            Common.retire(client, key);
        }
    }
}
```

Against the test server of the repository, its HTTPS port as the second
server:

<!-- output: Profiles -->
```text
the standard:
  created a key of 256 bits and read it back
Cosmian KMS 5.30.0:
  created a key of 256 bits and read it back
```

What a profile sets, and why, a program reads too: `Profile.all()` lists
every profile the library has, and `entries()` gives each setting with the
note that explains it, `settings()` the same as one
[`Settings`](settings.md#settings-as-one-value):

```java
static void explain() {
    for (Profile profile : Profile.all()) {
        System.out.println(profile + " (" + profile.name() + ")");
        for (Profile.Entry entry : profile.entries()) {
            System.out.println("  " + entry.setting() + " = " + entry.value() + ", since " + entry.since()
                + ": " + entry.note().reason());
        }
    }
    Settings cosmian = Profile.find("Cosmian KMS", "5.30.0").settings();   // maskNames NUMBER...
}
```

Every setting, the default and who may change it are in
[settings](settings.md#server-compatibility).

## User names, passwords and other credentials

Besides the certificate, a server may ask for a credential in every request.
Given to the options, it is sent with each one:

```java
ClientOptions withPassword = new ClientOptions().host("kms.example.com")
    .credential("ana", "the password");
```

The other kinds KMIP defines (device, attestation, one-time password, hashed
password, ticket) are built as the *Credential* structure they are and added
to a client that is connected. A ticket comes from the server:

```java
Item ticket = client.login(new LoginRequest()).ticket();
client.addCredential(Item.structure(Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
    Item.structure(Tag.CREDENTIAL_VALUE, ticket)));
```

`toString()` of the options says `password=<set>`, and no preview or trace
shows a *Password*.

## The KMIP version

By default `Client.connect` asks the server which versions it speaks
(*Discover Versions*) and uses the newest one both have. The program can
narrow that:

```java
// One of these two only, the newest the server has.
ClientOptions narrowed = new ClientOptions().host("kms.example.com")
    .versions(KmipVersion.V2_0, KmipVersion.V2_1);
// This one, without asking.
ClientOptions fixed = new ClientOptions().host("kms.example.com")
    .versions(KmipVersion.V2_1);
```

`client.version()` says which one the connection speaks. All those the
server lists, those this library does not speak too, are in its answer to
*Discover Versions*, which `ProtocolVersion` reads:

```java
List<ProtocolVersion> listed = ProtocolVersion.all(
    client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions());
System.out.println("the server speaks KMIP " + listed);    // [2.1, 2.0, 1.4]
```

The methods are the same in every version. What a version does not have is refused before it is
sent, with a `KmipException` whose `isNotInVersion()` is true
([versioning.md](../versioning.md)).

## What the server supports

```java
QueryResponse answer = client.query(new QueryRequest().queryFunctions(List.of(
    QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS)));
for (int operation : answer.operations()) {
    System.out.println(Kmip.valueName(Tag.OPERATION, operation));
}
```

`Connect.java` prints this and the versions. A server answers an operation
it does not have with a `KmipException` of the kind `SERVER`, whose
`resultReason()` is `ResultReason.OPERATION_NOT_SUPPORTED`.

## Timeouts, retries and reconnection

A client waits 30 seconds for each read and write unless told otherwise
(`.timeout(Duration)`, `.connectTimeout(Duration)`; `.exchangeTimeout(Duration)`
bounds a whole exchange), opens its connection
again when it is lost, and sends again only the requests that only read.
The rules are in [connections.md](../connections.md); the setters, which
of them applies to what and which wins, in [settings](settings.md#timeouts).

```java
ClientOptions patient = new ClientOptions().host("kms.example.com")
    .connectTimeout(Duration.ofSeconds(2))
    .timeout(Duration.ofSeconds(10))
    .exchangeTimeout(Duration.ofSeconds(60))
    .retry(Retry.of(4, Duration.ofMillis(100)));
```

Connecting is tried once: a server that is not listening yet, or whose TLS
is not ready, is an error of `Client.connect` at once. A program that may
start before its server says how long to keep trying, with the same
`Retry`; each attempt is a `RETRYING` event of the trace
([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)):

```java
ClientOptions starting = new ClientOptions().host("kms.example.com")
    .connectRetry(Retry.of(5, Duration.ofMillis(500)));   // 0.5, 1, 2, 4, 8 s
```

A thread waiting in a request is waiting in native code:
`Thread.interrupt()` does not wake it. The timeouts are what bound the
wait: `exchangeTimeout` a whole exchange, `timeout` each read and write
([threads](concurrency.md#a-request-cannot-be-interrupted)).

## Closing

`Client` is `AutoCloseable`: open it in a try-with-resources. Closing tells
the server first, as TLS asks
([connections.md](../connections.md#closing)), and frees the native memory
of the client. What closing waits for, and what happens to a client that is
never closed, is in [safety](safety.md#closing).

## Custom transports

`Client.connect` covers TLS and HTTPS. For anything else (a tunnel, a test
double, a transport the library does not have) implement `Transport`, one
method that takes a request message in TTLV and returns the response
message, and give it to `Client.over`:

```java
static Client loopBack(Handler handler) {
    return Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V3_0);
}
```

The version is the one to speak; null asks the other end with *Discover
Versions*. What the transport throws fails the request, as a `KmipException`
with its message; so does an answer of null, with the message
`Transport.exchange returned null`. The `byte[]` the transport is handed is
filled with zeros as soon as `exchange` returns or throws, since it holds
the whole message, key material included: copy what must outlive the
call ([secrets](safety.md#secrets)). A client made this way was given its connection and
cannot open another: it does not reconnect and repeats nothing. Once an
exchange fails (the transport throws, or answers null), the transport is
closed at once (`Transport.close()`), and every
later call of the client fails with the kind `CONNECTION` without sending
anything: make a new client over a new transport then. An answer that
comes back keeps the transport, even one that cannot be read (the call
fails with `INVALID_RESPONSE`). Otherwise the client closes the transport
when it is closed; either way `close()` is called once.

The method runs on the thread that called the client, inside the call:
[what such a function may do](safety.md#functions-the-library-calls).
