package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.time.Duration;

/**
 * Where servers connect to, for a {@link Listener}
 * ({@code kmip_listener_options} in C). What is not set takes the library's
 * default.
 */
public final class ListenerOptions {
    private static final long SIZE = offset("size");
    private static final long ADDRESS_FIELD = offset("address");
    private static final long CERTIFICATE_FILE = offset("certificate_file");
    private static final long KEY_FILE = offset("key_file");
    private static final long CERTIFICATE_PEM = offset("certificate_pem");
    private static final long KEY_PEM = offset("key_pem");
    private static final long PKCS12 = offset("pkcs12");
    private static final long PKCS12_PASSWORD = offset("pkcs12_password");
    private static final long CA_FILE = offset("ca_file");
    private static final long CA_PEM = offset("ca_pem");
    private static final long INSECURE = offset("insecure_accept_anyone");
    private static final long ENCODING = offset("encoding");
    private static final long HTTPS = offset("https");
    private static final long HTTPS_PATH = offset("https_path");
    private static final long TIMEOUT = offset("timeout_ms");
    private static final long MAX_MESSAGE_SIZE = offset("max_message_size");
    private static final long MAX_DEPTH = offset("max_depth");
    private static final long KEY_PASSPHRASE = offset("key_passphrase");
    private static final long ACCEPT_TIMEOUT = offset("accept_timeout_ms");
    private static final long NAMING = offset("naming");
    private static final long HANDSHAKE_TIMEOUT = offset("handshake_timeout_ms");

    private static long offset(String field) {
        return Layouts.offset(Structs.KMIP_LISTENER_OPTIONS, field);
    }

    private final String address;
    private Path certificateFile;
    private Path keyFile;
    private byte[] certificatePem;
    private byte[] keyPem;
    private byte[] pkcs12;
    private String pkcs12Password;
    private String keyPassphrase;
    private Path caFile;
    private byte[] caPem;
    private boolean insecureAcceptAnyone;
    private Encoding encoding;
    private boolean https;
    private String httpsPath;
    private Duration timeout;
    private Duration acceptTimeout;
    private Duration handshakeTimeout;
    private long maxMessageSize;
    private long maxDepth;
    private Naming naming;

    /**
     * Options to listen at {@code address}.
     *
     * @param address {@code "0.0.0.0:5697"}, {@code "127.0.0.1:0"}...
     */
    public ListenerOptions(String address) {
        this.address = java.util.Objects.requireNonNull(address, "address");
    }

    /**
     * The listener's certificate (and its chain), a PEM file.
     *
     * @param path the file
     * @return these options
     */
    public ListenerOptions certificateFile(Path path) {
        this.certificateFile = path;
        return this;
    }

    /**
     * Its private key, a PEM file. If it is encrypted,
     * {@link #keyPassphrase} gives its passphrase.
     *
     * @param path the file
     * @return these options
     */
    public ListenerOptions keyFile(Path path) {
        this.keyFile = path;
        return this;
    }

    /**
     * The certificate, in memory (PEM).
     *
     * @param pem the certificate
     * @return these options
     */
    public ListenerOptions certificatePem(byte[] pem) {
        this.certificatePem = Show.copy(pem);
        return this;
    }

    /**
     * The private key, in memory (PEM).
     *
     * @param pem the key
     * @return these options
     */
    public ListenerOptions keyPem(byte[] pem) {
        this.keyPem = Show.copy(pem);
        return this;
    }

    /**
     * Certificate and key as a PKCS #12 archive.
     *
     * @param archive the archive
     * @param password its password, or null
     * @return these options
     */
    public ListenerOptions pkcs12(byte[] archive, String password) {
        this.pkcs12 = Show.copy(archive);
        this.pkcs12Password = password;
        return this;
    }

    /**
     * The passphrase of the private key of {@link #keyFile} or
     * {@link #keyPem}, when it is encrypted. Without it (null, the default)
     * an encrypted key is a {@link KmipException} of kind
     * {@link ErrorKind#CONFIGURATION} from {@link Listener#bind}: nothing
     * asks for it on the terminal.
     *
     * @param passphrase the passphrase, or null
     * @return these options
     */
    public ListenerOptions keyPassphrase(String passphrase) {
        this.keyPassphrase = passphrase;
        return this;
    }

    /**
     * A file with the CAs whose servers are accepted, in PEM.
     *
     * @param path the file
     * @return these options
     */
    public ListenerOptions caFile(Path path) {
        this.caFile = path;
        return this;
    }

    /**
     * The CAs whose servers are accepted, in memory (PEM).
     *
     * @param pem the CAs
     * @return these options
     */
    public ListenerOptions caPem(byte[] pem) {
        this.caPem = Show.copy(pem);
        return this;
    }

    /**
     * Accepts whoever connects, with or without a certificate. For tests.
     *
     * @param anyone whether to
     * @return these options
     */
    public ListenerOptions insecureAcceptAnyone(boolean anyone) {
        this.insecureAcceptAnyone = anyone;
        return this;
    }

    /**
     * The encoding of the messages. Default: TTLV.
     *
     * @param encoding the encoding
     * @return these options
     */
    public ListenerOptions encoding(Encoding encoding) {
        this.encoding = encoding;
        return this;
    }

    /**
     * Expects the messages in HTTPS POST requests, at {@code path} (null:
     * {@code /kmip}).
     *
     * @param path the path, or null
     * @return these options
     */
    public ListenerOptions https(String path) {
        this.https = true;
        this.httpsPath = path;
        return this;
    }

    /**
     * How long to wait for each read and write on a connection, and so for
     * a server's next request; negative: for ever; null: the default, 30
     * seconds. Zero is refused, as {@link ClientOptions#timeout} says.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ListenerOptions timeout(Duration timeout) {
        this.timeout = ClientOptions.notZero(timeout, "timeout");
        return this;
    }

    /**
     * How long {@link Listener#accept} waits for a server to connect before
     * it throws a {@link KmipException} of kind {@link ErrorKind#TIMEOUT}
     * (no other failure of {@code accept} has that kind); the listener is
     * still usable: a loop that serves accepts again. Null, the default: 5
     * minutes. Negative: for as long as it takes. Zero is refused. Either
     * way {@link Listener#close} interrupts the wait.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ListenerOptions acceptTimeout(Duration timeout) {
        this.acceptTimeout = ClientOptions.notZero(timeout, "acceptTimeout");
        return this;
    }

    /**
     * How long the whole TLS handshake with a server that connected may
     * take, however its reads and writes are spread: past it, the handshake
     * fails and the connection is closed. Null, the default: the
     * {@link #timeout}. Negative: no bound beyond the timeout of each read
     * and write. Zero is refused.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ListenerOptions handshakeTimeout(Duration timeout) {
        this.handshakeTimeout = ClientOptions.notZero(timeout, "handshakeTimeout");
        return this;
    }

    /**
     * The largest message accepted, in bytes. 0: the default, 16 MiB.
     *
     * @param bytes the size
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ListenerOptions maxMessageSize(long bytes) {
        this.maxMessageSize = Marshal.size(bytes, "maxMessageSize");
        return this;
    }

    /**
     * The deepest nesting accepted. 0: the default, 64 levels. At most
     * 128: more is taken as 128.
     *
     * @param depth the depth
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ListenerOptions maxDepth(long depth) {
        this.maxDepth = Marshal.size(depth, "maxDepth");
        return this;
    }

    /**
     * How the responses are written in JSON and XML, how strictly the
     * requests are read, and which products' names are understood: for a
     * server that reads only some of the forms KMIP allows, as the settings
     * of a client are (docs/profiles.md). Null, the default: the forms of the
     * standard, with KMIP's names only.
     *
     * @param naming the forms, or null
     * @return these options
     */
    public ListenerOptions naming(Naming naming) {
        this.naming = naming;
        return this;
    }

    private static String path(Path path) {
        return path == null ? null : path.toString();
    }

    private static long millis(Duration duration) {
        return ClientOptions.millis(duration);
    }

    /** The C structure, in memory of {@code marshal}. */
    MemorySegment write(Marshal marshal) {
        MemorySegment o = marshal.allocate(Structs.KMIP_LISTENER_OPTIONS);
        o.set(JAVA_LONG, SIZE, Structs.KMIP_LISTENER_OPTIONS.byteSize());
        o.set(ADDRESS, ADDRESS_FIELD, marshal.cText(address, "ListenerOptions.address"));
        o.set(ADDRESS, CERTIFICATE_FILE, marshal.cText(path(certificateFile), "ListenerOptions.certificateFile"));
        o.set(ADDRESS, KEY_FILE, marshal.cText(path(keyFile), "ListenerOptions.keyFile"));
        marshal.bytes(o, CERTIFICATE_PEM, certificatePem);
        marshal.bytes(o, KEY_PEM, keyPem);
        marshal.bytes(o, PKCS12, pkcs12);
        o.set(ADDRESS, PKCS12_PASSWORD, marshal.cText(pkcs12Password, "ListenerOptions.pkcs12Password"));
        o.set(ADDRESS, KEY_PASSPHRASE, marshal.cText(keyPassphrase, "ListenerOptions.keyPassphrase"));
        o.set(ADDRESS, CA_FILE, marshal.cText(path(caFile), "ListenerOptions.caFile"));
        marshal.bytes(o, CA_PEM, caPem);
        o.set(JAVA_BOOLEAN, INSECURE, insecureAcceptAnyone);
        o.set(JAVA_INT, ENCODING, encoding == null ? 0 : encoding.number());
        o.set(JAVA_BOOLEAN, HTTPS, https);
        o.set(ADDRESS, HTTPS_PATH, marshal.cText(httpsPath, "ListenerOptions.httpsPath"));
        o.set(JAVA_LONG, TIMEOUT, millis(timeout));
        o.set(JAVA_LONG, MAX_MESSAGE_SIZE, maxMessageSize);
        o.set(JAVA_LONG, MAX_DEPTH, maxDepth);
        o.set(JAVA_LONG, ACCEPT_TIMEOUT, millis(acceptTimeout));
        o.set(ADDRESS, NAMING, naming == null ? MemorySegment.NULL : naming.write(marshal));
        o.set(JAVA_LONG, HANDSHAKE_TIMEOUT, millis(handshakeTimeout));
        return o;
    }

    @Override
    public String toString() {
        return Show.structure("ListenerOptions",
            "address", address,
            "certificateFile", certificateFile,
            "keyFile", keyFile,
            "certificatePem", certificatePem,
            "keyPem", keyPem == null ? null : "<set>",
            "pkcs12", pkcs12 == null ? null : "<set>",
            "keyPassphrase", keyPassphrase == null ? null : "<set>",
            "caFile", caFile,
            "caPem", caPem,
            "insecureAcceptAnyone", insecureAcceptAnyone ? true : null,
            "encoding", encoding,
            "https", https ? true : null,
            "httpsPath", httpsPath,
            "timeout", timeout,
            "acceptTimeout", acceptTimeout,
            "handshakeTimeout", handshakeTimeout,
            "maxMessageSize", maxMessageSize == 0 ? null : maxMessageSize,
            "maxDepth", maxDepth == 0 ? null : maxDepth,
            "naming", naming);
    }
}
