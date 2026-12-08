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
    private Path caFile;
    private byte[] caPem;
    private boolean insecureAcceptAnyone;
    private Encoding encoding;
    private boolean https;
    private String httpsPath;
    private Duration timeout;
    private long maxMessageSize;
    private long maxDepth;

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
     * Its private key, a PEM file.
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
     * How long to wait for a server to speak; negative: for ever; null: the
     * default. Zero is refused, as {@link ClientOptions#timeout} says.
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
     * The largest message accepted, in bytes.
     *
     * @param bytes the size
     * @return these options
     */
    public ListenerOptions maxMessageSize(long bytes) {
        this.maxMessageSize = bytes;
        return this;
    }

    /**
     * The deepest nesting accepted.
     *
     * @param depth the depth
     * @return these options
     */
    public ListenerOptions maxDepth(long depth) {
        this.maxDepth = depth;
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
        o.set(ADDRESS, CA_FILE, marshal.cText(path(caFile), "ListenerOptions.caFile"));
        marshal.bytes(o, CA_PEM, caPem);
        o.set(JAVA_BOOLEAN, INSECURE, insecureAcceptAnyone);
        o.set(JAVA_INT, ENCODING, encoding == null ? 0 : encoding.number());
        o.set(JAVA_BOOLEAN, HTTPS, https);
        o.set(ADDRESS, HTTPS_PATH, marshal.cText(httpsPath, "ListenerOptions.httpsPath"));
        o.set(JAVA_LONG, TIMEOUT, millis(timeout));
        o.set(JAVA_LONG, MAX_MESSAGE_SIZE, maxMessageSize);
        o.set(JAVA_LONG, MAX_DEPTH, maxDepth);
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
            "caFile", caFile,
            "caPem", caPem,
            "insecureAcceptAnyone", insecureAcceptAnyone ? true : null,
            "encoding", encoding,
            "https", https ? true : null,
            "httpsPath", httpsPath,
            "timeout", timeout,
            "maxMessageSize", maxMessageSize == 0 ? null : maxMessageSize,
            "maxDepth", maxDepth == 0 ? null : maxDepth);
    }
}
