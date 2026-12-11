package io.github.kmipkit;

/**
 * A way of talking to a server that the {@link Probe} measures.
 */
public enum ProbeTransport {
    /**
     * KMIP over TLS, in TTLV.
     */
    TTLV_TLS(Abi.PROBE_TRANSPORT_TTLV_TLS),

    /**
     * KMIP over HTTPS, in TTLV.
     */
    TTLV_HTTPS(Abi.PROBE_TRANSPORT_TTLV_HTTPS),

    /**
     * KMIP over HTTPS, in JSON.
     */
    JSON_HTTPS(Abi.PROBE_TRANSPORT_JSON_HTTPS),

    /**
     * KMIP over HTTPS, in XML.
     */
    XML_HTTPS(Abi.PROBE_TRANSPORT_XML_HTTPS);

    private final int number;

    ProbeTransport(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_PROBE_TRANSPORT_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /**
     * The one with that number.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     * @throws IllegalArgumentException if no one has it
     */
    public static ProbeTransport of(int number) {
        for (ProbeTransport value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no ProbeTransport is " + number);
    }
}
