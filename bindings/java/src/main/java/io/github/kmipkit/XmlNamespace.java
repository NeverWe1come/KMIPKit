package io.github.kmipkit;

/**
 * Whether the root element of an XML message is in KMIP's namespace. A setting
 * of a connection ({@link ClientOptions}), a call ({@link Call}) or a batch
 * ({@link Batch}); see docs/profiles.md.
 */
public enum XmlNamespace {
    /**
     * In no namespace, as the messages of KMIP's test cases are (the default).
     */
    OMITTED(Abi.XML_NAMESPACE_OMITTED),

    /**
     * In {@code urn:oasis:tc:kmip:xmlns}, which the Profiles name "if
     * namespaces are required".
     */
    WRITTEN(Abi.XML_NAMESPACE_WRITTEN);

    private final int number;

    XmlNamespace(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_XML_NAMESPACE_*}).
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
    public static XmlNamespace of(int number) {
        for (XmlNamespace value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no XmlNamespace is " + number);
    }
}
