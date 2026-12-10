package io.github.kmipkit;

/**
 * Whether a response must be about the object its request named: the
 * responses to Get, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign, Get
 * Attributes and the other operations on one object carry the <em>Unique
 * Identifier</em> of that object, as KMIP says. Nothing changes on the wire.
 */
public enum IdentifierCheck {
    /**
     * A response about another object than the one its request named fails
     * with {@link ErrorKind#INVALID_RESPONSE} (the default). In a batch, a
     * request by an ID placeholder or by the index of an earlier item must be
     * answered with an identifier an earlier item of the batch returned. A
     * request with no identifier that goes on with a multi-part operation (it
     * has a <em>Correlation Value</em>) is not compared.
     */
    MATCH(Abi.IDENTIFIER_CHECK_MATCH),

    /**
     * The identifier of a response is not compared: for a server known to
     * write identifiers in a form of its own.
     */
    OFF(Abi.IDENTIFIER_CHECK_OFF);

    private final int number;

    IdentifierCheck(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_IDENTIFIER_CHECK_*}).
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
    public static IdentifierCheck of(int number) {
        for (IdentifierCheck value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no IdentifierCheck is " + number);
    }
}
