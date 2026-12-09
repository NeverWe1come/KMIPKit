package io.github.kmipkit;

/**
 * How numbers are written in JSON: Integer, Long Integer, Interval, Date-Time
 * Extended and Boolean values. XML has one form. A setting of a connection
 * ({@link ClientOptions}), a call ({@link Call}) or a batch ({@link Batch});
 * see docs/profiles.md.
 */
public enum JsonNumbers {
    /**
     * As JSON numbers and booleans ({@code 10}, {@code true}) (the default); a
     * Long Integer beyond 2<sup>52</sup> is a hexadecimal string.
     */
    NUMBER(Abi.JSON_NUMBERS_NUMBER),

    /**
     * As hexadecimal strings ({@code "0x0000000A"}), the form of the JSON test
     * case of the KMIP Profiles.
     */
    HEXADECIMAL(Abi.JSON_NUMBERS_HEXADECIMAL);

    private final int number;

    JsonNumbers(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_JSON_NUMBERS_*}).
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
    public static JsonNumbers of(int number) {
        for (JsonNumbers value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no JsonNumbers is " + number);
    }
}
