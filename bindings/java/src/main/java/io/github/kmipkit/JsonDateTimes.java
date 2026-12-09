package io.github.kmipkit;

/**
 * How Date-Time values are written in JSON. XML has one form. A setting of a
 * connection ({@link ClientOptions}), a call ({@link Call}) or a batch ({@link
 * Batch}); see docs/profiles.md.
 */
public enum JsonDateTimes {
    /**
     * As ISO 8601 text in UTC ({@code "2001-01-01T10:00:00+00:00"}) (the
     * default).
     */
    TEXT(Abi.JSON_DATE_TIMES_TEXT),

    /**
     * As the number of seconds, in hexadecimal ({@code "0x000000003A505520"}).
     */
    HEXADECIMAL(Abi.JSON_DATE_TIMES_HEXADECIMAL);

    private final int number;

    JsonDateTimes(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_JSON_DATE_TIMES_*}).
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
    public static JsonDateTimes of(int number) {
        for (JsonDateTimes value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no JsonDateTimes is " + number);
    }
}
