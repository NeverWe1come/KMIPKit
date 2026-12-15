package io.github.kmipkit.agility;

/** What a guard does with what its policies find. */
public enum Mode {
    /** Nothing: every request is sent as it is. */
    OFF,
    /** Only report: what would be refused or filled in is sent as it is, and told to the listener. */
    WARN,
    /** Refuse what the policies do not allow, and fill in what they say. */
    ENFORCE,
    /**
     * One of a newer library that this package does not know yet. Never a
     * number of the C ABI: a guard refuses it
     * ({@link AgilityException#INVALID_ARGUMENT}).
     */
    OTHER;

    static Mode of(int number) {
        return number >= 0 && number < OTHER.ordinal() ? values()[number] : OTHER;
    }

    /** Its number in the C ABI; OTHER's is one no library will have. */
    int number() {
        return this == OTHER ? -1 : ordinal();
    }
}
