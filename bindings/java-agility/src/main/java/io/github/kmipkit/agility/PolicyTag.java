package io.github.kmipkit.agility;

/**
 * Where a guard writes, in each object it makes, which policies it was made
 * under (docs/agility.md#which-policies-each-object-was-made-under).
 */
public enum PolicyTag {
    /** An <em>Application Specific Information</em> of namespace {@value Guard#TAG_NAMESPACE} (the default). */
    APPLICATION_SPECIFIC_INFORMATION,
    /** A vendor attribute {@value Guard#TAG_VENDOR} / {@value Guard#TAG_ATTRIBUTE}. */
    VENDOR_ATTRIBUTE,
    /** The <em>Description</em>. */
    DESCRIPTION,
    /** Nowhere. */
    OFF,
    /**
     * One of a newer library that this package does not know yet. Never a
     * number of the C ABI: a guard refuses it
     * ({@link AgilityException#INVALID_ARGUMENT}).
     */
    OTHER;

    static PolicyTag of(int number) {
        return number >= 0 && number < OTHER.ordinal() ? values()[number] : OTHER;
    }

    /** Its number in the C ABI; OTHER's is one no library will have. */
    int number() {
        return this == OTHER ? -1 : ordinal();
    }
}
