package org.kmipkit.fluent;

import org.jspecify.annotations.Nullable;
import org.kmipkit.InvalidInputException;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

/** Typed KMIP 3.0 Deactivation Reason structure value. */
public final class DeactivationReason {
    private static final int TAG_DEACTIVATION_REASON_CODE = 0x0042_01B9;
    private static final int TAG_DEACTIVATION_MESSAGE = 0x0042_01B7;

    private final long code;
    private final @Nullable String message;

    private DeactivationReason(long code, @Nullable String message) {
        if (code < 0 || code > 0xffff_ffffL) {
            throw new InvalidInputException("Deactivation Reason Code is outside uint32");
        }
        this.code = code;
        this.message = message;
    }

    /** Creates a Deactivation Reason with only its required code Enumeration. */
    public static DeactivationReason of(long code) {
        return new DeactivationReason(code, null);
    }

    /** Creates a Deactivation Reason with its required code Enumeration and optional message. */
    public static DeactivationReason of(long code, @Nullable String message) {
        return new DeactivationReason(code, message);
    }

    /** Returns the raw Deactivation Reason Code Enumeration value. */
    public long code() {
        return code;
    }

    /** Returns the optional Deactivation Message text, or null when absent. */
    public @Nullable String message() {
        return message;
    }

    /** Encodes this value into an owned Deactivation Reason TTLV Structure. */
    public TtlvStructure toTtlv() {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure structure = TtlvStructure.create();
        structure = FluentTtlvSupport.appendValue(
                structure, TAG_DEACTIVATION_REASON_CODE, TtlvValue.Enumeration(code), limits);
        if (message != null) {
            structure = FluentTtlvSupport.appendTextString(
                    structure, TAG_DEACTIVATION_MESSAGE, message, limits);
        }
        return structure;
    }
}
