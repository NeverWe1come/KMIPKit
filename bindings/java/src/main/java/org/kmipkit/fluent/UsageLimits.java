package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

/** Typed KMIP Usage Limits structure value for Login / Delegated Login. */
public final class UsageLimits {
    private static final int TAG_USAGE_LIMITS_COUNT = 0x0042_0096;
    private static final int TAG_USAGE_LIMITS_TOTAL = 0x0042_0097;
    private static final int TAG_USAGE_LIMITS_UNIT = 0x0042_0098;

    private final long total;
    private final long count;
    private final long unit;

    private UsageLimits(long total, long count, long unit) {
        if (unit < 0 || unit > 0xffff_ffffL) {
            throw new InvalidInputException("Usage Limits Unit is outside uint32");
        }
        this.total = total;
        this.count = count;
        this.unit = unit;
    }

    /** Creates Usage Limits from total, remaining count, and unit Enumeration. */
    public static UsageLimits of(long total, long count, long unit) {
        return new UsageLimits(total, count, unit);
    }

    /** Returns Usage Limits Total. */
    public long total() {
        return total;
    }

    /** Returns Usage Limits Count. */
    public long count() {
        return count;
    }

    /** Returns Usage Limits Unit Enumeration. */
    public long unit() {
        return unit;
    }

    /** Encodes this value into an owned Usage Limits TTLV Structure. */
    public TtlvStructure toTtlv() {
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure structure = TtlvStructure.create();
        structure = FluentTtlvSupport.appendValue(
                structure, TAG_USAGE_LIMITS_TOTAL, TtlvValue.LongInteger(total), limits);
        structure = FluentTtlvSupport.appendValue(
                structure, TAG_USAGE_LIMITS_COUNT, TtlvValue.LongInteger(count), limits);
        structure = FluentTtlvSupport.appendValue(
                structure, TAG_USAGE_LIMITS_UNIT, TtlvValue.Enumeration(unit), limits);
        return structure;
    }
}
