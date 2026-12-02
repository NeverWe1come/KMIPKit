package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

/** Typed KMIP Ticket structure value for Logout. Zeroizes its secret byte buffer on {@link #close()}. */
public final class Ticket implements AutoCloseable {
    private static final int TAG_TICKET_TYPE = 0x0042_014A;
    private static final int TAG_TICKET_VALUE = 0x0042_014B;

    private final long ticketType;
    private byte[] ticketValue;
    private boolean closed;

    private Ticket(long ticketType, byte[] ticketValue) {
        if (ticketType < 0 || ticketType > 0xffff_ffffL) {
            throw new InvalidInputException("Ticket Type is outside uint32");
        }
        if (ticketValue == null || ticketValue.length == 0) {
            throw new InvalidInputException("Ticket Value must be non-empty");
        }
        this.ticketType = ticketType;
        this.ticketValue = ticketValue.clone();
    }

    /** Creates a Ticket from a Ticket Type Enumeration and secret Ticket Value bytes. */
    public static Ticket of(long ticketType, byte[] ticketValue) {
        return new Ticket(ticketType, ticketValue);
    }

    /** Returns the raw Ticket Type Enumeration. */
    public long ticketType() {
        ensureOpen();
        return ticketType;
    }

    /** Returns a defensive copy of the Ticket Value bytes. */
    public byte[] ticketValue() {
        ensureOpen();
        return ticketValue.clone();
    }

    /** Encodes this Ticket into an owned Ticket TTLV Structure. */
    public TtlvStructure toTtlv() {
        ensureOpen();
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure structure = TtlvStructure.create();
        structure = FluentTtlvSupport.appendValue(
                structure, TAG_TICKET_TYPE, TtlvValue.Enumeration(ticketType), limits);
        structure = FluentTtlvSupport.appendByteString(
                structure, TAG_TICKET_VALUE, ticketValue, limits);
        return structure;
    }

    private void ensureOpen() {
        if (closed) {
            throw new InvalidInputException("Ticket is closed");
        }
    }

    @Override
    public void close() {
        if (!closed) {
            closed = true;
            Arrays.fill(ticketValue, (byte) 0);
            ticketValue = new byte[0];
        }
    }
}
