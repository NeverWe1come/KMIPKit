package org.kmipkit.fluent;

import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Login ({@code 0x2D}) request builder. */
public final class LoginBuilder extends TypedOperationBuilder<LoginBuilder> {
    private Long leaseTimeInterval;
    private Long leaseTimeDateTime;
    private Integer requestCount;
    private TtlvStructure usageLimits;

    LoginBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected LoginBuilder self() {
        return this;
    }

    public LoginBuilder leaseTimeInterval(long seconds) {
        ensureOpen();
        this.leaseTimeInterval = unsigned32(seconds, "Lease Time Interval");
        return this;
    }

    public LoginBuilder leaseTimeDateTime(long unixSeconds) {
        ensureOpen();
        this.leaseTimeDateTime = unixSeconds;
        return this;
    }

    public LoginBuilder requestCount(int count) {
        ensureOpen();
        this.requestCount = count;
        return this;
    }

    public LoginBuilder usageLimits(TtlvStructure value) {
        this.usageLimits = replace(this.usageLimits, value);
        return this;
    }

    public LoginBuilder usageLimits(UsageLimits value) {
        ensureOpen();
        if (value == null) throw new org.kmipkit.InvalidInputException("usage limits cannot be null");
        try (TtlvStructure structure = value.toTtlv()) {
            return usageLimits(structure);
        }
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.login(
                leaseTimeInterval, leaseTimeDateTime, requestCount, usageLimits));
    }
}
