package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Delegated Login ({@code 0x2F}) request builder. */
public final class DelegatedLoginBuilder extends TypedOperationBuilder<DelegatedLoginBuilder> {
    private final TtlvStructure rights;
    private Long leaseTimeInterval;
    private Long leaseTimeDateTime;
    private Integer requestCount;
    private TtlvStructure usageLimits;

    DelegatedLoginBuilder(KmipClient client, TtlvStructure rights) {
        super(client);
        if (rights == null) {
            throw new InvalidInputException("rights structure is null");
        }
        this.rights = own(rights.copy());
    }

    @Override
    protected DelegatedLoginBuilder self() {
        return this;
    }

    public DelegatedLoginBuilder leaseTimeInterval(long seconds) {
        ensureOpen();
        this.leaseTimeInterval = unsigned32(seconds, "Lease Time Interval");
        return this;
    }

    public DelegatedLoginBuilder leaseTimeDateTime(long unixSeconds) {
        ensureOpen();
        this.leaseTimeDateTime = unixSeconds;
        return this;
    }

    public DelegatedLoginBuilder requestCount(int count) {
        ensureOpen();
        this.requestCount = count;
        return this;
    }

    public DelegatedLoginBuilder usageLimits(TtlvStructure value) {
        this.usageLimits = replace(this.usageLimits, value);
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(ClientBatchItem.delegatedLogin(
                rights, leaseTimeInterval, leaseTimeDateTime, requestCount, usageLimits));
    }
}
