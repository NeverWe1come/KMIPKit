package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.UniqueIdentifier;

/** Fluent typed Get Usage Allocation ({@code 0x11}) request builder. */
public final class GetUsageAllocationBuilder extends TypedOperationBuilder<GetUsageAllocationBuilder> {
    private UniqueIdentifier uniqueIdentifier;
    private Long usageLimitsCount;

    GetUsageAllocationBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected GetUsageAllocationBuilder self() {
        return this;
    }

    public GetUsageAllocationBuilder uniqueIdentifier(UniqueIdentifier value) {
        ensureOpen();
        this.uniqueIdentifier = value;
        return this;
    }

    public GetUsageAllocationBuilder usageLimitsCount(long count) {
        ensureOpen();
        this.usageLimitsCount = count;
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        if (usageLimitsCount == null) {
            throw new InvalidInputException("usage limits count is required");
        }
        return validated(ClientBatchItem.getUsageAllocation(uniqueIdentifier, usageLimitsCount));
    }
}
