package org.kmipkit.fluent;

import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Fluent typed Delegated Login ({@code 0x2F}) request builder. */
public final class DelegatedLoginBuilder extends TypedOperationBuilder<DelegatedLoginBuilder> {
    private TtlvStructure rights;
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

    /** Usage limits attached to one Right. */
    public record RightUsageLimits(long total, long count, long unit) {}

    /** Adds a Right for the supplied operations. */
    public DelegatedLoginBuilder addOperationRight(long... codes) {
        return addRight(codes, java.util.List.of(), java.util.List.of(), null);
    }

    /** Adds one Right with usage limits, operation codes, object IDs and groups. */
    public DelegatedLoginBuilder addRight(long[] operations,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> objects,
            java.util.List<String> objectGroups, RightUsageLimits usage) {
        return addRight(operations, objects, objectGroups, java.util.List.of(), usage);
    }

    /** Adds one KMIP 3.0 Right using typed Group Link references ({@code Reference} / {@code NameReference}). */
    public DelegatedLoginBuilder addGroupLinkRight(long[] operations,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> objects,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> groupLinks,
            RightUsageLimits usage) {
        return addRight(operations, objects, java.util.List.of(), groupLinks, usage);
    }

    /** Adds one Right with usage limits, operation codes, object IDs, legacy groups and KMIP 3.0 Group Links. */
    public DelegatedLoginBuilder addRight(long[] operations,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> objects,
            java.util.List<String> objectGroups,
            java.util.List<org.kmipkit.extensions.UniqueIdentifier> groupLinks,
            RightUsageLimits usage) {
        ensureOpen();
        TtlvStructure fields = TtlvStructure.create();
        try (TtlvStructure staged = rights.copy()) {
            if (usage != null) {
                TtlvStructure limits = TtlvStructure.create();
                try (var total = org.kmipkit.ttlv.TtlvValue.LongInteger(usage.total());
                        var count = org.kmipkit.ttlv.TtlvValue.LongInteger(usage.count());
                        var unit = org.kmipkit.ttlv.TtlvValue.Enumeration(usage.unit())) {
                    limits = FluentPayloadFields.append(limits, 0x420097, total);
                    limits = FluentPayloadFields.append(limits, 0x420096, count);
                    limits = FluentPayloadFields.append(limits, 0x420098, unit);
                    fields = FluentPayloadFields.appendStructure(fields, 0x420095, limits);
                } finally {
                    limits.close();
                }
            }
            fields = FluentPayloadFields.appendEnums(fields, 0x42014F, 0x42005C, operations);
            fields = FluentPayloadFields.appendObjects(fields, objects);
            fields = FluentPayloadFields.appendGroupsAndLinks(fields, objectGroups, groupLinks);
            TtlvStructure updated = FluentPayloadFields.appendStructure(staged, 0x420150, fields);
            discard(rights);
            rights = own(updated);
        } finally {
            fields.close();
        }
        return this;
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

    public DelegatedLoginBuilder usageLimits(UsageLimits value) {
        ensureOpen();
        if (value == null) throw new InvalidInputException("usage limits cannot be null");
        try (TtlvStructure structure = value.toTtlv()) {
            return usageLimits(structure);
        }
    }

    private boolean allowLegacyObjectGroups;

    /** Enables opt-in legacy KMIP 2.x {@code Object Group} compatibility in KMIP 3.0. */
    public DelegatedLoginBuilder allowLegacyObjectGroups(boolean allow) {
        ensureOpen();
        this.allowLegacyObjectGroups = allow;
        return this;
    }

    /** Enables opt-in legacy KMIP 2.x {@code Object Group} compatibility in KMIP 3.0. */
    public DelegatedLoginBuilder allowLegacyObjectGroups() {
        return allowLegacyObjectGroups(true);
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validatedKmip30(ClientBatchItem.delegatedLogin(
                rights, leaseTimeInterval, leaseTimeDateTime, requestCount, usageLimits),
                allowLegacyObjectGroups);
    }
}
