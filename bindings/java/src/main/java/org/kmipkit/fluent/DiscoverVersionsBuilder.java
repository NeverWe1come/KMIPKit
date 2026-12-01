package org.kmipkit.fluent;

import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.ProtocolVersion;

/** Fluent typed Discover Versions ({@code 0x1E}) request builder. */
public final class DiscoverVersionsBuilder extends TypedOperationBuilder<DiscoverVersionsBuilder> {
    private List<ProtocolVersion> versions;

    DiscoverVersionsBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected DiscoverVersionsBuilder self() {
        return this;
    }

    public DiscoverVersionsBuilder protocolVersions(List<ProtocolVersion> values) {
        ensureOpen();
        if (values == null) {
            throw new InvalidInputException("protocol versions list is null");
        }
        this.versions = List.copyOf(values);
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        return validated(versions == null
                ? ClientBatchItem.discoverVersions()
                : ClientBatchItem.discoverVersions(versions));
    }
}
