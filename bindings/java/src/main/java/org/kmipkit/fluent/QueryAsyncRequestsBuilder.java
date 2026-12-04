package org.kmipkit.fluent;

import java.util.ArrayList;
import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;
import org.kmipkit.extensions.QueryAsyncRequestsRequest;

/** Fluent typed Query Asynchronous Requests ({@code 0x39}) request builder. */
public final class QueryAsyncRequestsBuilder extends TypedOperationBuilder<QueryAsyncRequestsBuilder> {
    private List<byte[]> correlationValues;
    private List<Long> operations;

    QueryAsyncRequestsBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected QueryAsyncRequestsBuilder self() {
        return this;
    }

    public QueryAsyncRequestsBuilder correlationValues(List<byte[]> values) {
        ensureOpen();
        if (values == null) {
            throw new InvalidInputException("correlation values are null");
        }
        List<byte[]> copy = new ArrayList<>(values.size());
        for (byte[] entry : values) {
            if (entry == null) {
                throw new InvalidInputException("correlation value is null");
            }
            copy.add(java.util.Arrays.copyOf(entry, entry.length));
        }
        this.correlationValues = copy;
        return this;
    }

    public QueryAsyncRequestsBuilder operations(List<Long> values) {
        ensureOpen();
        if (values == null) {
            throw new InvalidInputException("operations list is null");
        }
        this.operations = List.copyOf(values);
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        try (QueryAsyncRequestsRequest base = QueryAsyncRequestsRequest.create()) {
            QueryAsyncRequestsRequest current = base;
            QueryAsyncRequestsRequest withCorr = null;
            QueryAsyncRequestsRequest withOps = null;
            try {
                if (correlationValues != null) {
                    withCorr = current.withCorrelationValues(correlationValues);
                    current = withCorr;
                }
                if (operations != null) {
                    withOps = current.withOperations(operations);
                    current = withOps;
                }
                return validated(ClientBatchItem.queryAsyncRequests(current));
            } finally {
                if (withOps != null) withOps.close();
                if (withCorr != null) withCorr.close();
            }
        }
    }
}
