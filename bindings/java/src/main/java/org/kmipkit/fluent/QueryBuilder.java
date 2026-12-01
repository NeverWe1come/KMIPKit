package org.kmipkit.fluent;

import java.util.ArrayList;
import java.util.List;
import org.kmipkit.InvalidInputException;
import org.kmipkit.client.KmipClient;
import org.kmipkit.extensions.ClientBatchItem;

/** Fluent typed Query ({@code 0x18}) request builder. */
public final class QueryBuilder extends TypedOperationBuilder<QueryBuilder> {
    private final List<Integer> functions = new ArrayList<>();
    private final List<String> objectGroups = new ArrayList<>();

    QueryBuilder(KmipClient client) {
        super(client);
    }

    @Override
    protected QueryBuilder self() {
        return this;
    }

    public QueryBuilder function(int queryFunction) {
        ensureOpen();
        this.functions.add(queryFunction);
        return this;
    }

    public QueryBuilder functions(int... queryFunctions) {
        ensureOpen();
        if (queryFunctions == null) throw new InvalidInputException("query functions are null");
        for (int f : queryFunctions) {
            this.functions.add(f);
        }
        return this;
    }

    public QueryBuilder objectGroup(String group) {
        ensureOpen();
        if (group == null) throw new InvalidInputException("object group is null");
        this.objectGroups.add(group);
        return this;
    }

    @Override
    public ClientBatchItem build() {
        ensureOpen();
        int[] fnArr = new int[functions.size()];
        for (int i = 0; i < functions.size(); i++) {
            fnArr[i] = functions.get(i);
        }
        String[] grpArr = objectGroups.toArray(String[]::new);
        return validated(ClientBatchItem.query(fnArr, grpArr));
    }
}
