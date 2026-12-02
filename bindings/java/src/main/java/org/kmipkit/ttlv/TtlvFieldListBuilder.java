package org.kmipkit.ttlv;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import org.kmipkit.InvalidInputException;

/** Shared native-resource-safe ordered field list helper for typed key builders. */
final class TtlvFieldListBuilder implements AutoCloseable {
    private final List<TtlvItem> items = new ArrayList<>();
    private final CodecLimits limits = CodecLimits.defaults();
    private boolean closed;

    void addEnumeration(int rawTag, long value) {
        addValue(rawTag, TtlvValue.Enumeration(value));
    }

    void addInteger(int rawTag, int value) {
        addValue(rawTag, TtlvValue.Integer(value));
    }

    void addBytes(int rawTag, byte[] bytes) {
        if (bytes == null) throw new InvalidInputException("field bytes are required");
        addValue(rawTag, TtlvValue.ByteString(bytes, limits));
    }

    void addBigInteger(int rawTag, byte[] bytes) {
        if (bytes == null) throw new InvalidInputException("big integer bytes are required");
        addValue(rawTag, TtlvValue.BigInteger(bytes, limits));
    }

    void addStructure(int rawTag, TtlvStructure structure) {
        if (structure == null) throw new InvalidInputException("field structure is required");
        addValue(rawTag, TtlvValue.structure(structure, limits));
    }

    void addItem(TtlvItem item) {
        ensureOpen();
        if (item == null) throw new InvalidInputException("field item is required");
        items.add(item.copy());
    }

    private void addValue(int rawTag, TtlvValue value) {
        ensureOpen();
        try (value; RawTag raw = RawTag.fromRaw(rawTag); Tag tag = raw.checked()) {
            items.add(TtlvItem.create(tag, value, limits));
        }
    }

    <R> R build(Function<List<TtlvItem>, R> factory) {
        ensureOpen();
        return factory.apply(items);
    }

    private void ensureOpen() {
        if (closed) throw new InvalidInputException("builder is closed");
    }

    @Override
    public void close() {
        if (closed) return;
        closed = true;
        for (TtlvItem item : items) {
            item.close();
        }
        items.clear();
    }
}
