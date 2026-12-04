package org.kmipkit.ttlv;

import java.util.List;

import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;

/** Owned, validated KMIP Key Block with a lossless generic TTLV view. */
public final class KeyBlock extends ManagedTtlvValue {
    private KeyBlock(long nativeHandle) { super(nativeHandle, 2, 0); }

    /** Copies and validates a Key Block without consuming its source Item. */
    public static KeyBlock fromItem(TtlvItem item) {
        if (item == null) throw new InvalidInputException("Key Block input is invalid");
        NativeExtensionRegistry.ensureLoaded();
        return item.nativeHandleOwner().withValue(
                value -> new KeyBlock(NativeExtensionRegistry.keyBlockFromItem(value)));
    }

    /** Copies caller-owned Key Block fields and applies the KMIP table order. */
    public static KeyBlock fromFields(List<TtlvItem> fields) {
        NativeExtensionRegistry.ensureLoaded();
        return new KeyBlock(withFields(fields, NativeExtensionRegistry::keyBlockFromFields));
    }

    /** Returns the source-preserving raw Key Format Type. */
    public long keyFormatType() { return readEnumerationField(0x00420042); }

    /** Returns the source-preserving Key Compression Type when present. */
    public long keyCompressionType() { return readEnumerationField(0x00420041); }

    /** Returns the source-preserving Cryptographic Algorithm when present. */
    public long cryptographicAlgorithm() { return readEnumerationField(0x00420028); }

    /** Returns the Cryptographic Length when present. */
    public int cryptographicLength() { return readIntegerField(0x0042002a); }

    /** Returns the plaintext Structure or wrapped ByteString Key Value type. */
    public TtlvItemType keyValueType() { return fieldType(0x00420045); }

    /** Returns an owned raw Key Value node, preserving plaintext Structure or wrapped bytes. */
    public TtlvItem keyValueItem() { return fieldItem(0x00420045); }

    /** Reports whether this Key Block contains Key Wrapping Data. */
    public boolean hasKeyWrappingData() { return hasField(0x00420046); }

    /** Returns an owned raw Key Wrapping Data Structure when present. */
    public TtlvItem keyWrappingDataItem() { return fieldItem(0x00420046); }

    /** Creates a fluent builder for composing a validated {@link KeyBlock}. */
    public static Builder builder() { return new Builder(); }

    /** Fluent builder for composing a validated KMIP Key Block. */
    public static final class Builder implements AutoCloseable {
        private final TtlvFieldListBuilder fields = new TtlvFieldListBuilder();

        private Builder() {}

        public Builder keyFormatType(long value) { fields.addEnumeration(0x00420042, value); return this; }
        public Builder keyCompressionType(long value) { fields.addEnumeration(0x00420041, value); return this; }
        public Builder cryptographicAlgorithm(long value) { fields.addEnumeration(0x00420028, value); return this; }
        public Builder cryptographicLength(int bits) { fields.addInteger(0x0042002a, bits); return this; }
        public Builder keyValue(KeyValue value) {
            if (value == null) throw new InvalidInputException("Key Value is required");
            try (TtlvItemView view = value.view(); TtlvItem copy = view.copy()) { fields.addItem(copy); }
            return this;
        }
        public Builder keyValueWrapped(byte[] wrappedBytes) { fields.addBytes(0x00420045, wrappedBytes); return this; }
        public Builder keyValueItem(TtlvItem item) { fields.addItem(item); return this; }
        public Builder keyWrappingData(KeyWrappingData data) {
            if (data == null) throw new InvalidInputException("Key Wrapping Data is required");
            try (TtlvItemView view = data.view(); TtlvItem copy = view.copy()) { fields.addItem(copy); }
            return this;
        }
        public Builder field(TtlvItem item) { fields.addItem(item); return this; }
        public KeyBlock build() { return fields.build(KeyBlock::fromFields); }
        @Override public void close() { fields.close(); }
    }

}
