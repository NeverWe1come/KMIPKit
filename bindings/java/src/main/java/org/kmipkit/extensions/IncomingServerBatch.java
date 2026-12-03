package org.kmipkit.extensions;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.protocol.VersionGate.ProtocolVersion;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Server-to-Client batch request received from a KMIP server. */
public final class IncomingServerBatch implements AutoCloseable {
    private final NativeHandle handle;

    private IncomingServerBatch(long nativeHandle) {
        this.handle = NativeHandle.owned(nativeHandle, NativeExtensionRegistry.INCOMING_SERVER_BATCH);
    }

    public static IncomingServerBatch fromNativeHandle(long nativeHandle) {
        return new IncomingServerBatch(nativeHandle);
    }

    public static IncomingServerBatch decode(byte[] data, WireEncoding encoding, CodecLimits limits) {
        return decode(data, encoding, limits, null);
    }

    /** Decodes a batch and retains the registry for subsequent dispatch. */
    public static IncomingServerBatch decode(byte[] data, WireEncoding encoding, CodecLimits limits,
            @Nullable ClientExtensionRegistry registry) {
        Objects.requireNonNull(data, "data");
        Objects.requireNonNull(encoding, "encoding");
        Objects.requireNonNull(limits, "limits");
        NativeExtensionRegistry.ensureLoaded();
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        long nativeHandle = NativeHandle.withNativeHandles(() ->
                NativeExtensionRegistry.incomingServerBatchDecodeWithRegistry(
                        data, encoding.nativeValue(), nativeLimits, registry == null ? 0 : registry.handle()));
        return new IncomingServerBatch(nativeHandle);
    }

    public static IncomingServerBatch decodeTtlv(byte[] data, CodecLimits limits) {
        return decode(data, WireEncoding.TTLV, limits);
    }

    public ProtocolVersion protocolVersion() {
        int[] v = handle.withValue(NativeExtensionRegistry::incomingServerBatchProtocolVersion);
        return new ProtocolVersion(v[0], v[1]);
    }

    public int itemCount() {
        return handle.withValue(NativeExtensionRegistry::incomingServerBatchItemCount);
    }

    public long itemOperation(int index) {
        return handle.withValue(raw -> NativeExtensionRegistry.incomingServerBatchItemOperation(raw, index));
    }

    public byte[] itemUniqueBatchItemId(int index) {
        return handle.withValue(raw -> NativeExtensionRegistry.incomingServerBatchItemUniqueBatchItemId(raw, index));
    }

    public List<ProtocolVersion> itemDiscoverVersions(int index) {
        int[] versions = handle.withValue(raw -> NativeExtensionRegistry.incomingServerBatchItemDiscoverVersions(raw, index));
        List<ProtocolVersion> list = new ArrayList<>();
        if (versions != null) {
            for (int i = 0; i < versions.length; i += 2) {
                list.add(new ProtocolVersion(versions[i], versions[i + 1]));
            }
        }
        return list;
    }

    public byte[] itemNotifyUid(int index) {
        return handle.withValue(raw -> NativeExtensionRegistry.incomingServerBatchItemNotify(raw, index));
    }

    public record NotifyItemDetails(
            UniqueIdentifier uniqueIdentifier,
            @Nullable TtlvStructure attributes,
            TtlvStructure deletedReferences) {
        /** Parses the ordered Deleted Attribute References TTLV structure into typed AttributeReference entries. */
        public List<AttributeReference> deletedAttributeReferenceList() {
            return AttributeReference.parseFromStructure(deletedReferences);
        }
    }

    public NotifyItemDetails itemNotifyV2(int index) {
        return handle.withValue(raw -> {
            Object[] res = NativeExtensionRegistry.incomingServerBatchItemNotifyV2(raw, index);
            int kind = ((Number) res[0]).intValue();
            byte[] text = (byte[]) res[1];
            long num = ((Number) res[2]).longValue();
            long attrHandle = ((Number) res[3]).longValue();
            long deletedHandle = ((Number) res[4]).longValue();
            UniqueIdentifier uid = switch (kind) {
                case 1 -> UniqueIdentifier.textString(new String(text, java.nio.charset.StandardCharsets.UTF_8));
                case 2 -> UniqueIdentifier.enumeration(num);
                case 3 -> UniqueIdentifier.integer((int) num);
                case 4 -> UniqueIdentifier.identifier(new String(text, java.nio.charset.StandardCharsets.UTF_8));
                case 5 -> UniqueIdentifier.reference(new String(text, java.nio.charset.StandardCharsets.UTF_8));
                case 6 -> UniqueIdentifier.nameReference(new String(text, java.nio.charset.StandardCharsets.UTF_8));
                default -> throw new InvalidInputException("unknown unique identifier kind: " + kind);
            };
            TtlvStructure attrs = attrHandle != 0 ? TtlvStructure.fromNative(attrHandle, null) : null;
            TtlvStructure deleted = TtlvStructure.fromNative(deletedHandle, null);
            return new NotifyItemDetails(uid, attrs, deleted);
        });
    }

    public record PutItemDetails(
            long putFunction,
            byte[] uniqueIdentifier,
            byte[] replacedUniqueIdentifier,
            int replacedIdentifierType,
            TtlvItem objectItem,
            TtlvStructure attributes,
            int identifierType,
            @Nullable UniqueIdentifier uniqueIdentifierValue,
            @Nullable UniqueIdentifier replacedUniqueIdentifierValue) {
        public PutItemDetails(
                long putFunction,
                byte[] uniqueIdentifier,
                byte[] replacedUniqueIdentifier,
                TtlvItem objectItem,
                TtlvStructure attributes) {
            this(putFunction, uniqueIdentifier, replacedUniqueIdentifier,
                    replacedUniqueIdentifier == null ? 0 : 7, objectItem, attributes,
                    uniqueIdentifier == null ? 0 : 7, null, null);
        }

        public PutItemDetails(
                long putFunction,
                byte[] uniqueIdentifier,
                byte[] replacedUniqueIdentifier,
                int replacedIdentifierType,
                TtlvItem objectItem,
                TtlvStructure attributes) {
            this(putFunction, uniqueIdentifier, replacedUniqueIdentifier,
                    replacedIdentifierType, objectItem, attributes,
                    uniqueIdentifier == null ? 0 : 7, null, null);
        }

        public PutItemDetails(
                long putFunction,
                byte[] uniqueIdentifier,
                byte[] replacedUniqueIdentifier,
                int replacedIdentifierType,
                TtlvItem objectItem,
                TtlvStructure attributes,
                int identifierType) {
            this(putFunction, uniqueIdentifier, replacedUniqueIdentifier,
                    replacedIdentifierType, objectItem, attributes,
                    identifierType, null, null);
        }
    }

    public PutItemDetails itemPutV2(int index) {
        return handle.withValue(raw -> {
            Object[] res = NativeExtensionRegistry.incomingServerBatchItemPutV2(raw, index);
            long putFn = ((Number) res[0]).longValue();
            byte[] uid = (byte[]) res[1];
            byte[] repUid = (byte[]) res[2];
            long itemHandle = ((Number) res[3]).longValue();
            long structHandle = ((Number) res[4]).longValue();
            int repUidType = res.length > 5 && res[5] != null ? ((Number) res[5]).intValue() : (repUid == null ? 0 : 7);
            int uidType = res.length > 6 && res[6] != null ? ((Number) res[6]).intValue() : (uid == null ? 0 : 7);
            UniqueIdentifier uidValue = res.length > 7 ? (UniqueIdentifier) res[7] : null;
            UniqueIdentifier repUidValue = res.length > 8 ? (UniqueIdentifier) res[8] : null;
            TtlvItem item = itemHandle != 0 ? TtlvItem.fromNativeHandle(itemHandle) : null;
            TtlvStructure struct = structHandle != 0 ? TtlvStructure.fromNative(structHandle, null) : null;
            return new PutItemDetails(putFn, uid, repUid, repUidType, item, struct, uidType, uidValue, repUidValue);
        });
    }

    public long itemQueryFlags(int index) {
        return handle.withValue(raw -> NativeExtensionRegistry.incomingServerBatchItemQuery(raw, index));
    }

    /** Returns the full raw Query Function codes (including KMIP 3.0 values &gt; 32 and vendor codes). */
    public long[] itemQueryFunctions(int index) {
        return handle.withValue(raw -> NativeExtensionRegistry.incomingServerBatchItemQueryFunctions(raw, index));
    }

    public long itemSetEndpointRole(int index) {
        return handle.withValue(raw -> NativeExtensionRegistry.incomingServerBatchItemSetEndpointRole(raw, index));
    }

    public NativeHandle nativeHandleOwner() { return handle; }

    @Override
    public void close() { handle.close(); }
}
