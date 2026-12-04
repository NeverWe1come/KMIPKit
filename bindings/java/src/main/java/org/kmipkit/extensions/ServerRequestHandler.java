package org.kmipkit.extensions;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kmipkit.protocol.VersionGate.ProtocolVersion;

/** Callback handler for incoming server-to-client operations. */
public interface ServerRequestHandler {
    enum PutIdentifierType {
        ABSENT(0), INTEGER(2), ENUMERATION(5), TEXT_STRING(7),
        IDENTIFIER(12), REFERENCE(13), NAME_REFERENCE(14);

        private final int code;
        PutIdentifierType(int code) { this.code = code; }

        static PutIdentifierType fromCode(int code) {
            for (PutIdentifierType kind : values()) {
                if (kind.code == code) return kind;
            }
            throw new IllegalArgumentException("Unknown Put identifier type");
        }
    }

    record ItemView(
            long operation,
            byte[] uniqueBatchItemId,
            PutIdentifierType replacedIdentifierType,
            PutIdentifierType identifierType,
            @Nullable UniqueIdentifier uniqueIdentifier,
            @Nullable UniqueIdentifier replacedUniqueIdentifier) {
        public ItemView(long operation, byte[] uniqueBatchItemId) {
            this(operation, uniqueBatchItemId, PutIdentifierType.ABSENT, PutIdentifierType.ABSENT, null, null);
        }

        public ItemView(long operation, byte[] uniqueBatchItemId, PutIdentifierType replacedIdentifierType) {
            this(operation, uniqueBatchItemId, replacedIdentifierType, PutIdentifierType.ABSENT, null, null);
        }

        public ItemView(long operation, byte[] uniqueBatchItemId, int replacedIdentifierType) {
            this(operation, uniqueBatchItemId, PutIdentifierType.fromCode(replacedIdentifierType),
                    PutIdentifierType.ABSENT, null, null);
        }

        public ItemView(
                long operation,
                byte[] uniqueBatchItemId,
                int replacedIdentifierType,
                int identifierType) {
            this(
                    operation,
                    uniqueBatchItemId,
                    PutIdentifierType.fromCode(replacedIdentifierType),
                    PutIdentifierType.fromCode(identifierType),
                    null,
                    null);
        }

        public ItemView(
                long operation,
                byte[] uniqueBatchItemId,
                int replacedIdentifierType,
                int identifierType,
                @Nullable UniqueIdentifier uniqueIdentifier,
                @Nullable UniqueIdentifier replacedUniqueIdentifier) {
            this(
                    operation,
                    uniqueBatchItemId,
                    PutIdentifierType.fromCode(replacedIdentifierType),
                    PutIdentifierType.fromCode(identifierType),
                    uniqueIdentifier,
                    replacedUniqueIdentifier);
        }
    }

    /** Begins an Undo transaction. Return true only if all effects can be rolled back. */
    default boolean beginUndoBatch() { return false; }

    /** Commits the active Undo transaction. */
    default void commitUndoBatch() {}

    /** Rolls back the active Undo transaction. */
    default void rollbackUndoBatch() {}

    S2cOperationResult handleDiscoverVersions(
            ItemView item,
            List<ProtocolVersion> clientVersions,
            List<ProtocolVersion> supportedVersionsOut);

    default S2cOperationResult handleNotify(
            ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv) {
        return S2cOperationResult.failure(0x05L);
    }

    /** Deleted references are an ordered Request Payload TTLV structure, possibly empty. */
    default S2cOperationResult handleNotify(
            ItemView item, byte[] uniqueIdentifier, byte[] attributesTtlv,
            byte[] deletedAttributeReferencesTtlv) {
        return handleNotify(item, uniqueIdentifier, attributesTtlv);
    }

    /** Receives a typed UniqueIdentifier (supporting KMIP 3.0 Identifier/Reference/NameReference) and ordered Attribute Reference TTLV. */
    default S2cOperationResult handleNotify(
            ItemView item,
            UniqueIdentifier uniqueIdentifier,
            byte[] attributesTtlv,
            byte[] deletedAttributeReferencesTtlv) {
        byte[] uidBytes = uniqueIdentifier != null && uniqueIdentifier.isText()
                ? uniqueIdentifier.text().getBytes(StandardCharsets.UTF_8)
                : new byte[0];
        return handleNotify(item, uidBytes, attributesTtlv, deletedAttributeReferencesTtlv);
    }

    /** Parses raw Deleted Attribute References TTLV bytes passed to handleNotify into typed AttributeReference instances. */
    default List<AttributeReference> parseDeletedAttributeReferences(
            byte[] deletedAttributeReferencesTtlv) {
        return AttributeReference.parseAttributeReferences(deletedAttributeReferencesTtlv);
    }

    S2cOperationResult handlePut(
            ItemView item,
            long putFunction,
            byte[] uniqueIdentifier,
            byte[] replacedUniqueIdentifier,
            byte[] objectTtlv,
            byte[] attributesTtlv);

    S2cOperationResult handleQuery(
            ItemView item,
            long queryFunctionFlags,
            S2cCapabilities outCapabilities);

    /** Receives the full list of Query Function enumeration values without 32-bit bitmask truncation. */
    default S2cOperationResult handleQuery(
            ItemView item,
            long[] queryFunctions,
            S2cCapabilities outCapabilities) {
        long flags = 0L;
        if (queryFunctions != null) {
            for (long fn : queryFunctions) {
                if (fn >= 1L && fn <= 32L) {
                    flags |= (1L << (fn - 1L));
                }
            }
        }
        return handleQuery(item, flags, outCapabilities);
    }

    default S2cOperationResult handleSetEndpointRole(ItemView item, long targetRole) {
        return S2cOperationResult.failure(0x05L);
    }

    /** Receives optional vendor text and fills the successful response's role and vendor. */
    default S2cOperationResult handleSetEndpointRole(
            ItemView item, long targetRole, @Nullable String vendorIdentification,
            S2cEndpointRoleResponse response) {
        return handleSetEndpointRole(item, targetRole);
    }
}
