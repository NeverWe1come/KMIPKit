package org.kmipkit.extensions;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.ResourceLimitException;
import org.kmipkit.credentials.SecretBytes;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvItemType;
import org.kmipkit.ttlv.TtlvItemView;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvStructureView;
import org.kmipkit.ttlv.TtlvValueView;
import org.jspecify.annotations.Nullable;

/** Common, operation-independent metadata for one response batch item. */
public final class ClientBatchItemResult implements AutoCloseable {
    private static final int MAX_NATIVE_ARRAY_ELEMENTS = 100_000;
    private static final long DERIVE_KEY_OPERATION = 0x0000_0005L;

    private final NativeHandle handle;
    private final long maxElements;
    private final long maxMessageBytes;

    ClientBatchItemResult(long nativeHandle, long maxElements, long maxMessageBytes) {
        handle = NativeHandle.owned(nativeHandle, NativeExtensionRegistry.CLIENT_BATCH_ITEM_RESPONSE);
        this.maxElements = maxElements;
        this.maxMessageBytes = maxMessageBytes;
    }

    /**
     * Render the complete retained Response Message as canonical uppercase TTLV hex using explicit limits.
     * Close the returned native zeroizing UTF-8 owner. Its scoped callback clears temporary
     * arrays; copies made by callers or retained by the JVM remain caller-owned.
     */
    public SecretBytes ttlvHex(CodecLimits limits) {
        return renderResponseView(limits, NativeExtensionRegistry::clientBatchItemResponseTtlvHex);
    }

    /**
     * Render the complete retained Response Message as KMIP JSON using explicit limits.
     * Close the returned native zeroizing UTF-8 owner. Its scoped callback clears temporary
     * arrays; copies made by callers or retained by the JVM remain caller-owned.
     */
    public SecretBytes json(CodecLimits limits) {
        return renderResponseView(limits, NativeExtensionRegistry::clientBatchItemResponseJson);
    }

    /**
     * Render the complete retained Response Message as KMIP XML using explicit limits.
     * Close the returned native zeroizing UTF-8 owner. Its scoped callback clears temporary
     * arrays; copies made by callers or retained by the JVM remain caller-owned.
     */
    public SecretBytes xml(CodecLimits limits) {
        return renderResponseView(limits, NativeExtensionRegistry::clientBatchItemResponseXml);
    }

    private SecretBytes renderResponseView(
            CodecLimits limits, BiFunction<Long, long[], SecretBytes> render) {
        if (limits == null) throw new InvalidInputException("response codec limits are required");
        NativeExtensionRegistry.ensureLoaded();
        return handle.withValue(value -> render.apply(value, new long[] {
                limits.maxMessageBytes(), limits.maxStructureDepth(), limits.maxElements()}));
    }

    /** Returns the forward-compatible completed or Pending outcome discriminator. */
    public BatchOutcomeKind outcomeKind() {
        return new BatchOutcomeKind(metadata()[0]);
    }

    /** Returns the raw unsigned KMIP Result Status value, preserving unknown values. */
    public long resultStatus() {
        return metadata()[1];
    }

    /** Returns the optional raw unsigned KMIP Result Reason value. */
    public OptionalLong resultReason() {
        long[] values = metadata();
        return values[2] == 0 ? OptionalLong.empty() : OptionalLong.of(values[3]);
    }

    /** Returns version 2 metadata, including the source operation and exact Result Message. */
    public ClientBatchItemMetadataV2 metadataV2() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseMetadataV2);
        return parseMetadataV2(values);
    }

    /** Returns the raw unsigned KMIP operation value, preserving unknown operations. */
    public long operation() {
        return metadataV2().operation();
    }

    /** Returns the exact optional server Result Message. */
    public Optional<String> resultMessage() {
        return metadataV2().resultMessage();
    }

    /** Returns the number of accepted response Message Extensions in wire order. */
    public long extensionCount() {
        NativeExtensionRegistry.ensureLoaded();
        long count = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseExtensionCount);
        if (count < 0 || count > MAX_NATIVE_ARRAY_ELEMENTS) {
            throw new ResourceLimitException("response extension count exceeds the configured limit");
        }
        return count;
    }

    /**
     * Returns a caller-owned generic TTLV copy of the response Message Extension at the given
     * index. Close the returned structure when it is no longer needed.
     */
    public TtlvStructure extensionTtlvAt(long index) {
        if (index < 0 || index >= extensionCount()) {
            throw new InvalidInputException("response extension index is outside the item");
        }
        NativeExtensionRegistry.ensureLoaded();
        long structure = handle.withValue(value ->
                NativeExtensionRegistry.clientBatchItemResponseExtensionTtlvAt(value, index));
        if (structure <= 0) {
            throw new InvalidInputException("native response extension is invalid");
        }
        return TtlvStructure.fromNative(structure, null);
    }

    /** Returns the identifier assigned by a successful Create. */
    public Optional<UniqueIdentifier> createIdentifier() {
        return createResponse().map(CreateResponse::uniqueIdentifier);
    }

    /**
     * Copies the complete response as received, including the response header and all items.
     * The caller owns this potentially sensitive array and can clear it after inspection.
     */
    public byte[] rawResponseBytes() {
        NativeExtensionRegistry.ensureLoaded();
        return handle.withValue(NativeExtensionRegistry::clientBatchItemResponseWireBytes);
    }

    /** Returns the successful Create response, including the identifier's exact wire type. */
    public Optional<CreateResponse> createResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseCreate);
        return parseCreateResponse(values);
    }

    /** Returns the generated certificate identifier only for a successful Certify response. */
    public Optional<CertifyResponse> certifyResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseCertify);
        return parseCertifyResponse(values);
    }

    /** Returns the replacement certificate identifier and TTLV only for a successful Re-certify. */
    public Optional<RecertifyResponse> recertifyResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseRecertify);
        return parseRecertifyResponse(values);
    }

    /** Returns the replacement Symmetric Key and complete TTLV only for successful Re-key. */
    public Optional<RekeyResponse> rekeyResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseRekey);
        return parseRekeyResponse(values);
    }

    /** Returns both replacement identifiers and complete TTLV only for successful Re-key Key Pair. */
    public Optional<RekeyKeyPairResponse> rekeyKeyPairResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseRekeyKeyPair);
        return parseRekeyKeyPairResponse(values);
    }

    /** Returns the successful Re-Provision response, with its optional identifier and owned TTLV. */
    public Optional<ReProvisionResponse> reprovisionResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseReprovision);
        return parseReProvisionResponse(values);
    }

    /** Returns the required identifier and owned TTLV only for a successful Register. */
    public Optional<RegisterResponse> registerResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseRegister);
        return parseRegisterResponse(values);
    }

    /** Returns the successful Activate response identifier, when present. */
    public Optional<ActivateResponse> activateResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseActivate);
        return parseLifecycleIdentifierResponse(values, "Activate").map(ActivateResponse::new);
    }

    /** Returns the successful Archive response identifier, when present. */
    public Optional<ArchiveResponse> archiveResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseArchive);
        return parseLifecycleIdentifierResponse(values, "Archive").map(ArchiveResponse::new);
    }

    /** Returns the successful Destroy response identifier, when present. */
    public Optional<DestroyResponse> destroyResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseDestroy);
        return parseLifecycleIdentifierResponse(values, "Destroy").map(DestroyResponse::new);
    }

    /** Returns the successful Recover response identifier, when present. */
    public Optional<RecoverResponse> recoverResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseRecover);
        return parseLifecycleIdentifierResponse(values, "Recover").map(RecoverResponse::new);
    }

    /** Returns the successful Create Group response identifier, when present. */
    public Optional<CreateGroupResponse> createGroupResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseCreateGroup);
        return parseCreateGroupResponse(values);
    }

    /** Returns the successful Create User response identifier, when present. */
    public Optional<CreateUserResponse> createUserResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseCreateUser);
        return parseCreateUserResponse(values);
    }

    /** Returns the successful Create Credential response identifier, when present. */
    public Optional<CreateCredentialResponse> createCredentialResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseCreateCredential);
        return parseCreateCredentialResponse(values);
    }

    /** Returns whether this batch item has a successful Obliterate response. */
    public Optional<Boolean> obliterateResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        long[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseObliterate);
        return parseObliterateResponse(values);
    }

    /** Returns the successful Deactivate response identifier, when present. */
    public Optional<DeactivateResponse> deactivateResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseDeactivate);
        return parseDeactivateResponse(values);
    }

    /** Returns the successful Encapsulate response fields, when present. */
    public Optional<EncapsulateResponse> encapsulateResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseEncapsulate);
        return parseEncapsulateResponse(values);
    }

    /** Returns the successful Decapsulate response identifier, when present. */
    public Optional<DecapsulateResponse> decapsulateResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseDecapsulate);
        return parseDecapsulateResponse(values);
    }

    /** Returns the required returned identifier and owned TTLV only for successful Revoke. */
    public Optional<RevokeResponse> revokeResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseRevoke);
        return parseRevokeResponse(values);
    }

    /** Returns the typed RNG Retrieve response for Success or Pending. */
    public Optional<RngRetrieveResponse> rngRetrieveResponse() {
        if (resultStatus() != 0 && !outcomeKind().isPending()) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseRngRetrieve);
        return parseRngRetrieveResponse(values);
    }

    /** Returns the typed RNG Seed response for Success or Pending, preserving zero Data Length. */
    public Optional<RngSeedResponse> rngSeedResponse() {
        if (resultStatus() != 0 && !outcomeKind().isPending()) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseRngSeed);
        return parseRngSeedResponse(values);
    }

    /** Returns the typed Check result, including policy fields and generic TTLV on failure. */
    public Optional<CheckResponse> checkResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseCheck);
        return parseCheckResponse(values);
    }

    /** Returns the typed Delegated Login result and its raw-preserving Ticket when present. */
    public Optional<DelegatedLoginResponse> delegatedLoginResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseDelegatedLogin);
        try {
            return parseDelegatedLoginResponseAfterNativeReturn(
                    values, () -> ClientBatchItemResult::parseDelegatedLoginResponse);
        } finally {
            cleanupDelegatedLoginResponseValues(values);
        }
    }

    /** Returns the typed Login result and its raw-preserving Ticket when present. */
    public Optional<LoginResponse> loginResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseLogin);
        try {
            return parseLoginResponseAfterNativeReturn(
                    values, () -> ClientBatchItemResult::parseLoginResponse);
        } finally {
            cleanupLoginResponseValues(values);
        }
    }

    /** Returns whether this batch item has a typed Ping response, including Pending. */
    public Optional<Boolean> pingResponse() {
        NativeExtensionRegistry.ensureLoaded();
        long[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponsePing);
        return parsePingResponse(values);
    }

    /** Returns whether this batch item has a typed Logout response, including Pending. */
    public Optional<Boolean> logoutResponse() {
        NativeExtensionRegistry.ensureLoaded();
        long[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseLogout);
        return parseLogoutResponse(values);
    }

    /** Returns the typed SetEndpointRole response if successful. */
    public Optional<SetEndpointRoleResponse> setEndpointRoleResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseSetEndpointRole);
        if (values == null || values.length != 2 || !(values[0] instanceof Long)) {
            return Optional.empty();
        }
        long role = (Long) values[0];
        String vendorId = values[1] instanceof byte[] b ? ExtensionText.decodeUtf8(b) : null;
        return Optional.of(new SetEndpointRoleResponse(role, vendorId));
    }

    /**
     * Returns the complete generic TTLV payload from a Query response. The returned structure
     * owns its native handle independently; callers must close it when finished.
     */
    public Optional<TtlvStructure> queryResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseQueryTtlv);
        return parseQueryResponse(values);
    }

    /**
     * Returns typed readers for the standard Query response fields. Unknown fields and the exact
     * decoded field order remain available through {@link QueryResponse#rawView()}.
     */
    public Optional<QueryResponse> typedQueryResponse() {
        Optional<TtlvStructure> payload = queryResponse();
        if (payload.isEmpty()) return Optional.empty();
        TtlvStructure ownedPayload = payload.orElseThrow();
        try {
            long[] count = handle.withValue(
                    NativeExtensionRegistry::clientBatchItemResponseQueryFieldCount);
            if (count == null || count.length != 2 || count[0] != 1
                    || count[1] < 0 || count[1] > MAX_NATIVE_ARRAY_ELEMENTS) {
                throw new InvalidInputException("native Query field count is invalid");
            }
            List<QueryResponse.FieldData> fields = new ArrayList<>(Math.toIntExact(count[1]));
            for (long index = 0; index < count[1]; index++) {
                long fieldIndex = index;
                long[] value = handle.withValue(item ->
                        NativeExtensionRegistry.clientBatchItemResponseQueryFieldAt(
                                item, fieldIndex));
                if (value == null || value.length != 5 || value[0] != 1
                        || value[1] < 0 || value[1] > 0x00ff_ffffL) {
                    releaseQueryFieldView(value);
                    throw new InvalidInputException("native Query field is invalid");
                }
                QueryResponseFieldKind kind = queryFieldKind(value[2]);
                long itemHandle = value[4];
                if (kind == QueryResponseFieldKind.ENUMERATION) {
                    if (itemHandle != 0 || value[3] < 0 || value[3] > 0xffff_ffffL) {
                        releaseQueryFieldView(value);
                        throw new InvalidInputException("native Query Enumeration is invalid");
                    }
                } else {
                    if (itemHandle <= 0) {
                        throw new InvalidInputException("native Query field Item is absent");
                    }
                    try (TtlvItemView item = TtlvItemView.fromNative(itemHandle, null);
                            var tag = item.tag()) {
                        if (tag.raw() != (int) value[1]) {
                            throw new InvalidInputException("native Query field tag is inconsistent");
                        }
                    }
                }
                fields.add(new QueryResponse.FieldData(
                        (int) value[1], kind, value[3]));
            }
            return Optional.of(QueryResponse.fromClassifiedPayload(ownedPayload, fields));
        } catch (RuntimeException | Error failure) {
            ownedPayload.close();
            throw failure;
        }
    }

    private static QueryResponseFieldKind queryFieldKind(long rawKind) {
        return switch (Math.toIntExact(rawKind)) {
            case 1 -> QueryResponseFieldKind.ENUMERATION;
            case 2 -> QueryResponseFieldKind.TEXT_STRING;
            case 3 -> QueryResponseFieldKind.STRUCTURE;
            case 4 -> QueryResponseFieldKind.UNKNOWN;
            default -> throw new InvalidInputException("native Query field kind is invalid");
        };
    }

    private static void releaseQueryFieldView(long[] value) {
        if (value != null && value.length == 5 && value[4] > 0) {
            TtlvItemView.fromNative(value[4], null).close();
        }
    }

    /**
     * Returns the decoded ordered Response Payload as a caller-owned TTLV copy, when present.
     * Close the returned structure when it is no longer needed. This is not a byte-exact copy of
     * the received network message.
     */
    public Optional<TtlvStructure> raw() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseRawTtlv);
        return parseOptionalRawTtlv(values);
    }

    /** Returns a caller-owned TTLV copy of the ordered Response Header. */
    public TtlvStructure responseHeaderTtlv() {
        NativeExtensionRegistry.ensureLoaded();
        long structure = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseHeaderTtlv);
        return requireResponseHeaderTtlv(structure);
    }

    static TtlvStructure requireResponseHeaderTtlv(long structure) {
        if (structure <= 0) {
            throw new InvalidInputException("native Response Header TTLV is invalid");
        }
        return TtlvStructure.fromNative(structure, null);
    }

    /**
     * Returns the resolved identifier and complete generic TTLV from a successful Get Usage
     * Allocation response. The returned response owns an independent TTLV copy; callers must
     * close it when finished. Closing this batch item does not close the returned response.
     */
    public Optional<GetUsageAllocationResponse> getUsageAllocationResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseGetUsageAllocation);
        return parseGetUsageAllocationResponse(values);
    }

    /** Returns the ordered generic Get Attribute List payload on success only. */
    public Optional<GetAttributeListResponse> getAttributeListResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                value -> NativeExtensionRegistry.clientBatchItemResponseGetAttributeList(
                        value, maxElements, maxMessageBytes));
        return parseGetAttributeListResponse(values, maxElements, maxMessageBytes);
    }

    /** Returns the required identifier and ordered generic Attributes on success only. */
    public Optional<GetAttributesResponse> getAttributesResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseGetAttributes);
        return parseGetAttributesResponse(values);
    }

    /** Returns the required Text String Unique Identifier from a successful Add Attribute. */
    public Optional<AddAttributeResponse> addAttributeResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseAddAttribute);
        return parseAddAttributeResponse(values);
    }

    /** Returns the required Text String Unique Identifier from a successful Adjust Attribute. */
    public Optional<AdjustAttributeResponse> adjustAttributeResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseAdjustAttribute);
        return parseAdjustAttributeResponse(values);
    }

    /** Returns the required Text String Unique Identifier from a successful Delete Attribute. */
    public Optional<DeleteAttributeResponse> deleteAttributeResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseDeleteAttribute);
        return parseDeleteAttributeResponse(values);
    }

    /** Returns the required Text String Unique Identifier from a successful Modify Attribute. */
    public Optional<ModifyAttributeResponse> modifyAttributeResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseModifyAttribute);
        return parseModifyAttributeResponse(values);
    }

    /** Returns the required Text String Unique Identifier from a successful Set Attribute. */
    public Optional<SetAttributeResponse> setAttributeResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseSetAttribute);
        return parseSetAttributeResponse(values);
    }

    /**
     * Creates caller-owned local accounting from this live successful Get Usage Allocation
     * response. The exact positive request count and the caller-known Usage Limits Unit must be
     * supplied because the response does not echo either value. Accounting remains local and
     * does not establish that the server consumed reserved units.
     */
    public UsageAllocationContext createUsageAllocationContext(long requestedUnits,
            long usageLimitsUnit) {
        if (requestedUnits <= 0 || usageLimitsUnit < 0 || usageLimitsUnit > 0xffff_ffffL) {
            throw new InvalidInputException("usage allocation context inputs are invalid");
        }
        NativeExtensionRegistry.ensureLoaded();
        long context = handle.withValue(value -> NativeExtensionRegistry.usageAllocationContextCreate(
                value, requestedUnits, usageLimitsUnit));
        return new UsageAllocationContext(context);
    }

    /** Returns the successful Obtain Lease fields and an independently owned ordered TTLV copy. */
    public Optional<ObtainLeaseResponse> obtainLeaseResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseObtainLease);
        return parseObtainLeaseResponse(values);
    }

    /**
     * Returns the generated identifier and complete generic TTLV from a successful Import.
     * The returned response owns an independent TTLV copy; callers must close it when finished.
     */
    public Optional<ImportResponse> importResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseImport);
        return parseImportResponse(values);
    }

    /** Returns the joined identifier and its full ordered response TTLV on Success. */
    public Optional<JoinSplitKeyResponse> joinSplitKeyResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseJoinSplitKey);
        return parseJoinSplitKeyResponse(values);
    }

    /** Returns the typed Get result, with an independently owned secret-bearing Any Object copy. */
    public Optional<GetResponse> getResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseGet);
        return parseGetResponse(values);
    }

    /** Returns the validated identifiers retained by a KMIP 3.0 Ephemeral response. */
    public List<UniqueIdentifier> ephemeralUniqueIdentifiers() {
        Object[] identifiers = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseEphemeralIdentifiers);
        List<UniqueIdentifier> result = new ArrayList<>(identifiers.length);
        for (Object identifier : identifiers) result.add(identifierRecord(identifier));
        return List.copyOf(result);
    }

    /** Returns the ordered Locate identifiers and optional Located Items value. */
    public Optional<LocateResponse> locateResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseLocate);
        return parseLocateResponse(values);
    }

    /** Returns the required Constraints payload in an owned complete response copy on Success. */
    public Optional<GetConstraintsResponse> getConstraintsResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseGetConstraints);
        return parseGetConstraintsResponse(values);
    }

    /** Returns the successful Set Constraints response as an owned complete generic TTLV copy. */
    public Optional<SetConstraintsResponse> setConstraintsResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseSetConstraints);
        return parseSetConstraintsResponse(values);
    }

    /** Returns the complete response TTLV only for a successful Set Defaults result. */
    public Optional<SetDefaultsResponse> setDefaultsResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseSetDefaults);
        return parseSetDefaultsResponse(values);
    }

    /** Returns the typed validity result and complete generic TTLV on Success only. */
    public Optional<ValidateResponse> validateResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseValidate);
        return parseValidateResponse(values);
    }

    /** Returns the complete typed Interop result for Success, Failure, or Pending. */
    public Optional<InteropResponse> interopResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseInterop);
        return parseInteropResponse(values);
    }

    /** Returns the complete PKCS#11 result TTLV for Success, Failure, or Pending. */
    public Optional<Pkcs11Response> pkcs11Response() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponsePkcs11);
        try {
            return parsePkcs11Response(values);
        } finally {
            cleanupResponseByteArrays(values);
        }
    }

    /** Returns the complete typed Log result for Success, Failure, or Pending. */
    public Optional<LogResponse> logResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseLog);
        return parseLogResponse(values);
    }

    /** Returns a typed Export response for both Success and KMIP Failure outcomes. */
    public Optional<ExportResponse> exportResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseExport);
        return parseExportResponse(values);
    }

    /** Returns the generic response payload for a batched Poll batch item when present. */
    public Optional<TtlvStructure> pollResponse() {
        if (operation() != 0x1AL) {
            return Optional.empty();
        }
        return raw();
    }

    /** Returns the generic response payload for a batched Query Asynchronous Requests item when present. */
    public Optional<TtlvStructure> queryAsyncRequestsResponse() {
        if (operation() != 0x39L) {
            return Optional.empty();
        }
        return raw();
    }

    /** Returns a typed Cancel response view when this item holds a Cancel result. */
    public Optional<AsyncCancelResponse> cancelResponse() {
        long[] values = readTypedAsyncResponse(0x19L, NativeExtensionRegistry::clientBatchItemResponseCancelV1);
        if (values == null) return Optional.empty();
        OptionalLong cancelResult = values[4] == 0 ? OptionalLong.empty() : OptionalLong.of(values[5]);
        return Optional.of(new AsyncCancelResponse(asyncSource(cancelResult,
                NativeExtensionRegistry::withClientBatchItemResponseCancelCorrelationValueV1), values));
    }

    /** Returns a typed Poll response view when this item holds a Poll result. */
    public Optional<AsyncPollResponse> typedPollResponse() {
        long[] values = readTypedAsyncResponse(0x1AL, NativeExtensionRegistry::clientBatchItemResponsePollV1);
        if (values == null) return Optional.empty();
        return Optional.of(new AsyncPollResponse(asyncSource(OptionalLong.empty(),
                NativeExtensionRegistry::withClientBatchItemResponsePollCorrelationValueV1), values));
    }

    /** Returns a typed Process response view when this item holds a Process result. */
    public Optional<AsyncProcessResponse> processResponse() {
        long[] values = readTypedAsyncResponse(0x3AL, NativeExtensionRegistry::clientBatchItemResponseProcessV1);
        if (values == null) return Optional.empty();
        return Optional.of(new AsyncProcessResponse(asyncSource(OptionalLong.empty(),
                NativeExtensionRegistry::withClientBatchItemResponseProcessCorrelationValueV1), values));
    }

    /** Returns a typed Query Asynchronous Requests response view when this item holds that result. */
    public Optional<AsyncQueryAsyncRequestsResponse> typedQueryAsyncRequestsResponse() {
        long[] values = readTypedAsyncResponse(
                0x39L, NativeExtensionRegistry::clientBatchItemResponseQueryAsyncRequestsV1);
        if (values == null) return Optional.empty();
        return Optional.of(new AsyncQueryAsyncRequestsResponse(asyncSource(OptionalLong.empty(),
                NativeExtensionRegistry::withClientBatchItemResponseQueryAsyncRequestsCorrelationValueV1),
                values));
    }

    /** Returns parsed Table 286 entries from a Query Asynchronous Requests response; callers must close each entry. */
    public Optional<List<AsyncRequestEntry>> queryAsyncRequestsEntries() {
        NativeExtensionRegistry.ensureLoaded();
        long count = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseQueryAsyncRequestsEntryCountV1);
        if (count < 0) {
            return Optional.empty();
        }
        if (count > MAX_NATIVE_ARRAY_ELEMENTS) {
            throw new ResourceLimitException("async request entry count exceeds bound");
        }
        List<AsyncRequestEntry> entries = new ArrayList<>((int) count);
        try {
            for (long i = 0; i < count; i++) {
                final long index = i;
                long rawEntry = handle.withValue(item ->
                        NativeExtensionRegistry.clientBatchItemResponseQueryAsyncRequestsEntryAtV1(item, index));
                if (rawEntry <= 0) {
                    throw new InvalidInputException("native async request entry is missing");
                }
                entries.add(new AsyncRequestEntry(rawEntry));
            }
            return Optional.of(List.copyOf(entries));
        } catch (RuntimeException | Error error) {
            for (AsyncRequestEntry entry : entries) {
                entry.close();
            }
            throw error;
        }
    }

    private long[] readTypedAsyncResponse(
            long expectedOperation, java.util.function.LongFunction<long[]> reader) {
        NativeExtensionRegistry.ensureLoaded();
        long[] values = handle.withValue(reader);
        if (values == null) return null;
        AsyncOperationOutcome.validateTypedResponseValues(values, expectedOperation);
        return values;
    }

    private AsyncResponseSource asyncSource(
            OptionalLong cancellationResult,
            java.util.function.BiFunction<Long, java.util.function.Consumer<java.nio.ByteBuffer>, Boolean> correlationReader) {
        return new AsyncResponseSource() {
            @Override public AsyncOperationMetadataV1 metadataV1() {
                return new AsyncOperationMetadataV1(metadataV2(), cancellationResult);
            }
            @Override public Optional<TtlvStructure> responsePayloadTtlv() { return raw(); }
            @Override public void ensureOpen() { handle.get(); }
            @Override public boolean withCancelCorrelationValue(
                    java.util.function.Consumer<java.nio.ByteBuffer> callback) {
                if (callback == null) throw new InvalidInputException("asynchronous correlation callback is invalid");
                NativeExtensionRegistry.ensureLoaded();
                return handle.withValue(item -> correlationReader.apply(item, callback));
            }
            @Override public boolean withAsynchronousCorrelationValue(
                    java.util.function.Consumer<java.nio.ByteBuffer> callback) {
                if (callback == null) throw new InvalidInputException("asynchronous correlation callback is invalid");
                NativeExtensionRegistry.ensureLoaded();
                return handle.withValue(item -> correlationReader.apply(item, callback));
            }
        };
    }

    /**
     * Returns the resolved identifier and complete generic TTLV from a successful Derive Key
     * response. The returned response owns an independent TTLV copy; callers must close it.
     */
    public Optional<DeriveKeyResponse> deriveKeyResponse() {
        ClientBatchItemMetadataV2 metadata = metadataV2();
        if (metadata.resultStatus() != 0 || metadata.operation() != DERIVE_KEY_OPERATION) {
            return Optional.empty();
        }
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseDeriveKey);
        return Optional.of(parseDeriveKeyResponse(values));
    }

    /** Returns distinct private and public identifiers for a successful Create Key Pair response. */
    public Optional<CreateKeyPairResponse> createKeyPairResponse() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseCreateKeyPair);
        return parseCreateKeyPairResponse(values);
    }

    /** Returns the typed Encrypt response only for a successful Encrypt operation. */
    public Optional<EncryptResponse> encryptResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseEncrypt);
        try {
            return parseEncryptResponse(values);
        } finally {
            cleanupResponseByteArrays(values);
        }
    }

    /** Returns the typed Decrypt response only for a successful Decrypt operation. */
    public Optional<DecryptResponse> decryptResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseDecrypt);
        try {
            return parseDecryptResponse(values);
        } finally {
            cleanupResponseByteArrays(values);
        }
    }

    /** Returns the typed Hash response only for a successful Hash operation. */
    public Optional<HashResponse> hashResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseHash);
        return parseHashResponse(values);
    }

    /** Returns the typed MAC response only for a successful MAC operation. */
    public Optional<MacResponse> macResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseMac);
        return parseMacResponse(values);
    }

    /** Returns the typed MAC Verify response only for a successful operation. */
    public Optional<MacVerifyResponse> macVerifyResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseMacVerify);
        return parseMacVerifyResponse(values);
    }

    /** Returns the typed Sign response only for a successful Sign operation. */
    public Optional<SignResponse> signResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseSign);
        return parseSignResponse(values);
    }

    /** Returns the typed Signature Verify response only for a successful operation. */
    public Optional<SignatureVerifyResponse> signatureVerifyResponse() {
        if (resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseSignatureVerify);
        return parseSignatureVerifyResponse(values);
    }

    /** Returns the one-or-more Create Split Key identifiers in response wire order. */
    public Optional<List<UniqueIdentifier>> createSplitKeyUniqueIdentifiers() {
        NativeExtensionRegistry.ensureLoaded();
        Object[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseCreateSplitKey);
        return parseCreateSplitKeyUniqueIdentifiers(values);
    }

    /** Successful SetEndpointRole response fields. */
    public static final class SetEndpointRoleResponse {
        private final long endpointRole;
        private final @Nullable String vendorIdentification;

        SetEndpointRoleResponse(long endpointRole, @Nullable String vendorIdentification) {
            this.endpointRole = endpointRole;
            this.vendorIdentification = vendorIdentification;
        }

        public long endpointRole() {
            return endpointRole;
        }

        public Optional<String> vendorIdentification() {
            return Optional.ofNullable(vendorIdentification);
        }
    }

    /** Successful Create response fields. */
    public static final class CreateResponse {
        private final long objectType;
        private final UniqueIdentifier uniqueIdentifier;

        private CreateResponse(long objectType, UniqueIdentifier uniqueIdentifier) {
            this.objectType = objectType;
            this.uniqueIdentifier = uniqueIdentifier;
        }

        public long objectType() { return objectType; }
        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() { return "CreateResponse[objectType=" + objectType + ", uniqueIdentifier=redacted]"; }
    }

    /** Successful Get fields and the independently owned secret-bearing Any Object. */
    public static final class GetResponse implements AutoCloseable {
        private final OptionalLong objectTypeRaw;
        private final Optional<UniqueIdentifier> uniqueIdentifier;
        private final @Nullable TtlvStructure object;

        private GetResponse(OptionalLong objectTypeRaw,
                Optional<UniqueIdentifier> uniqueIdentifier, @Nullable TtlvStructure object) {
            this.objectTypeRaw = objectTypeRaw;
            this.uniqueIdentifier = uniqueIdentifier;
            this.object = object;
        }

        /** Returns the raw unsigned Object Type only when the server returned Success. */
        public OptionalLong objectTypeRaw() { return objectTypeRaw; }
        /** Returns the response Unique Identifier only when the server returned Success. */
        public Optional<UniqueIdentifier> uniqueIdentifier() { return uniqueIdentifier; }
        /** Returns the caller-owned opaque Any Object Structure on Success. */
        public Optional<TtlvStructure> object() { return Optional.ofNullable(object); }

        @Override public void close() {
            if (object != null) object.close();
        }

        @Override public String toString() {
            return "GetResponse[objectTypeRaw=" + objectTypeRaw
                    + ", uniqueIdentifier=" + (uniqueIdentifier.isPresent() ? "redacted" : "absent")
                    + ", object=" + (object == null ? "absent" : "redacted") + "]";
        }
    }

    /** Locate's optional count and response identifiers in their original wire order. */
    public static final class LocateResponse {
        private final OptionalInt locatedItems;
        private final List<UniqueIdentifier> uniqueIdentifiers;

        private LocateResponse(OptionalInt locatedItems, List<UniqueIdentifier> uniqueIdentifiers) {
            this.locatedItems = locatedItems;
            this.uniqueIdentifiers = List.copyOf(uniqueIdentifiers);
        }

        /** Returns the optional server-reported Located Items Integer. */
        public OptionalInt locatedItems() { return locatedItems; }
        /** Returns all response identifiers, retaining repetitions and server order. */
        public List<UniqueIdentifier> uniqueIdentifiers() { return uniqueIdentifiers; }
    }

    /** Typed KMIP Export result and an owned copy of its complete ordered response TTLV. */
    public static final class ExportResponse implements AutoCloseable {
        private final OptionalLong objectTypeRaw;
        private final Optional<UniqueIdentifier> uniqueIdentifier;
        private final @Nullable TtlvStructure attributes;
        private final @Nullable TtlvStructure anyObject;
        private final TtlvStructure responseTtlv;

        private ExportResponse(OptionalLong objectTypeRaw,
                Optional<UniqueIdentifier> uniqueIdentifier,
                @Nullable TtlvStructure attributes,
                @Nullable TtlvStructure anyObject,
                TtlvStructure responseTtlv) {
            this.objectTypeRaw = objectTypeRaw;
            this.uniqueIdentifier = uniqueIdentifier;
            this.attributes = attributes;
            this.anyObject = anyObject;
            this.responseTtlv = responseTtlv;
        }

        /** Returns the raw unsigned Object Type only when the server returned Success. */
        public OptionalLong objectTypeRaw() { return objectTypeRaw; }
        /** Returns the exact Unique Identifier wire value only on Success. */
        public Optional<UniqueIdentifier> uniqueIdentifier() { return uniqueIdentifier; }
        /** Returns the required Attributes on Success, or empty for a KMIP Failure. */
        public Optional<TtlvStructure> attributes() { return Optional.ofNullable(attributes); }
        /** Returns the original Any Object item, including its outer tag and ordered contents. */
        public Optional<TtlvStructure> anyObject() { return Optional.ofNullable(anyObject); }
        /** Returns the complete ordered response TTLV, including KMIP Failure responses. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override
        public void close() {
            if (attributes != null) attributes.close();
            if (anyObject != null) anyObject.close();
            responseTtlv.close();
        }

        @Override
        public String toString() {
            return "ExportResponse[objectTypeRaw=" + objectTypeRaw
                    + ", uniqueIdentifier=" + (uniqueIdentifier.isPresent() ? "redacted" : "absent")
                    + ", attributes=" + (attributes == null ? "absent" : "present")
                    + ", anyObject=" + (anyObject == null ? "absent" : "present")
                    + ", responseTtlv=redacted]";
        }
    }

    /** Successful Certify response with its owned complete generic TTLV. */
    public static final class CertifyResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private CertifyResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the complete ordered response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "CertifyResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful Re-certify response with its independently owned complete generic TTLV. */
    public static final class RecertifyResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private RecertifyResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the complete ordered response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "RecertifyResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful Re-key response with its independently owned complete generic TTLV. */
    public static final class RekeyResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private RekeyResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the complete ordered response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "RekeyResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful Re-key Key Pair result with both replacement identifiers and owned TTLV. */
    public static final class RekeyKeyPairResponse implements AutoCloseable {
        private final UniqueIdentifier privateKeyUniqueIdentifier;
        private final UniqueIdentifier publicKeyUniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private RekeyKeyPairResponse(UniqueIdentifier privateId, UniqueIdentifier publicId,
                TtlvStructure responseTtlv) {
            this.privateKeyUniqueIdentifier = privateId;
            this.publicKeyUniqueIdentifier = publicId;
            this.responseTtlv = responseTtlv;
        }
        public UniqueIdentifier privateKeyUniqueIdentifier() { return privateKeyUniqueIdentifier; }
        public UniqueIdentifier publicKeyUniqueIdentifier() { return publicKeyUniqueIdentifier; }
        public TtlvStructure responseTtlv() { return responseTtlv; }
        @Override public void close() { responseTtlv.close(); }
        @Override public String toString() { return "RekeyKeyPairResponse[identifiers=redacted]"; }
    }

    /** Successful Re-Provision result with its optional identifier and owned complete response TTLV. */
    public static final class ReProvisionResponse implements AutoCloseable {
        private final Optional<UniqueIdentifier> uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private ReProvisionResponse(Optional<UniqueIdentifier> uniqueIdentifier,
                TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        /** Returns the optional identifier reported by the server. */
        public Optional<UniqueIdentifier> uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the complete response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() {
            return "ReProvisionResponse[uniqueIdentifier="
                    + (uniqueIdentifier.isPresent() ? "redacted" : "absent")
                    + ", responseTtlv=redacted]";
        }
    }

    /** Successful §6.1.1 response with its required returned identifier. */
    public static final class ActivateResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private ActivateResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "ActivateResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful §6.1.4 response with its required returned identifier. */
    public static final class ArchiveResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private ArchiveResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "ArchiveResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful §6.1.15 response with its required returned identifier. */
    public static final class DestroyResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private DestroyResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "DestroyResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful §6.1.42 response with its required returned identifier. */
    public static final class RecoverResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private RecoverResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "RecoverResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful Create Group response identifier. */
    public static final class CreateGroupResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private CreateGroupResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier is required");
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() { return "CreateGroupResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful Create User response identifier. */
    public static final class CreateUserResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private CreateUserResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier is required");
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() { return "CreateUserResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful Create Credential response identifier. */
    public static final class CreateCredentialResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private CreateCredentialResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier is required");
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() { return "CreateCredentialResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful Deactivate response identifier. */
    public static final class DeactivateResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private DeactivateResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier is required");
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() { return "DeactivateResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful Encapsulate response fields. */
    public static final class EncapsulateResponse {
        private final UniqueIdentifier uniqueIdentifier;
        private final @Nullable byte[] data;

        private EncapsulateResponse(UniqueIdentifier uniqueIdentifier, @Nullable byte[] data) {
            this.uniqueIdentifier = Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier is required");
            this.data = copyBytes(data);
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        public Optional<byte[]> data() { return copiedBytes(data); }

        @Override public String toString() {
            return "EncapsulateResponse[uniqueIdentifier=redacted, data=" + (data == null ? "absent" : "redacted") + "]";
        }
    }

    /** Successful Decapsulate response identifier. */
    public static final class DecapsulateResponse {
        private final UniqueIdentifier uniqueIdentifier;

        private DecapsulateResponse(UniqueIdentifier uniqueIdentifier) {
            this.uniqueIdentifier = Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier is required");
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() { return "DecapsulateResponse[uniqueIdentifier=redacted]"; }
    }

    /** Successful §6.1.43 response with its required returned identifier and complete TTLV. */
    public static final class RegisterResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private RegisterResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        public TtlvStructure responseTtlv() { return responseTtlv; }
        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() {
            return "RegisterResponse[uniqueIdentifier=redacted, responseTtlv=preserved]";
        }
    }

    /** Successful §6.1.44 response with its required returned identifier and complete TTLV. */
    public static final class RevokeResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private RevokeResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        public TtlvStructure responseTtlv() { return responseTtlv; }
        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() {
            return "RevokeResponse[uniqueIdentifier=redacted, responseTtlv=preserved]";
        }
    }

    /** Optional RNG Retrieve bytes held in a wipeable Java-owned array and full response TTLV. */
    public static final class RngRetrieveResponse implements AutoCloseable {
        private @Nullable byte[] data;
        private @Nullable TtlvStructure responseTtlv;
        private boolean closed;

        private RngRetrieveResponse(@Nullable byte[] data, TtlvStructure responseTtlv) {
            this.data = data == null ? null : data.clone();
            this.responseTtlv = responseTtlv;
        }

        /** Returns a caller-owned copy; Java cannot guarantee zeroization of external copies. */
        public synchronized Optional<byte[]> data() {
            ensureOpen();
            return data == null ? Optional.empty() : Optional.of(data.clone());
        }

        /** Returns the complete ordered response structure owned by this result. */
        public synchronized Optional<TtlvStructure> responseTtlv() {
            ensureOpen();
            return Optional.of(responseTtlv);
        }

        @Override public synchronized void close() {
            if (data != null) Arrays.fill(data, (byte) 0);
            data = null;
            if (responseTtlv != null) responseTtlv.close();
            responseTtlv = null;
            closed = true;
        }

        private void ensureOpen() {
            if (closed || responseTtlv == null) {
                throw new IllegalStateException("RNG Retrieve response is closed");
            }
        }

        @Override public String toString() {
            return "RngRetrieveResponse[data=redacted, responseTtlv=preserved]";
        }
    }

    /** Optional RNG Seed Data Length and complete response TTLV. */
    public static final class RngSeedResponse implements AutoCloseable {
        private final OptionalInt dataLength;
        private @Nullable TtlvStructure responseTtlv;

        private RngSeedResponse(@Nullable Integer dataLength, TtlvStructure responseTtlv) {
            this.dataLength = dataLength == null ? OptionalInt.empty() : OptionalInt.of(dataLength);
            this.responseTtlv = responseTtlv;
        }

        /** Returns the server-reported Data Length, including an explicit zero. */
        public OptionalInt dataLength() { return dataLength; }

        /** Returns the complete ordered response structure owned by this result. */
        public synchronized Optional<TtlvStructure> responseTtlv() {
            ensureOpen();
            return Optional.of(responseTtlv);
        }

        @Override public synchronized void close() {
            if (responseTtlv != null) responseTtlv.close();
            responseTtlv = null;
        }

        private void ensureOpen() {
            if (responseTtlv == null) {
                throw new IllegalStateException("RNG Seed response is closed");
            }
        }

        @Override public String toString() {
            return "RngSeedResponse[dataLength=" + dataLength + ", responseTtlv=preserved]";
        }
    }

    /** Typed Check fields with the caller-owned complete ordered response TTLV. */
    public static final class CheckResponse implements AutoCloseable {
        private final Optional<UniqueIdentifier> uniqueIdentifier;
        private final OptionalLong usageLimitsCount;
        private final OptionalLong cryptographicUsageMask;
        private final OptionalLong leaseTime;
        private final TtlvStructure responseTtlv;

        private CheckResponse(Optional<UniqueIdentifier> uniqueIdentifier,
                OptionalLong usageLimitsCount, OptionalLong cryptographicUsageMask,
                OptionalLong leaseTime, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.usageLimitsCount = usageLimitsCount;
            this.cryptographicUsageMask = cryptographicUsageMask;
            this.leaseTime = leaseTime;
            this.responseTtlv = responseTtlv;
        }

        public Optional<UniqueIdentifier> uniqueIdentifier() { return uniqueIdentifier; }
        public OptionalLong usageLimitsCount() { return usageLimitsCount; }
        public OptionalLong cryptographicUsageMask() { return cryptographicUsageMask; }
        public OptionalLong leaseTime() { return leaseTime; }

        /** Returns the complete ordered response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "CheckResponse[fields=redacted]"; }
    }

    /** Delegated Login Ticket fields and the independently owned generic Ticket TTLV copy. */
    public static final class DelegatedLoginResponse implements AutoCloseable {
        private final OptionalLong ticketTypeRaw;
        private @Nullable byte[] ticketValue;
        private @Nullable TtlvStructure ticketTtlv;

        private DelegatedLoginResponse(OptionalLong ticketTypeRaw,
                @Nullable byte[] ticketValue, @Nullable TtlvStructure ticketTtlv) {
            this.ticketTypeRaw = ticketTypeRaw;
            this.ticketValue = copyBytes(ticketValue);
            this.ticketTtlv = ticketTtlv;
        }

        /** Returns the raw unsigned Ticket Type, preserving unknown values. */
        public OptionalLong ticketTypeRaw() { return ticketTypeRaw; }

        /** Returns a caller-owned Ticket Value copy; callers must protect and clear it. */
        public Optional<byte[]> ticketValue() { return copiedBytes(ticketValue); }

        /** Returns the complete ordered Ticket structure, including unknown children. */
        public Optional<TtlvStructure> ticketTtlv() { return Optional.ofNullable(ticketTtlv); }

        @Override public void close() {
            if (ticketValue != null) Arrays.fill(ticketValue, (byte) 0);
            ticketValue = null;
            if (ticketTtlv != null) ticketTtlv.close();
            ticketTtlv = null;
        }

        @Override public String toString() {
            return "DelegatedLoginResponse[ticketTypeRaw=" + ticketTypeRaw
                    + ", ticketValue=redacted, ticketTtlv=preserved]";
        }
    }

    /** Login Ticket fields and the independently owned generic Ticket TTLV copy. */
    public static final class LoginResponse implements AutoCloseable {
        private final OptionalLong ticketTypeRaw;
        private @Nullable byte[] ticketValue;
        private @Nullable TtlvStructure ticketTtlv;

        private LoginResponse(OptionalLong ticketTypeRaw,
                @Nullable byte[] ticketValue, @Nullable TtlvStructure ticketTtlv) {
            this.ticketTypeRaw = ticketTypeRaw;
            this.ticketValue = copyBytes(ticketValue);
            this.ticketTtlv = ticketTtlv;
        }

        /** Returns the raw unsigned Ticket Type, preserving unknown values. */
        public OptionalLong ticketTypeRaw() { return ticketTypeRaw; }

        /** Returns a caller-owned Ticket Value copy; callers must protect and clear it. */
        public Optional<byte[]> ticketValue() { return copiedBytes(ticketValue); }

        /** Returns the complete ordered Ticket structure, including unknown children. */
        public Optional<TtlvStructure> ticketTtlv() { return Optional.ofNullable(ticketTtlv); }

        @Override public void close() {
            if (ticketValue != null) Arrays.fill(ticketValue, (byte) 0);
            ticketValue = null;
            if (ticketTtlv != null) ticketTtlv.close();
            ticketTtlv = null;
        }

        @Override public String toString() {
            return "LoginResponse[ticketTypeRaw=" + ticketTypeRaw
                    + ", ticketValue=redacted, ticketTtlv=preserved]";
        }
    }

    /** Successful Get Usage Allocation response with its owned complete generic TTLV. */
    public static final class GetUsageAllocationResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private GetUsageAllocationResponse(
                UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the complete ordered response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() {
            return "GetUsageAllocationResponse[uniqueIdentifier=redacted]";
        }
    }

    /**
     * Successful Get Attributes response. The ordered generic Attributes structure may be absent
     * when none of the requested attributes exists; a present empty structure remains distinct.
     */
    public static final class GetAttributesResponse implements AutoCloseable {
        private final String uniqueIdentifier;
        private final @Nullable TtlvStructure attributes;

        private GetAttributesResponse(
                String uniqueIdentifier, @Nullable TtlvStructure attributes) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.attributes = attributes;
        }

        /** Returns the resolved Text String Unique Identifier. */
        public String uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the ordered Attributes structure when the response includes that field. */
        public Optional<TtlvStructure> attributes() { return Optional.ofNullable(attributes); }

        @Override public void close() { if (attributes != null) attributes.close(); }

        @Override public String toString() {
            return "GetAttributesResponse[uniqueIdentifier=redacted, attributes=redacted]";
        }
    }

    /** Successful Obtain Lease response with exact Table 269 values and its ordered TTLV copy. */
    public static final class ObtainLeaseResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final long leaseTime;
        private final long lastChangeDate;
        private final TtlvStructure responseTtlv;

        private ObtainLeaseResponse(UniqueIdentifier uniqueIdentifier, long leaseTime,
                long lastChangeDate, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.leaseTime = leaseTime;
            this.lastChangeDate = lastChangeDate;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        /** Returns the exact unsigned Lease Time Interval, including zero. */
        public long leaseTime() { return leaseTime; }
        /** Returns Last Change Date as signed KMIP Date-Time seconds since the epoch. */
        public long lastChangeDate() { return lastChangeDate; }
        /** Returns the complete ordered response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }
        @Override public void close() { responseTtlv.close(); }
        @Override public String toString() {
            return "ObtainLeaseResponse[uniqueIdentifier=redacted, leaseTime=" + leaseTime
                    + ", lastChangeDate=" + lastChangeDate + ", responseTtlv=preserved]";
        }
    }

    /** Successful Import response with its independently owned complete generic TTLV. */
    public static final class ImportResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private ImportResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the full ordered response structure, including unknown fields. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() {
            return "ImportResponse[uniqueIdentifier=redacted, responseTtlv=preserved]";
        }
    }

    /** Successful Join Split Key response with its complete ordered generic TTLV copy. */
    public static final class JoinSplitKeyResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private JoinSplitKeyResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        /** Returns the full ordered response structure, including unknown fields. */
        public TtlvStructure responseTtlv() { return responseTtlv; }
        @Override public void close() { responseTtlv.close(); }
        @Override public String toString() {
            return "JoinSplitKeyResponse[uniqueIdentifier=redacted, responseTtlv=preserved]";
        }
    }

    /** Successful Get Constraints response with its complete ordered generic TTLV copy. */
    public static final class GetConstraintsResponse implements AutoCloseable {
        private final TtlvStructure responseTtlv;

        private GetConstraintsResponse(TtlvStructure responseTtlv) {
            this.responseTtlv = responseTtlv;
        }

        /** Returns the full ordered response, including the required Constraints structure. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "GetConstraintsResponse[fields=redacted]"; }
    }

    /** Successful Set Constraints response with its complete ordered generic TTLV copy. */
    public static final class SetConstraintsResponse implements AutoCloseable {
        private final TtlvStructure responseTtlv;

        private SetConstraintsResponse(TtlvStructure responseTtlv) {
            this.responseTtlv = responseTtlv;
        }

        /** Returns the complete response, whose operation payload is empty on Success. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "SetConstraintsResponse[fields=redacted]"; }
    }

    /** Successful Set Defaults response with its caller-owned complete generic TTLV copy. */
    public static final class SetDefaultsResponse implements AutoCloseable {
        private final TtlvStructure responseTtlv;

        private SetDefaultsResponse(TtlvStructure responseTtlv) {
            this.responseTtlv = responseTtlv;
        }

        /** Returns the full ordered response; the successful operation payload is empty. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "SetDefaultsResponse[fields=redacted]"; }
    }

    /** Successful Get Attribute List payload with an independently owned generic TTLV copy. */
    public static final class GetAttributeListResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final List<AttributeReference> attributeReferences;
        private final TtlvStructure responsePayloadTtlv;

        private GetAttributeListResponse(
                UniqueIdentifier uniqueIdentifier,
                List<AttributeReference> attributeReferences,
                TtlvStructure responsePayloadTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.attributeReferences = List.copyOf(attributeReferences);
            this.responsePayloadTtlv = responsePayloadTtlv;
        }

        /** Returns the exact typed Unique Identifier from the successful response. */
        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns copied Attribute References in wire order, retaining duplicates. */
        public List<AttributeReference> attributeReferences() { return attributeReferences; }

        /** Returns Unique Identifier followed by ordered Attribute References. */
        public TtlvStructure responsePayloadTtlv() { return responsePayloadTtlv; }

        @Override public void close() { responsePayloadTtlv.close(); }

        @Override public String toString() {
            return "GetAttributeListResponse[responsePayloadTtlv=redacted]";
        }
    }

    /** Successful Add Attribute response with its required Text String identifier. */
    public static final class AddAttributeResponse {
        private final String uniqueIdentifier;

        private AddAttributeResponse(String uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        /** Returns the copied Text String Unique Identifier. */
        public String uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "AddAttributeResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful Adjust Attribute response with its required Text String Unique Identifier. */
    public static final class AdjustAttributeResponse {
        private final String uniqueIdentifier;

        private AdjustAttributeResponse(String uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        /** Returns the copied Text String Unique Identifier. */
        public String uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "AdjustAttributeResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful Delete Attribute response with its required Text String identifier. */
    public static final class DeleteAttributeResponse {
        private final String uniqueIdentifier;

        private DeleteAttributeResponse(String uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        /** Returns the copied Text String Unique Identifier. */
        public String uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "DeleteAttributeResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful Modify Attribute response with its required copied Text String identifier. */
    public static final class ModifyAttributeResponse {
        private final String uniqueIdentifier;

        private ModifyAttributeResponse(String uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        /** Returns the copied Text String Unique Identifier. */
        public String uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "ModifyAttributeResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful Set Attribute response with its required copied Text String identifier. */
    public static final class SetAttributeResponse {
        private final String uniqueIdentifier;

        private SetAttributeResponse(String uniqueIdentifier) {
            this.uniqueIdentifier = uniqueIdentifier;
        }

        /** Returns the copied Text String Unique Identifier. */
        public String uniqueIdentifier() { return uniqueIdentifier; }

        @Override public String toString() {
            return "SetAttributeResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful §6.1.57 Validate response with its open indicator and complete ordered TTLV. */
    public static final class ValidateResponse implements AutoCloseable {
        private final long validityIndicatorRaw;
        private final TtlvStructure responseTtlv;

        private ValidateResponse(long validityIndicatorRaw, TtlvStructure responseTtlv) {
            this.validityIndicatorRaw = validityIndicatorRaw;
            this.responseTtlv = responseTtlv;
        }

        /** Returns the raw unsigned Validity Indicator, preserving unknown server values. */
        public long validityIndicatorRaw() { return validityIndicatorRaw; }

        /** Returns the complete ordered response owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() {
            return "ValidateResponse[validityIndicatorRaw=" + validityIndicatorRaw
                    + ", responseTtlv=redacted]";
        }
    }

    /** Interop response with its complete ordered generic TTLV for every valid result status. */
    public static final class InteropResponse implements AutoCloseable {
        private final TtlvStructure responseTtlv;

        private InteropResponse(TtlvStructure responseTtlv) {
            this.responseTtlv = responseTtlv;
        }

        /** Returns the full ordered response structure, including unknown fields. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "InteropResponse[responseTtlv=redacted]"; }
    }

    /** PKCS#11 response with independent TTLV field copies and exact correlation bytes. */
    public static final class Pkcs11Response implements AutoCloseable {
        private final TtlvStructure responseTtlv;
        private final @Nullable TtlvStructure interfaceTtlv;
        private final @Nullable TtlvStructure functionTtlv;
        private final @Nullable byte[] correlationValue;
        private final @Nullable TtlvStructure outputParametersTtlv;
        private final @Nullable TtlvStructure returnCodeTtlv;

        private Pkcs11Response(TtlvStructure responseTtlv,
                @Nullable TtlvStructure interfaceTtlv,
                @Nullable TtlvStructure functionTtlv,
                @Nullable byte[] correlationValue,
                @Nullable TtlvStructure outputParametersTtlv,
                @Nullable TtlvStructure returnCodeTtlv) {
            this.responseTtlv = responseTtlv;
            this.interfaceTtlv = interfaceTtlv;
            this.functionTtlv = functionTtlv;
            this.correlationValue = copyBytes(correlationValue);
            this.outputParametersTtlv = outputParametersTtlv;
            this.returnCodeTtlv = returnCodeTtlv;
        }

        /** Returns the full ordered response structure, including unknown fields. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        /** Returns the optional complete Interface Structure copy. */
        public Optional<TtlvStructure> interfaceTtlv() { return Optional.ofNullable(interfaceTtlv); }

        /** Returns the optional complete Function Structure copy. */
        public Optional<TtlvStructure> functionTtlv() { return Optional.ofNullable(functionTtlv); }

        /** Returns exact Correlation Value bytes, distinguishing absence from present-empty. */
        public Optional<byte[]> correlationValue() { return copiedBytes(correlationValue); }

        /** Returns the optional complete Output Parameters Structure copy. */
        public Optional<TtlvStructure> outputParametersTtlv() {
            return Optional.ofNullable(outputParametersTtlv);
        }

        /** Returns the optional complete Return Code Structure copy. */
        public Optional<TtlvStructure> returnCodeTtlv() { return Optional.ofNullable(returnCodeTtlv); }

        /** Returns the opaque PKCS#11 Output Parameters bytes without requiring TTLV traversal. */
        public Optional<byte[]> outputParametersBytes() {
            if (outputParametersTtlv == null) {
                return Optional.empty();
            }
            try (TtlvStructureView view = outputParametersTtlv.view()) {
                if (view.itemCount() != 1) {
                    return Optional.empty();
                }
                try (TtlvItemView item = view.itemAt(0);
                        TtlvValueView val = item.value()) {
                    return val.itemType() == TtlvItemType.ByteString
                            ? Optional.of(val.bytes())
                            : Optional.empty();
                }
            }
        }

        /** Returns the standard PKCS#11 Function Enumeration code, if present. */
        public Optional<Long> functionCode() {
            if (functionTtlv == null) {
                return Optional.empty();
            }
            try (TtlvStructureView view = functionTtlv.view()) {
                if (view.itemCount() != 1) {
                    return Optional.empty();
                }
                try (TtlvItemView item = view.itemAt(0);
                        TtlvValueView val = item.value()) {
                    return val.itemType() == TtlvItemType.Enumeration
                            ? Optional.of(val.enumeration())
                            : Optional.empty();
                }
            }
        }

        /** Returns the vendor PKCS#11 Function Integer value, if present. */
        public Optional<Integer> vendorFunction() {
            if (functionTtlv == null) {
                return Optional.empty();
            }
            try (TtlvStructureView view = functionTtlv.view()) {
                if (view.itemCount() != 1) {
                    return Optional.empty();
                }
                try (TtlvItemView item = view.itemAt(0);
                        TtlvValueView val = item.value()) {
                    return val.itemType() == TtlvItemType.Integer
                            ? Optional.of(val.integer())
                            : Optional.empty();
                }
            }
        }

        /** Returns the PKCS#11 Return Code Enumeration value, if present. */
        public Optional<Long> returnCode() {
            if (returnCodeTtlv == null) {
                return Optional.empty();
            }
            try (TtlvStructureView view = returnCodeTtlv.view()) {
                if (view.itemCount() != 1) {
                    return Optional.empty();
                }
                try (TtlvItemView item = view.itemAt(0);
                        TtlvValueView val = item.value()) {
                    return val.itemType() == TtlvItemType.Enumeration
                            ? Optional.of(val.enumeration())
                            : Optional.empty();
                }
            }
        }

        /** Returns the PKCS#11 Interface UTF-8 name, if present. */
        public Optional<String> interfaceName() {
            if (interfaceTtlv == null) {
                return Optional.empty();
            }
            try (TtlvStructureView view = interfaceTtlv.view()) {
                if (view.itemCount() != 1) {
                    return Optional.empty();
                }
                try (TtlvItemView item = view.itemAt(0);
                        TtlvValueView val = item.value()) {
                    return val.itemType() == TtlvItemType.TextString
                            ? Optional.of(new String(val.bytes(), StandardCharsets.UTF_8))
                            : Optional.empty();
                }
            }
        }

        @Override public void close() {
            if (interfaceTtlv != null) interfaceTtlv.close();
            if (functionTtlv != null) functionTtlv.close();
            if (outputParametersTtlv != null) outputParametersTtlv.close();
            if (returnCodeTtlv != null) returnCodeTtlv.close();
            responseTtlv.close();
            wipe(correlationValue);
        }

        @Override public String toString() { return "Pkcs11Response[fields=redacted]"; }
    }

    /** Log response with its complete ordered generic TTLV for every valid result status. */
    public static final class LogResponse implements AutoCloseable {
        private final TtlvStructure responseTtlv;

        private LogResponse(TtlvStructure responseTtlv) {
            this.responseTtlv = responseTtlv;
        }

        /** Returns the full ordered response structure, including unknown fields. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() { return "LogResponse[responseTtlv=redacted]"; }
    }

    /** Successful Derive Key response with its owned complete generic TTLV. */
    public static final class DeriveKeyResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private final TtlvStructure responseTtlv;

        private DeriveKeyResponse(UniqueIdentifier uniqueIdentifier, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }

        /** Returns the complete ordered response structure owned by this result. */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public void close() { responseTtlv.close(); }

        @Override public String toString() {
            return "DeriveKeyResponse[uniqueIdentifier=redacted]";
        }
    }

    /** Successful Create Key Pair response with separate identifiers. */
    public static final class CreateKeyPairResponse {
        private final UniqueIdentifier privateKeyUniqueIdentifier;
        private final UniqueIdentifier publicKeyUniqueIdentifier;

        private CreateKeyPairResponse(UniqueIdentifier privateIdentifier, UniqueIdentifier publicIdentifier) {
            privateKeyUniqueIdentifier = privateIdentifier;
            publicKeyUniqueIdentifier = publicIdentifier;
        }

        public UniqueIdentifier privateKeyUniqueIdentifier() { return privateKeyUniqueIdentifier; }
        public UniqueIdentifier publicKeyUniqueIdentifier() { return publicKeyUniqueIdentifier; }

        @Override public String toString() { return "CreateKeyPairResponse[identifiers=redacted]"; }
    }

    /**
     * Successful Encrypt response fields copied from native borrowed spans.
     * Callers must close this value when finished; returned byte arrays are independent copies.
     */
    public static final class EncryptResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private @Nullable byte[] data;
        private @Nullable byte[] ivCounterNonce;
        private @Nullable byte[] correlationValue;
        private @Nullable byte[] authenticatedEncryptionTag;
        private boolean closed;

        private EncryptResponse(UniqueIdentifier uniqueIdentifier, @Nullable byte[] data,
                @Nullable byte[] ivCounterNonce, @Nullable byte[] correlationValue,
                @Nullable byte[] authenticatedEncryptionTag) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.data = copyBytes(data);
            this.ivCounterNonce = copyBytes(ivCounterNonce);
            this.correlationValue = copyBytes(correlationValue);
            this.authenticatedEncryptionTag = copyBytes(authenticatedEncryptionTag);
        }

        public synchronized UniqueIdentifier uniqueIdentifier() {
            ensureOpen();
            return uniqueIdentifier;
        }

        public synchronized Optional<byte[]> data() { ensureOpen(); return copiedBytes(data); }
        public synchronized Optional<byte[]> ivCounterNonce() {
            ensureOpen();
            return copiedBytes(ivCounterNonce);
        }
        public synchronized Optional<byte[]> correlationValue() {
            ensureOpen();
            return copiedBytes(correlationValue);
        }
        public synchronized Optional<byte[]> authenticatedEncryptionTag() {
            ensureOpen();
            return copiedBytes(authenticatedEncryptionTag);
        }

        @Override
        public synchronized void close() {
            if (closed) return;
            wipe(data);
            wipe(ivCounterNonce);
            wipe(correlationValue);
            wipe(authenticatedEncryptionTag);
            closed = true;
        }

        private void ensureOpen() {
            if (closed) throw new IllegalStateException("Encrypt response is closed");
        }

        @Override public String toString() { return "EncryptResponse[fields=redacted]"; }
    }

    /**
     * Successful Decrypt response fields copied from native borrowed spans.
     * Callers must close this value when finished; returned byte arrays are independent copies.
     */
    public static final class DecryptResponse implements AutoCloseable {
        private final UniqueIdentifier uniqueIdentifier;
        private @Nullable byte[] data;
        private @Nullable byte[] correlationValue;
        private boolean closed;

        private DecryptResponse(UniqueIdentifier uniqueIdentifier,
                @Nullable byte[] data, @Nullable byte[] correlationValue) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.data = copyBytes(data);
            this.correlationValue = copyBytes(correlationValue);
        }

        public synchronized UniqueIdentifier uniqueIdentifier() {
            ensureOpen();
            return uniqueIdentifier;
        }

        public synchronized Optional<byte[]> data() { ensureOpen(); return copiedBytes(data); }
        public synchronized Optional<byte[]> correlationValue() {
            ensureOpen();
            return copiedBytes(correlationValue);
        }

        @Override
        public synchronized void close() {
            if (closed) return;
            wipe(data);
            wipe(correlationValue);
            closed = true;
        }

        private void ensureOpen() {
            if (closed) throw new IllegalStateException("Decrypt response is closed");
        }

        @Override public String toString() { return "DecryptResponse[fields=redacted]"; }
    }

    /** Successful Hash response fields and its complete ordered TTLV copy. */
    public static final class HashResponse {
        private final @Nullable byte[] data;
        private final @Nullable byte[] correlationValue;
        private final TtlvStructure responseTtlv;

        private HashResponse(@Nullable byte[] data, @Nullable byte[] correlationValue,
                TtlvStructure responseTtlv) {
            this.data = copyBytes(data);
            this.correlationValue = copyBytes(correlationValue);
            this.responseTtlv = responseTtlv;
        }

        public Optional<byte[]> data() { return copiedBytes(data); }
        public Optional<byte[]> correlationValue() { return copiedBytes(correlationValue); }
        /** Returns the caller-owned structure for the complete ordered successful response.
         * Close the returned structure when finished; unknown fields and their order are preserved.
         */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public String toString() { return "HashResponse[fields=redacted]"; }
    }

    /** Successful MAC response fields and its complete ordered TTLV copy. */
    public static final class MacResponse {
        private final UniqueIdentifier uniqueIdentifier;
        private final @Nullable byte[] macData;
        private final @Nullable byte[] correlationValue;
        private final TtlvStructure responseTtlv;

        private MacResponse(UniqueIdentifier uniqueIdentifier,
                @Nullable byte[] macData, @Nullable byte[] correlationValue,
                TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.macData = copyBytes(macData);
            this.correlationValue = copyBytes(correlationValue);
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        public Optional<byte[]> macData() { return copiedBytes(macData); }
        public Optional<byte[]> correlationValue() { return copiedBytes(correlationValue); }
        /** Returns the caller-owned structure for the complete ordered successful response.
         * Close the returned structure when finished; unknown fields and their order are preserved.
         */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public String toString() { return "MacResponse[fields=redacted]"; }
    }

    /** Successful MAC Verify response fields, including an unknown raw Validity Indicator. */
    public static final class MacVerifyResponse {
        private final UniqueIdentifier uniqueIdentifier;
        private final OptionalLong validityIndicatorRaw;
        private final @Nullable byte[] correlationValue;
        private final TtlvStructure responseTtlv;

        private MacVerifyResponse(UniqueIdentifier uniqueIdentifier,
                OptionalLong validityIndicatorRaw, @Nullable byte[] correlationValue,
                TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.validityIndicatorRaw = validityIndicatorRaw;
            this.correlationValue = copyBytes(correlationValue);
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        public OptionalLong validityIndicatorRaw() { return validityIndicatorRaw; }
        public Optional<byte[]> correlationValue() { return copiedBytes(correlationValue); }
        /** Returns the caller-owned structure for the complete ordered successful response.
         * Close the returned structure when finished; unknown fields and their order are preserved.
         */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public String toString() { return "MacVerifyResponse[fields=redacted]"; }
    }

    /** Successful Sign response fields, copied from the native result. */
    public static final class SignResponse {
        private final UniqueIdentifier uniqueIdentifier;
        private final @Nullable byte[] signatureData;
        private final @Nullable byte[] correlationValue;
        private final TtlvStructure responseTtlv;

        private SignResponse(UniqueIdentifier uniqueIdentifier,
                @Nullable byte[] signatureData, @Nullable byte[] correlationValue,
                TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.signatureData = copyBytes(signatureData);
            this.correlationValue = copyBytes(correlationValue);
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        public Optional<byte[]> signatureData() { return copiedBytes(signatureData); }
        public Optional<byte[]> correlationValue() { return copiedBytes(correlationValue); }
        /** Returns the caller-owned structure for the complete ordered successful response.
         * Close the returned structure when finished; unknown fields and their order are preserved.
         */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public String toString() { return "SignResponse[fields=redacted]"; }
    }

    /** Successful Signature Verify response fields, including an unknown raw Validity Indicator. */
    public static final class SignatureVerifyResponse {
        private final UniqueIdentifier uniqueIdentifier;
        private final OptionalLong validityIndicatorRaw;
        private final @Nullable byte[] recoveredData;
        private final @Nullable byte[] correlationValue;
        private final TtlvStructure responseTtlv;

        private SignatureVerifyResponse(UniqueIdentifier uniqueIdentifier,
                OptionalLong validityIndicatorRaw, @Nullable byte[] recoveredData,
                @Nullable byte[] correlationValue, TtlvStructure responseTtlv) {
            this.uniqueIdentifier = uniqueIdentifier;
            this.validityIndicatorRaw = validityIndicatorRaw;
            this.recoveredData = copyBytes(recoveredData);
            this.correlationValue = copyBytes(correlationValue);
            this.responseTtlv = responseTtlv;
        }

        public UniqueIdentifier uniqueIdentifier() { return uniqueIdentifier; }
        public OptionalLong validityIndicatorRaw() { return validityIndicatorRaw; }
        public Optional<byte[]> recoveredData() { return copiedBytes(recoveredData); }
        public Optional<byte[]> correlationValue() { return copiedBytes(correlationValue); }
        /** Returns the caller-owned structure for the complete ordered successful response.
         * Close the returned structure when finished; unknown fields and their order are preserved.
         */
        public TtlvStructure responseTtlv() { return responseTtlv; }

        @Override public String toString() { return "SignatureVerifyResponse[fields=redacted]"; }
    }

    static Optional<EncryptResponse> parseEncryptResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 6, "native Encrypt response is invalid");
        long[] fields = requireLongArray(tuple[0], 9, "native Encrypt response is invalid");
        if (!responsePresent(fields)) {
            requireNoResponseFields(fields, tuple);
            return Optional.empty();
        }
        return Optional.of(new EncryptResponse(
                requiredResponseIdentifier(fields, 1, tuple[1]),
                responseBytes(fields[5], tuple[2]), responseBytes(fields[6], tuple[3]),
                responseBytes(fields[7], tuple[4]), responseBytes(fields[8], tuple[5])));
    }

    static Optional<DecryptResponse> parseDecryptResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 4, "native Decrypt response is invalid");
        long[] fields = requireLongArray(tuple[0], 7, "native Decrypt response is invalid");
        if (!responsePresent(fields)) {
            requireNoResponseFields(fields, tuple);
            return Optional.empty();
        }
        return Optional.of(new DecryptResponse(
                requiredResponseIdentifier(fields, 1, tuple[1]),
                responseBytes(fields[5], tuple[2]), responseBytes(fields[6], tuple[3])));
    }

    static Optional<HashResponse> parseHashResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Hash response is invalid");
        long[] fields = requireLongArray(tuple[0], 4, "native Hash response is invalid");
        try {
            if (!responsePresent(fields)) {
                requireNoResponseFields(fields, tuple);
                return Optional.empty();
            }
            byte[] data = responseBytes(fields[1], tuple[1]);
            byte[] correlation = responseBytes(fields[2], tuple[2]);
            return Optional.of(new HashResponse(data, correlation, takeResponseTtlv(fields)));
        } finally {
            releaseUnclaimedResponseTtlv(fields);
        }
    }

    static Optional<MacResponse> parseMacResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 4, "native MAC response is invalid");
        long[] fields = requireLongArray(tuple[0], 8, "native MAC response is invalid");
        try {
            if (!responsePresent(fields)) {
                requireNoResponseFields(fields, tuple);
                return Optional.empty();
            }
            UniqueIdentifier identifier = requiredResponseIdentifier(fields, 1, tuple[1]);
            byte[] macData = responseBytes(fields[5], tuple[2]);
            byte[] correlation = responseBytes(fields[6], tuple[3]);
            return Optional.of(new MacResponse(
                    identifier, macData, correlation, takeResponseTtlv(fields)));
        } finally {
            releaseUnclaimedResponseTtlv(fields);
        }
    }

    static Optional<MacVerifyResponse> parseMacVerifyResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native MAC Verify response is invalid");
        long[] fields = requireLongArray(tuple[0], 9, "native MAC Verify response is invalid");
        try {
            if (!responsePresent(fields)) {
                requireNoResponseFields(fields, tuple);
                return Optional.empty();
            }
            UniqueIdentifier identifier = requiredResponseIdentifier(fields, 1, tuple[1]);
            OptionalLong validity = optionalUnsigned(fields[5], fields[6]);
            byte[] correlation = responseBytes(fields[7], tuple[2]);
            return Optional.of(new MacVerifyResponse(
                    identifier, validity, correlation, takeResponseTtlv(fields)));
        } finally {
            releaseUnclaimedResponseTtlv(fields);
        }
    }

    static Optional<SignResponse> parseSignResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 4, "native Sign response is invalid");
        long[] fields = requireLongArray(tuple[0], 8, "native Sign response is invalid");
        try {
            if (!responsePresent(fields)) {
                requireNoResponseFields(fields, tuple);
                return Optional.empty();
            }
            UniqueIdentifier identifier = requiredResponseIdentifier(fields, 1, tuple[1]);
            byte[] signature = responseBytes(fields[5], tuple[2]);
            byte[] correlation = responseBytes(fields[6], tuple[3]);
            return Optional.of(new SignResponse(
                    identifier, signature, correlation, takeResponseTtlv(fields)));
        } finally {
            releaseUnclaimedResponseTtlv(fields);
        }
    }

    static Optional<SignatureVerifyResponse> parseSignatureVerifyResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 4, "native Signature Verify response is invalid");
        long[] fields = requireLongArray(tuple[0], 10, "native Signature Verify response is invalid");
        try {
            if (!responsePresent(fields)) {
                requireNoResponseFields(fields, tuple);
                return Optional.empty();
            }
            UniqueIdentifier identifier = requiredResponseIdentifier(fields, 1, tuple[1]);
            OptionalLong validity = optionalUnsigned(fields[5], fields[6]);
            byte[] recovered = responseBytes(fields[7], tuple[2]);
            byte[] correlation = responseBytes(fields[8], tuple[3]);
            return Optional.of(new SignatureVerifyResponse(
                    identifier, validity, recovered, correlation, takeResponseTtlv(fields)));
        } finally {
            releaseUnclaimedResponseTtlv(fields);
        }
    }

    private static TtlvStructure takeResponseTtlv(long[] fields) {
        int index = fields.length - 1;
        long handle = fields[index];
        if (handle == 0) {
            throw new InvalidInputException("native successful response omitted its TTLV structure");
        }
        TtlvStructure structure = TtlvStructure.fromNative(handle, null);
        fields[index] = 0;
        return structure;
    }

    private static void releaseUnclaimedResponseTtlv(long[] fields) {
        int index = fields.length - 1;
        long handle = fields[index];
        if (handle != 0) {
            fields[index] = 0;
            NativeExtensionRegistry.release(NativeExtensionRegistry.TTLV_STRUCTURE, handle);
        }
    }

    private static boolean responsePresent(long[] fields) {
        return responseFlag(fields[0]);
    }

    private static boolean responseFlag(long value) {
        if (value == 0) return false;
        if (value == 1) return true;
        throw new InvalidInputException("native response presence flag is invalid");
    }

    private static void requireNoResponseFields(long[] fields, Object[] tuple) {
        for (int index = 1; index < fields.length; index++) {
            if (fields[index] != 0) {
                throw new InvalidInputException("native absent response contains scalar field " + index);
            }
        }
        for (int index = 1; index < tuple.length; index++) {
            if (tuple[index] != null) {
                throw new InvalidInputException("native absent response contains object field " + index);
            }
        }
    }

    private static UniqueIdentifier requiredResponseIdentifier(
            long[] fields, int presenceIndex, Object value) {
        if (!responseFlag(fields[presenceIndex])) {
            if (fields[presenceIndex + 1] != 0 || fields[presenceIndex + 2] != 0
                    || fields[presenceIndex + 3] != 0 || value != null) {
                throw new InvalidInputException("native Unique Identifier presence is invalid");
            }
            throw new InvalidInputException("native successful response omitted its Unique Identifier");
        }
        long kind = fields[presenceIndex + 1];
        byte[] text = null;
        if (kind == 1) {
            text = requireBytes(value);
        } else if (value != null) {
            throw new InvalidInputException("native Unique Identifier text is invalid");
        }
        return UniqueIdentifier.fromNative(kind, text,
                fields[presenceIndex + 2], fields[presenceIndex + 3]);
    }

    private static OptionalLong optionalUnsigned(long present, long value) {
        if (!responseFlag(present)) {
            if (value != 0) {
                throw new InvalidInputException("native unsigned response value is invalid");
            }
            return OptionalLong.empty();
        }
        if (value < 0 || value > 0xffff_ffffL) {
            throw new InvalidInputException("native unsigned response value is invalid");
        }
        return OptionalLong.of(value);
    }

    private static OptionalLong optionalSigned(long present, long value) {
        if (!responseFlag(present)) {
            if (value != 0) {
                throw new InvalidInputException("native absent signed response value is invalid");
            }
            return OptionalLong.empty();
        }
        return OptionalLong.of(value);
    }

    private static OptionalLong optionalSignedInt(long present, long value) {
        OptionalLong result = optionalSigned(present, value);
        if (result.isPresent() && (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE)) {
            throw new InvalidInputException("native Check usage mask is invalid");
        }
        return result;
    }

    private static Optional<UniqueIdentifier> optionalResponseIdentifier(long[] fields, Object value) {
        if (!responseFlag(fields[1])) {
            if (value != null) {
                throw new InvalidInputException("native absent Check identifier is invalid");
            }
            return Optional.empty();
        }
        return Optional.of(identifierRecord(value));
    }

    private static @Nullable byte[] responseBytes(long present, Object value) {
        if (!responseFlag(present)) {
            if (value != null) {
                throw new InvalidInputException("native absent response bytes are invalid");
            }
            return null;
        }
        return requireBytes(value);
    }

    private static @Nullable byte[] copyBytes(@Nullable byte[] value) {
        return value == null ? null : value.clone();
    }

    private static Optional<byte[]> copiedBytes(@Nullable byte[] value) {
        return value == null ? Optional.empty() : Optional.of(value.clone());
    }

    private static void wipe(@Nullable byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }

    private static void cleanupResponseByteArrays(@Nullable Object[] values) {
        if (values == null) return;
        for (Object value : values) {
            if (value instanceof byte[] bytes) wipe(bytes);
        }
    }

    static ClientBatchItemMetadataV2 parseMetadataV2(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native batch result metadata v2 is invalid");
        if (!(tuple[0] instanceof long[] metadata)) {
            throw new InvalidInputException("native batch result metadata v2 is invalid");
        }
        byte[] message = tuple[1] == null ? null : requireBytes(tuple[1]);
        return new ClientBatchItemMetadataV2(metadata, message);
    }

    static Optional<CreateResponse> parseCreateResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Create response is invalid");
        long[] fields = requireLongArray(tuple[0], 5);
        if (fields[0] == 0) {
            return Optional.empty();
        }
        requirePresent(fields[0]);
        byte[] text = tuple[1] == null ? null : requireBytes(tuple[1]);
        return Optional.of(new CreateResponse(
                fields[1], identifier(fields[2], fields[3], fields[4], text)));
    }

    static Optional<CertifyResponse> parseCertifyResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Certify response is invalid");
        long[] fields = requireLongArray(tuple[0], 1, "native Certify response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Certify response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException("native absent Certify response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Certify response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new CertifyResponse(identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<RecertifyResponse> parseRecertifyResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Re-certify response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 1, "native Re-certify response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Re-certify response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException(
                        "native absent Re-certify response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Re-certify response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new RecertifyResponse(
                    identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<RekeyResponse> parseRekeyResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Re-key response is invalid");
        long[] fields = requireLongArray(tuple[0], 1, "native Re-key response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Re-key response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException("native absent Re-key response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Re-key response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new RekeyResponse(identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<RekeyKeyPairResponse> parseRekeyKeyPairResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 4, "native Re-key Key Pair response is invalid");
        long[] fields = requireLongArray(tuple[0], 1, "native Re-key Key Pair response is invalid");
        long[] ttlvHandle = requireLongArray(tuple[3], 1, "native Re-key Key Pair response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || tuple[2] != null || ttlvHandle[0] != 0) {
                if (ttlvHandle[0] > 0) TtlvStructure.fromNative(ttlvHandle[0], null).close();
                throw new InvalidInputException("native absent Re-key Key Pair response contains fields");
            }
            return Optional.empty();
        }
        if (ttlvHandle[0] <= 0) throw new InvalidInputException("native Re-key Key Pair response is invalid");
        TtlvStructure ttlv = TtlvStructure.fromNative(ttlvHandle[0], null);
        try {
            return Optional.of(new RekeyKeyPairResponse(identifierRecord(tuple[1]), identifierRecord(tuple[2]), ttlv));
        } catch (RuntimeException exception) {
            ttlv.close();
            throw exception;
        }
    }

    static Optional<ReProvisionResponse> parseReProvisionResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 4, "native Re-Provision response is invalid");
        long[] responseFields = requireLongArray(
                tuple[0], 1, "native Re-Provision response is invalid");
        long[] identifierFields = requireLongArray(
                tuple[1], 1, "native Re-Provision response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[3], 1, "native Re-Provision response is invalid");

        boolean present;
        boolean identifierPresent;
        try {
            present = responsePresent(responseFields);
            identifierPresent = responsePresent(identifierFields);
        } catch (RuntimeException exception) {
            closeReProvisionTtlv(responseTtlvHandle[0]);
            throw exception;
        }

        if (!present) {
            boolean hasUnexpectedFields = identifierPresent || tuple[2] != null
                    || responseTtlvHandle[0] != 0;
            closeReProvisionTtlv(responseTtlvHandle[0]);
            if (hasUnexpectedFields) {
                throw new InvalidInputException(
                        "native absent Re-Provision response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Re-Provision response is invalid");
        }

        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            Optional<UniqueIdentifier> identifier;
            if (identifierPresent) {
                identifier = Optional.of(identifierRecord(tuple[2]));
            } else {
                if (tuple[2] != null) {
                    throw new InvalidInputException(
                            "native absent Re-Provision identifier contains fields");
                }
                identifier = Optional.empty();
            }
            return Optional.of(new ReProvisionResponse(identifier, responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<CreateGroupResponse> parseCreateGroupResponse(Object[] values) {
        return parseLifecycleIdentifierResponse(values, "Create Group").map(CreateGroupResponse::new);
    }

    static Optional<CreateUserResponse> parseCreateUserResponse(Object[] values) {
        return parseLifecycleIdentifierResponse(values, "Create User").map(CreateUserResponse::new);
    }

    static Optional<CreateCredentialResponse> parseCreateCredentialResponse(Object[] values) {
        return parseLifecycleIdentifierResponse(values, "Create Credential").map(CreateCredentialResponse::new);
    }

    static Optional<Boolean> parseObliterateResponse(long[] values) {
        long[] fields = requireLongArray(values, 1, "native Obliterate response is invalid");
        return responsePresent(fields) ? Optional.of(Boolean.TRUE) : Optional.empty();
    }

    static Optional<DeactivateResponse> parseDeactivateResponse(Object[] values) {
        return parseLifecycleIdentifierResponse(values, "Deactivate").map(DeactivateResponse::new);
    }

    static Optional<EncapsulateResponse> parseEncapsulateResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Encapsulate response is invalid");
        long[] fields = requireLongArray(tuple[0], 2, "native Encapsulate response is invalid");
        if (!responsePresent(fields)) {
            return Optional.empty();
        }
        UniqueIdentifier id = identifierRecord(tuple[1]);
        byte[] data = tuple[2] != null ? (byte[]) tuple[2] : null;
        return Optional.of(new EncapsulateResponse(id, data));
    }

    static Optional<DecapsulateResponse> parseDecapsulateResponse(Object[] values) {
        return parseLifecycleIdentifierResponse(values, "Decapsulate").map(DecapsulateResponse::new);
    }

    static Optional<UniqueIdentifier> parseLifecycleIdentifierResponse(
            Object[] values, String operation) {
        Object[] tuple = requireTuple(values, 2, "native " + operation + " response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 1, "native " + operation + " response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null) {
                throw new InvalidInputException("native absent " + operation + " response contains an identifier");
            }
            return Optional.empty();
        }
        if (tuple[1] == null) {
            throw new InvalidInputException("native successful " + operation + " response omitted its identifier");
        }
        return Optional.of(identifierRecord(tuple[1]));
    }

    static Optional<RegisterResponse> parseRegisterResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Register response is invalid");
        long[] responseFields = requireLongArray(
                tuple[0], 1, "native Register response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Register response is invalid");
        boolean present;
        try {
            present = responsePresent(responseFields);
        } catch (RuntimeException exception) {
            closeReProvisionTtlv(responseTtlvHandle[0]);
            throw exception;
        }
        if (!present) {
            boolean hasUnexpectedFields = tuple[1] != null || responseTtlvHandle[0] != 0;
            closeReProvisionTtlv(responseTtlvHandle[0]);
            if (hasUnexpectedFields) {
                throw new InvalidInputException("native absent Register response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Register response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new RegisterResponse(identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<RevokeResponse> parseRevokeResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Revoke response is invalid");
        long[] responseFields = requireLongArray(
                tuple[0], 1, "native Revoke response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Revoke response is invalid");
        boolean present;
        try {
            present = responsePresent(responseFields);
        } catch (RuntimeException exception) {
            closeReProvisionTtlv(responseTtlvHandle[0]);
            throw exception;
        }
        if (!present) {
            boolean hasUnexpectedFields = tuple[1] != null || responseTtlvHandle[0] != 0;
            closeReProvisionTtlv(responseTtlvHandle[0]);
            if (hasUnexpectedFields) {
                throw new InvalidInputException("native absent Revoke response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Revoke response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new RevokeResponse(identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<RngRetrieveResponse> parseRngRetrieveResponse(Object[] values) {
        try {
            Object[] tuple = requireTuple(values, 3, "native RNG Retrieve response is invalid");
            long[] fields = requireLongArray(
                    tuple[0], 2, "native RNG Retrieve response is invalid");
            long[] responseTtlvHandle = requireLongArray(
                    tuple[2], 1, "native RNG Retrieve response is invalid");
            boolean present = responseFlag(fields[0]);
            boolean dataPresent = responseFlag(fields[1]);
            if (!present) {
                if (dataPresent || tuple[1] != null || responseTtlvHandle[0] != 0) {
                    throw new InvalidInputException(
                            "native absent RNG Retrieve response contains fields");
                }
                return Optional.empty();
            }
            if ((dataPresent && tuple[1] == null)
                    || (!dataPresent && tuple[1] != null)
                    || responseTtlvHandle[0] <= 0) {
                throw new InvalidInputException("native RNG Retrieve response is invalid");
            }
            byte[] data = dataPresent ? requireBytes(tuple[1]) : null;
            TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
            responseTtlvHandle[0] = 0;
            try {
                return Optional.of(new RngRetrieveResponse(data, responseTtlv));
            } catch (RuntimeException exception) { // COVERAGE-EXCLUDE: construction only stores validated non-null fields; allocation failure is an Error.
                responseTtlv.close(); // COVERAGE-EXCLUDE: only reachable if construction starts throwing RuntimeException after validation.
                throw exception; // COVERAGE-EXCLUDE: this defensive cleanup path has no deterministic failure injection point.
            }
        } finally {
            cleanupRngResponseValues(values);
        }
    }

    static Optional<RngSeedResponse> parseRngSeedResponse(Object[] values) {
        try {
            Object[] tuple = requireTuple(values, 2, "native RNG Seed response is invalid");
            long[] fields = requireLongArray(tuple[0], 3, "native RNG Seed response is invalid");
            long[] responseTtlvHandle = requireLongArray(
                    tuple[1], 1, "native RNG Seed response is invalid");
            boolean present = responseFlag(fields[0]);
            boolean dataLengthPresent = responseFlag(fields[1]);
            if (!present) {
                if (dataLengthPresent || fields[2] != 0 || responseTtlvHandle[0] != 0) {
                    throw new InvalidInputException("native absent RNG Seed response contains fields");
                }
                return Optional.empty();
            }
            if ((dataLengthPresent && (fields[2] < Integer.MIN_VALUE
                    || fields[2] > Integer.MAX_VALUE))
                    || (!dataLengthPresent && fields[2] != 0)
                    || responseTtlvHandle[0] <= 0) {
                throw new InvalidInputException("native RNG Seed response is invalid");
            }
            TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
            responseTtlvHandle[0] = 0;
            try {
                Integer dataLength = dataLengthPresent ? (int) fields[2] : null;
                return Optional.of(new RngSeedResponse(dataLength, responseTtlv));
            } catch (RuntimeException exception) { // COVERAGE-EXCLUDE: construction only stores validated non-null fields; allocation failure is an Error.
                responseTtlv.close(); // COVERAGE-EXCLUDE: only reachable if construction starts throwing RuntimeException after validation.
                throw exception; // COVERAGE-EXCLUDE: this defensive cleanup path has no deterministic failure injection point.
            }
        } finally {
            cleanupRngResponseValues(values);
        }
    }

    private static void cleanupRngResponseValues(@Nullable Object[] values) {
        if (values == null) return;
        if (values.length > 1 && values[1] instanceof byte[] data) {
            Arrays.fill(data, (byte) 0);
        }
        if (values.length > 2 && values[2] instanceof long[] ttlvHandle
                && ttlvHandle.length == 1 && ttlvHandle[0] > 0) {
            long rawHandle = ttlvHandle[0];
            ttlvHandle[0] = 0;
            NativeExtensionRegistry.release(NativeExtensionRegistry.TTLV_STRUCTURE, rawHandle);
        }
        if (values.length > 1 && values[1] instanceof long[] ttlvHandle
                && ttlvHandle.length == 1 && ttlvHandle[0] > 0) {
            long rawHandle = ttlvHandle[0];
            ttlvHandle[0] = 0;
            NativeExtensionRegistry.release(NativeExtensionRegistry.TTLV_STRUCTURE, rawHandle);
        }
    }

    private static void closeReProvisionTtlv(long handle) {
        if (handle > 0) TtlvStructure.fromNative(handle, null).close();
    }

    static Optional<CheckResponse> parseCheckResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Check response is invalid");
        long[] fields = requireLongArray(tuple[0], 8, "native Check response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Check response is invalid");
        if (!responsePresent(fields)) {
            boolean hasUnexpectedFields = tuple[1] != null || responseTtlvHandle[0] != 0;
            for (int index = 1; index < fields.length; index++) {
                if (fields[index] != 0) {
                    hasUnexpectedFields = true;
                }
            }
            if (responseTtlvHandle[0] > 0) {
                TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
            }
            if (hasUnexpectedFields) {
                throw new InvalidInputException("native absent Check response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Check response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            Optional<UniqueIdentifier> identifier = optionalResponseIdentifier(fields, tuple[1]);
            OptionalLong count = optionalSigned(fields[2], fields[3]);
            OptionalLong usageMask = optionalSignedInt(fields[4], fields[5]);
            OptionalLong lease = optionalUnsigned(fields[6], fields[7]);
            return Optional.of(new CheckResponse(identifier, count, usageMask, lease, responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<DelegatedLoginResponse> parseDelegatedLoginResponse(Object[] values) {
        return parseDelegatedLoginResponse(values, Optional::of);
    }

    static Optional<DelegatedLoginResponse> parseDelegatedLoginResponseAfterNativeReturn(
            Object[] values,
            Supplier<Function<Object[], Optional<DelegatedLoginResponse>>> parserFactory) {
        try {
            return parserFactory.get().apply(values);
        } finally {
            cleanupDelegatedLoginResponseValues(values);
        }
    }

    private static void cleanupDelegatedLoginResponseValues(Object[] values) {
        if (values == null) return;
        if (values.length > 1 && values[1] instanceof byte[] ticketValue) {
            Arrays.fill(ticketValue, (byte) 0);
        }
        if (values.length > 2 && values[2] instanceof long[] ticketHandle
                && ticketHandle.length == 1 && ticketHandle[0] > 0) {
            long rawHandle = ticketHandle[0];
            ticketHandle[0] = 0;
            NativeExtensionRegistry.release(NativeExtensionRegistry.TTLV_STRUCTURE, rawHandle);
        }
    }

    static Optional<DelegatedLoginResponse> parseDelegatedLoginResponse(
            Object[] values,
            Function<DelegatedLoginResponse, Optional<DelegatedLoginResponse>> resultTransfer) {
        Object[] tuple = values;
        long rawHandle = 0;
        TtlvStructure ownedTtlv = null;
        DelegatedLoginResponse response = null;
        byte[] ownedValue = null;
        boolean transferred = false;
        try {
            tuple = requireTuple(values, 3, "native Delegated Login response is invalid");
            if (tuple[2] instanceof long[] handleValues && handleValues.length == 1) {
                rawHandle = handleValues[0];
            }
            long[] fields = requireLongArray(
                    tuple[0], 3, "native Delegated Login response is invalid");
            long[] ticketTtlvHandle = requireLongArray(
                    tuple[2], 1, "native Delegated Login response is invalid");
            rawHandle = ticketTtlvHandle[0];
            boolean responsePresent = responseFlag(fields[0]);
            boolean ticketPresent = responseFlag(fields[1]);
            if (!ticketPresent) {
                if (fields[2] != 0 || tuple[1] != null || rawHandle != 0) {
                    throw new InvalidInputException(
                            "native absent Delegated Login Ticket contains fields");
                }
                if (!responsePresent) return Optional.empty();
                response = new DelegatedLoginResponse(OptionalLong.empty(), null, null);
                Optional<DelegatedLoginResponse> result = resultTransfer.apply(response);
                transferred = true;
                response = null;
                return result;
            }
            if (!responsePresent || fields[2] < 0 || fields[2] > 0xffff_ffffL
                    || rawHandle <= 0) {
                throw new InvalidInputException("native Delegated Login Ticket is invalid");
            }
            ownedValue = requireBytes(tuple[1]);
            ownedTtlv = TtlvStructure.fromNative(rawHandle, null);
            clearDelegatedLoginTtlvHandle(tuple, rawHandle);
            rawHandle = 0;
            response = new DelegatedLoginResponse(
                    OptionalLong.of(fields[2]), ownedValue, ownedTtlv);
            Arrays.fill(ownedValue, (byte) 0);
            ownedTtlv = null;
            Optional<DelegatedLoginResponse> result = resultTransfer.apply(response);
            transferred = true;
            response = null;
            return result;
        } finally {
            if (response != null) {
                response.close();
            }
            if (ownedValue != null) {
                Arrays.fill(ownedValue, (byte) 0);
            }
            if (!transferred && tuple != null && tuple.length > 1 && tuple[1] instanceof byte[] value
                    && value != ownedValue) {
                Arrays.fill(value, (byte) 0);
            }
            if (ownedTtlv != null) {
                ownedTtlv.close(); // COVERAGE-EXCLUDE: Only allocation failure before response construction leaves this wrapper owned here.
            } else if (rawHandle > 0) {
                clearDelegatedLoginTtlvHandle(tuple, rawHandle);
                NativeExtensionRegistry.release(NativeExtensionRegistry.TTLV_STRUCTURE, rawHandle);
            }
        }
    }

    static Optional<LoginResponse> parseLoginResponse(Object[] values) {
        return parseLoginResponse(values, Optional::of);
    }

    static Optional<LoginResponse> parseLoginResponseAfterNativeReturn(
            Object[] values,
            Supplier<Function<Object[], Optional<LoginResponse>>> parserFactory) {
        try {
            return parserFactory.get().apply(values);
        } finally {
            cleanupLoginResponseValues(values);
        }
    }

    private static void cleanupLoginResponseValues(Object[] values) {
        if (values == null) return;
        if (values.length > 1 && values[1] instanceof byte[] ticketValue) {
            Arrays.fill(ticketValue, (byte) 0);
        }
        if (values.length > 2 && values[2] instanceof long[] ticketHandle
                && ticketHandle.length == 1 && ticketHandle[0] > 0) {
            long rawHandle = ticketHandle[0];
            ticketHandle[0] = 0;
            NativeExtensionRegistry.release(NativeExtensionRegistry.TTLV_STRUCTURE, rawHandle);
        }
    }

    static Optional<LoginResponse> parseLoginResponse(
            Object[] values,
            Function<LoginResponse, Optional<LoginResponse>> resultTransfer) {
        Object[] tuple = values;
        long rawHandle = 0;
        TtlvStructure ownedTtlv = null;
        LoginResponse response = null;
        byte[] ownedValue = null;
        boolean transferred = false;
        try {
            tuple = requireTuple(values, 3, "native Login response is invalid");
            if (tuple[2] instanceof long[] handleValues && handleValues.length == 1) {
                rawHandle = handleValues[0];
            }
            long[] fields = requireLongArray(tuple[0], 3, "native Login response is invalid");
            long[] ticketTtlvHandle = requireLongArray(
                    tuple[2], 1, "native Login response is invalid");
            rawHandle = ticketTtlvHandle[0];
            boolean responsePresent = responseFlag(fields[0]);
            boolean ticketPresent = responseFlag(fields[1]);
            if (!ticketPresent) {
                if (fields[2] != 0 || tuple[1] != null || rawHandle != 0) {
                    throw new InvalidInputException("native absent Login Ticket contains fields");
                }
                if (!responsePresent) return Optional.empty();
                response = new LoginResponse(OptionalLong.empty(), null, null);
                Optional<LoginResponse> result = resultTransfer.apply(response);
                transferred = true;
                response = null;
                return result;
            }
            if (!responsePresent || fields[2] < 0 || fields[2] > 0xffff_ffffL
                    || rawHandle <= 0) {
                throw new InvalidInputException("native Login Ticket is invalid");
            }
            ownedValue = requireBytes(tuple[1]);
            ownedTtlv = TtlvStructure.fromNative(rawHandle, null);
            clearLoginTtlvHandle(tuple, rawHandle);
            rawHandle = 0;
            response = new LoginResponse(OptionalLong.of(fields[2]), ownedValue, ownedTtlv);
            Arrays.fill(ownedValue, (byte) 0);
            ownedTtlv = null;
            Optional<LoginResponse> result = resultTransfer.apply(response);
            transferred = true;
            response = null;
            return result;
        } finally {
            if (response != null) response.close();
            if (ownedValue != null) Arrays.fill(ownedValue, (byte) 0);
            if (!transferred && tuple != null && tuple.length > 1 && tuple[1] instanceof byte[] value
                    && value != ownedValue) {
                Arrays.fill(value, (byte) 0);
            }
            if (ownedTtlv != null) {
                ownedTtlv.close(); // COVERAGE-EXCLUDE: Only allocation failure before response construction leaves this wrapper owned here.
            } else if (rawHandle > 0) {
                clearLoginTtlvHandle(tuple, rawHandle);
                NativeExtensionRegistry.release(NativeExtensionRegistry.TTLV_STRUCTURE, rawHandle);
            }
        }
    }

    private static void clearLoginTtlvHandle(Object[] tuple, long rawHandle) {
        if (tuple != null && tuple.length > 2 && tuple[2] instanceof long[] handles
                && handles.length == 1 && handles[0] == rawHandle) {
            handles[0] = 0;
        }
    }

    private static void clearDelegatedLoginTtlvHandle(Object[] tuple, long rawHandle) {
        if (tuple != null && tuple.length > 2 && tuple[2] instanceof long[] handles
                && handles.length == 1 && handles[0] == rawHandle) {
            handles[0] = 0;
        }
    }

    static Optional<GetUsageAllocationResponse> parseGetUsageAllocationResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Get Usage Allocation response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 1, "native Get Usage Allocation response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Get Usage Allocation response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException("native absent response contains fields");
            }
            return Optional.empty();
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Get Usage Allocation response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new GetUsageAllocationResponse(
                    identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<GetAttributesResponse> parseGetAttributesResponse(Object[] values) {
        long ownedHandle = getAttributesResponseHandle(values);
        boolean transferred = false;
        try {
            Object[] tuple = requireTuple(values, 3,
                    "native Get Attributes response is invalid");
            long[] fields = requireLongArray(tuple[0], 1,
                    "native Get Attributes response is invalid");
            long[] handles = requireLongArray(tuple[2], 1,
                    "native Get Attributes response is invalid");
            if (!responsePresent(fields)) {
                if (tuple[1] != null || handles[0] != 0) {
                    throw new InvalidInputException(
                            "native absent Get Attributes response contains fields");
                }
                return Optional.empty();
            }
            if (!(tuple[1] instanceof String uniqueIdentifier) || handles[0] < 0) {
                throw new InvalidInputException("native Get Attributes response is incomplete");
            }
            if (handles[0] == 0) {
                return Optional.of(new GetAttributesResponse(uniqueIdentifier, null));
            }
            TtlvStructure attributes = TtlvStructure.fromNative(handles[0], null);
            ownedHandle = 0;
            transferred = true;
            return Optional.of(new GetAttributesResponse(uniqueIdentifier, attributes));
        } finally {
            if (!transferred && ownedHandle > 0) {
                TtlvStructure.fromNative(ownedHandle, null).close();
            }
        }
    }

    private static long getAttributesResponseHandle(Object[] values) {
        if (values != null && values.length > 2 && values[2] instanceof long[] handles
                && handles.length > 0 && handles[0] > 0) {
            return handles[0];
        }
        return 0;
    }

    static Optional<ObtainLeaseResponse> parseObtainLeaseResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Obtain Lease response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 3, "native Obtain Lease response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Obtain Lease response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || fields[1] != 0 || fields[2] != 0
                    || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException("native absent Obtain Lease response contains fields");
            }
            return Optional.empty();
        }
        if (tuple[1] == null || responseTtlvHandle[0] <= 0
                || fields[1] < 0 || fields[1] > 0xFFFF_FFFFL) {
            if (responseTtlvHandle[0] > 0) {
                TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
            }
            throw new InvalidInputException("native successful Obtain Lease response is incomplete");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new ObtainLeaseResponse(
                    identifierRecord(tuple[1]), fields[1], fields[2], responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<ImportResponse> parseImportResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Import response is invalid");
        long[] fields = requireLongArray(tuple[0], 1, "native Import response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Import response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException("native absent Import response contains fields");
            }
            return Optional.empty();
        }
        if (tuple[1] == null || responseTtlvHandle[0] <= 0) {
            if (responseTtlvHandle[0] > 0) {
                TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
            }
            throw new InvalidInputException("native successful Import response is incomplete");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new ImportResponse(identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<JoinSplitKeyResponse> parseJoinSplitKeyResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Join Split Key response is invalid");
        long[] fields = requireLongArray(tuple[0], 1, "native Join Split Key response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Join Split Key response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException(
                        "native absent Join Split Key response contains fields");
            }
            return Optional.empty();
        }
        if (tuple[1] == null || responseTtlvHandle[0] <= 0) {
            if (responseTtlvHandle[0] > 0) {
                TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
            }
            throw new InvalidInputException("native successful Join Split Key response is incomplete");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return Optional.of(new JoinSplitKeyResponse(identifierRecord(tuple[1]), responseTtlv));
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<GetResponse> parseGetResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Get response is invalid");
        long[] fields = requireLongArray(tuple[0], 3, "native Get response is invalid");
        long[] objectHandle = requireLongArray(tuple[2], 1, "native Get response is invalid");
        long ownedHandle = objectHandle[0];
        TtlvStructure object = null;
        try {
            if ((fields[0] != 0 && fields[0] != 1)
                    || (fields[1] != 0 && fields[1] != 1)
                    || (fields[0] == 0 && (fields[1] != 0 || fields[2] != 0
                            || tuple[1] != null || ownedHandle != 0))) {
                throw new InvalidInputException("native Get response presence is invalid");
            }
            if (fields[0] == 0) return Optional.empty();
            if (fields[1] == 0) {
                if (fields[2] != 0 || tuple[1] != null || ownedHandle != 0) {
                    throw new InvalidInputException("native failed Get response contains payload fields");
                }
                return Optional.of(new GetResponse(OptionalLong.empty(), Optional.empty(), null));
            }
            if (tuple[1] == null || ownedHandle <= 0) {
                throw new InvalidInputException("native successful Get response is incomplete");
            }
            object = TtlvStructure.fromNative(ownedHandle, null);
            UniqueIdentifier identifier = identifierRecord(tuple[1]);
            return Optional.of(new GetResponse(
                    OptionalLong.of(fields[2]), Optional.of(identifier), object));
        } catch (RuntimeException exception) {
            if (object != null) object.close();
            else if (ownedHandle > 0) TtlvStructure.fromNative(ownedHandle, null).close();
            throw exception;
        }
    }

    static Optional<LocateResponse> parseLocateResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Locate response is invalid");
        long[] fields = requireLongArray(tuple[0], 5, "native Locate response is invalid");
        if (!(tuple[1] instanceof Object[] identifiers)) {
            throw new InvalidInputException("native Locate identifiers are invalid");
        }
        if ((fields[0] != 0 && fields[0] != 1)
                || (fields[1] != 0 && fields[1] != 1)
                || (fields[2] != 0 && fields[2] != 1)
                || fields[3] < Integer.MIN_VALUE || fields[3] > Integer.MAX_VALUE
                || fields[4] < 0 || fields[4] > Integer.MAX_VALUE) {
            throw new InvalidInputException("native Locate response fields are invalid");
        }
        if (fields[0] == 0) {
            if (fields[1] != 0 || fields[2] != 0 || fields[3] != 0 || fields[4] != 0
                    || identifiers.length != 0) {
                throw new InvalidInputException("native absent Locate response contains fields");
            }
            return Optional.empty();
        }
        if (fields[1] == 0) {
            if (fields[2] != 0 || fields[3] != 0 || fields[4] != 0 || identifiers.length != 0) {
                throw new InvalidInputException("native failed Locate response contains payload fields");
            }
            return Optional.of(new LocateResponse(OptionalInt.empty(), List.of()));
        }
        if (fields[4] != identifiers.length) {
            throw new InvalidInputException("native Locate identifier count is inconsistent");
        }
        if (identifiers.length > MAX_NATIVE_ARRAY_ELEMENTS) {
            throw new ResourceLimitException("Locate response identifier count exceeds the configured limit");
        }
        OptionalInt locatedItems = fields[2] == 1
                ? OptionalInt.of((int) fields[3]) : OptionalInt.empty();
        if (fields[2] == 0 && fields[3] != 0) {
            throw new InvalidInputException("native omitted Located Items contains a value");
        }
        List<UniqueIdentifier> copiedIdentifiers = new ArrayList<>(identifiers.length);
        for (Object identifier : identifiers) copiedIdentifiers.add(identifierRecord(identifier));
        return Optional.of(new LocateResponse(locatedItems, copiedIdentifiers));
    }

    static Optional<GetConstraintsResponse> parseGetConstraintsResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Get Constraints response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 1, "native Get Constraints response is invalid");
        long[] handles = requireLongArray(
                tuple[1], 1, "native Get Constraints response is invalid");
        if (!responsePresent(fields)) {
            if (handles[0] != 0) {
                TtlvStructure.fromNative(handles[0], null).close();
                throw new InvalidInputException("native absent response contains fields");
            }
            return Optional.empty();
        }
        if (handles[0] <= 0) {
            throw new InvalidInputException("native Get Constraints response is invalid");
        }
        return Optional.of(new GetConstraintsResponse(TtlvStructure.fromNative(handles[0], null)));
    }

    static Optional<SetConstraintsResponse> parseSetConstraintsResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Set Constraints response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 1, "native Set Constraints response is invalid");
        long[] handles = requireLongArray(
                tuple[1], 1, "native Set Constraints response is invalid");
        if (!responsePresent(fields)) {
            if (handles[0] != 0) {
                TtlvStructure.fromNative(handles[0], null).close();
                throw new InvalidInputException("native absent response contains fields");
            }
            return Optional.empty();
        }
        if (handles[0] <= 0) {
            throw new InvalidInputException("native Set Constraints response is invalid");
        }
        return Optional.of(new SetConstraintsResponse(TtlvStructure.fromNative(handles[0], null)));
    }

    static Optional<SetDefaultsResponse> parseSetDefaultsResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Set Defaults response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 1, "native Set Defaults response is invalid");
        long[] handles = requireLongArray(
                tuple[1], 1, "native Set Defaults response is invalid");
        if (!responsePresent(fields)) {
            if (handles[0] != 0) {
                TtlvStructure.fromNative(handles[0], null).close();
                throw new InvalidInputException("native absent response contains fields");
            }
            return Optional.empty();
        }
        if (handles[0] <= 0) {
            throw new InvalidInputException("native Set Defaults response is invalid");
        }
        return Optional.of(new SetDefaultsResponse(TtlvStructure.fromNative(handles[0], null)));
    }

    static Optional<GetAttributeListResponse> parseGetAttributeListResponse(
            Object[] values, long maxElements, long maxMessageBytes) {
        long ownedHandle = 0;
        boolean transferred = false;
        try {
            if (maxElements < 0 || maxMessageBytes < 0) {
                throw new InvalidInputException("native Get Attribute List limits are invalid");
            }
            long maximumReferences = Math.min(
                    Math.min(maxElements, maxMessageBytes / 16), Integer.MAX_VALUE);
            Object[] tuple = requireTuple(values, 7,
                    "native Get Attribute List response is invalid");
            long[] fields = requireLongArray(tuple[0], 1,
                    "native Get Attribute List response is invalid");
            long[] kinds = requireNativeLongArray(
                    tuple[2], "native reference kinds are invalid", maximumReferences);
            long[] tags = requireNativeLongArray(
                    tuple[3], "native reference tags are invalid", maximumReferences);
            String[] vendors = requireNativeStringArray(
                    tuple[4], "native reference vendors are invalid", maximumReferences);
            String[] names = requireNativeStringArray(
                    tuple[5], "native reference names are invalid", maximumReferences);
            long[] handles = requireLongArray(tuple[6], 1,
                    "native Get Attribute List response is invalid");
            ownedHandle = handles[0] > 0 ? handles[0] : 0;
            if (!responsePresent(fields)) {
                if (tuple[1] != null || kinds.length != 0 || tags.length != 0
                        || vendors.length != 0 || names.length != 0 || handles[0] != 0) {
                    throw new InvalidInputException("native absent response contains fields");
                }
                return Optional.empty();
            }
            if (!(tuple[1] instanceof UniqueIdentifier identifier)
                    || handles[0] <= 0
                    || tags.length != kinds.length || vendors.length != kinds.length
                    || names.length != kinds.length) {
                throw new InvalidInputException("native Get Attribute List response is invalid");
            }
            ArrayList<AttributeReference> references = new ArrayList<>(kinds.length);
            for (int index = 0; index < kinds.length; index++) {
                if (kinds[index] == 1 && vendors[index] == null && names[index] == null) {
                    references.add(AttributeReference.tag(tags[index]));
                } else if (kinds[index] == 2 && tags[index] == 0
                        && vendors[index] != null && names[index] != null) {
                    references.add(AttributeReference.name(vendors[index], names[index]));
                } else {
                    throw new InvalidInputException("native Attribute Reference is invalid");
                }
            }
            TtlvStructure payload = TtlvStructure.fromNative(handles[0], null);
            transferred = true;
            return Optional.of(new GetAttributeListResponse(identifier, references, payload));
        } finally {
            if (!transferred && ownedHandle > 0) {
                TtlvStructure.fromNative(ownedHandle, null).close();
            }
        }
    }

    static Optional<AddAttributeResponse> parseAddAttributeResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2,
                "native Add Attribute response is invalid");
        long[] fields = requireLongArray(tuple[0], 1,
                "native Add Attribute response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null) {
                throw new InvalidInputException("native absent response contains fields");
            }
            return Optional.empty();
        }
        if (!(tuple[1] instanceof String uniqueIdentifier)) {
            throw new InvalidInputException("native Add Attribute identifier is invalid");
        }
        return Optional.of(new AddAttributeResponse(uniqueIdentifier));
    }

    static Optional<AdjustAttributeResponse> parseAdjustAttributeResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2,
                "native Adjust Attribute response is invalid");
        long[] fields = requireLongArray(tuple[0], 1,
                "native Adjust Attribute response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null) {
                throw new InvalidInputException("native absent response contains fields");
            }
            return Optional.empty();
        }
        if (!(tuple[1] instanceof String uniqueIdentifier)) {
            throw new InvalidInputException("native Adjust Attribute identifier is invalid");
        }
        return Optional.of(new AdjustAttributeResponse(uniqueIdentifier));
    }

    static Optional<DeleteAttributeResponse> parseDeleteAttributeResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2,
                "native Delete Attribute response is invalid");
        long[] fields = requireLongArray(tuple[0], 1,
                "native Delete Attribute response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null) {
                throw new InvalidInputException("native absent response contains fields");
            }
            return Optional.empty();
        }
        if (!(tuple[1] instanceof String uniqueIdentifier)) {
            throw new InvalidInputException("native Delete Attribute identifier is invalid");
        }
        return Optional.of(new DeleteAttributeResponse(uniqueIdentifier));
    }

    static Optional<ModifyAttributeResponse> parseModifyAttributeResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2,
                "native Modify Attribute response is invalid");
        long[] fields = requireLongArray(tuple[0], 1,
                "native Modify Attribute response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null) {
                throw new InvalidInputException(
                        "native absent Modify Attribute response contains fields");
            }
            return Optional.empty();
        }
        if (!(tuple[1] instanceof String uniqueIdentifier)) {
            throw new InvalidInputException("native Modify Attribute identifier is invalid");
        }
        return Optional.of(new ModifyAttributeResponse(uniqueIdentifier));
    }

    static Optional<SetAttributeResponse> parseSetAttributeResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2,
                "native Set Attribute response is invalid");
        long[] fields = requireLongArray(tuple[0], 1,
                "native Set Attribute response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null) {
                throw new InvalidInputException(
                        "native absent Set Attribute response contains fields");
            }
            return Optional.empty();
        }
        if (!(tuple[1] instanceof String uniqueIdentifier)) {
            throw new InvalidInputException("native Set Attribute identifier is invalid");
        }
        return Optional.of(new SetAttributeResponse(uniqueIdentifier));
    }

    private static long[] requireNativeLongArray(
            Object value, String message, long maximumElements) {
        if (!(value instanceof long[] values)) {
            throw new InvalidInputException(message);
        }
        if (values.length > maximumElements) {
            throw new ResourceLimitException("Get Attribute List exceeds configured codec limits");
        }
        return values;
    }

    private static String[] requireNativeStringArray(
            Object value, String message, long maximumElements) {
        if (!(value instanceof String[] values)) {
            throw new InvalidInputException(message);
        }
        if (values.length > maximumElements) {
            throw new ResourceLimitException("Get Attribute List exceeds configured codec limits");
        }
        return values;
    }

    static Optional<ValidateResponse> parseValidateResponse(Object[] values) {
        long ownedHandle = 0;
        boolean transferred = false;
        try {
            Object[] tuple = requireTuple(values, 2, "native Validate response is invalid");
            long[] fields = requireLongArray(
                    tuple[0], 2, "native Validate response is invalid");
            long[] handles = requireLongArray(
                    tuple[1], 1, "native Validate response is invalid");
            ownedHandle = handles[0] > 0 ? handles[0] : 0;
            if (fields[0] == 0) {
                if (fields[1] != 0 || handles[0] != 0) {
                    throw new InvalidInputException("native absent Validate response contains fields");
                }
                return Optional.empty();
            }
            if (fields[0] != 1 || fields[1] < 0 || fields[1] > 0xffff_ffffL
                    || handles[0] <= 0) {
                throw new InvalidInputException("native Validate response is invalid");
            }
            TtlvStructure responseTtlv = TtlvStructure.fromNative(handles[0], null);
            transferred = true;
            return Optional.of(new ValidateResponse(fields[1], responseTtlv));
        } finally {
            if (!transferred && ownedHandle > 0) {
                TtlvStructure.fromNative(ownedHandle, null).close();
            }
        }
    }

    static Optional<Boolean> parsePingResponse(long[] values) {
        long[] fields = requireLongArray(values, 1, "native Ping response is invalid");
        return responsePresent(fields) ? Optional.of(Boolean.TRUE) : Optional.empty();
    }

    static Optional<Boolean> parseLogoutResponse(long[] values) {
        long[] fields = requireLongArray(values, 1, "native Logout response is invalid");
        return responsePresent(fields) ? Optional.of(Boolean.TRUE) : Optional.empty();
    }

    static Optional<TtlvStructure> parseQueryResponse(Object[] values) {
        long responseTtlvHandle = 0;
        if (values != null && values.length > 1 && values[1] instanceof long[] handles
                && handles.length == 1 && handles[0] > 0) {
            responseTtlvHandle = handles[0];
        }
        boolean transferred = false;
        try {
            Object[] tuple = requireTuple(values, 2, "native Query response is invalid");
            long[] fields = requireLongArray(tuple[0], 1, "native Query response is invalid");
            long[] handles = requireLongArray(tuple[1], 1, "native Query response is invalid");
            responseTtlvHandle = handles[0] > 0 ? handles[0] : responseTtlvHandle;
            if (!responsePresent(fields)) {
                if (handles[0] != 0) {
                    throw new InvalidInputException("native absent Query response contains fields");
                }
                return Optional.empty();
            }
            if (handles[0] <= 0) {
                throw new InvalidInputException("native Query response is invalid");
            }
            TtlvStructure response = TtlvStructure.fromNative(handles[0], null);
            transferred = true;
            return Optional.of(response);
        } finally {
            if (!transferred && responseTtlvHandle > 0) {
                TtlvStructure.fromNative(responseTtlvHandle, null).close();
            }
        }
    }

    static Optional<TtlvStructure> parseOptionalRawTtlv(Object[] values) {
        long structureHandle = 0;
        if (values != null && values.length > 1 && values[1] instanceof long[] handles
                && handles.length == 1 && handles[0] > 0) {
            structureHandle = handles[0];
        }
        boolean transferred = false;
        try {
            Object[] tuple = requireTuple(values, 2, "native raw response TTLV is invalid");
            long[] fields = requireLongArray(tuple[0], 1, "native raw response TTLV is invalid");
            long[] handles = requireLongArray(tuple[1], 1, "native raw response TTLV is invalid");
            structureHandle = handles[0] > 0 ? handles[0] : structureHandle;
            if (!responsePresent(fields)) {
                if (handles[0] != 0) {
                    throw new InvalidInputException("absent raw response TTLV contains a structure");
                }
                return Optional.empty();
            }
            if (handles[0] <= 0) {
                throw new InvalidInputException("native raw response TTLV is invalid");
            }
            TtlvStructure structure = TtlvStructure.fromNative(handles[0], null);
            transferred = true;
            return Optional.of(structure);
        } finally {
            if (!transferred && structureHandle > 0) {
                TtlvStructure.fromNative(structureHandle, null).close();
            }
        }
    }

    static Optional<InteropResponse> parseInteropResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Interop response is invalid");
        long[] fields = requireLongArray(tuple[0], 1, "native Interop response is invalid");
        long[] handles = requireLongArray(tuple[1], 1, "native Interop response is invalid");
        if (!responsePresent(fields)) {
            if (handles[0] != 0) {
                TtlvStructure.fromNative(handles[0], null).close();
                throw new InvalidInputException("native absent Interop response contains fields");
            }
            return Optional.empty();
        }
        if (handles[0] <= 0) {
            throw new InvalidInputException("native Interop response is invalid");
        }
        return Optional.of(new InteropResponse(TtlvStructure.fromNative(handles[0], null)));
    }

    static Optional<Pkcs11Response> parsePkcs11Response(Object[] values) {
        long[] handles = null;
        boolean[] transferred = new boolean[5];
        try {
            Object[] tuple = requireTuple(values, 3, "native PKCS#11 response is invalid");
            long[] fields = requireLongArray(tuple[0], 6, "native PKCS#11 response is invalid");
            handles = requireLongArray(tuple[2], 5, "native PKCS#11 response is invalid");
            byte[] correlation = responseBytes(fields[2], tuple[1]);
            for (int index = 0; index < fields.length; index++) {
                if (fields[index] != 0 && fields[index] != 1) {
                    throw new InvalidInputException("native PKCS#11 response presence is invalid");
                }
            }
            if (fields[0] == 0) {
                if (fields[1] != 0 || fields[2] != 0 || fields[3] != 0
                        || fields[4] != 0 || fields[5] != 0 || correlation != null
                        || Arrays.stream(handles).anyMatch(handle -> handle != 0)) {
                    throw new InvalidInputException("native absent PKCS#11 response contains fields");
                }
                return Optional.empty();
            }
            for (int index = 0; index < handles.length; index++) {
                long expectedPresent = switch (index) {
                    case 0 -> fields[0];
                    case 1 -> fields[1];
                    case 2 -> fields[3];
                    case 3 -> fields[4];
                    default -> fields[5];
                };
                if ((expectedPresent == 1) != (handles[index] > 0)) {
                    throw new InvalidInputException("native PKCS#11 response handle is invalid");
                }
            }
            if (fields[2] == 1 && correlation == null) {
                throw new InvalidInputException("native PKCS#11 correlation value is missing");
            }
            TtlvStructure[] owned = new TtlvStructure[5];
            try {
                for (int index = 0; index < handles.length; index++) {
                    owned[index] = adoptPkcs11Handle(handles, index, transferred);
                }
                return Optional.of(new Pkcs11Response(owned[0], owned[1], owned[2],
                        correlation, owned[3], owned[4]));
            } catch (RuntimeException | Error exception) {
                for (int index = 0; index < owned.length; index++) {
                    if (owned[index] != null) {
                        owned[index].close();
                    }
                }
                throw exception;
            }
        } finally {
            if (handles != null) {
                for (int index = 0; index < handles.length; index++) {
                    if (!transferred[index] && handles[index] > 0) {
                        TtlvStructure.fromNative(handles[index], null).close();
                    }
                }
            }
        }
    }

    private static @Nullable TtlvStructure adoptPkcs11Handle(
            long[] handles, int index, boolean[] transferred) {
        if (handles[index] == 0) return null;
        TtlvStructure structure = TtlvStructure.fromNative(handles[index], null);
        transferred[index] = true;
        return structure;
    }

    static Optional<LogResponse> parseLogResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Log response is invalid");
        long[] fields = requireLongArray(tuple[0], 1, "native Log response is invalid");
        long[] handles = requireLongArray(tuple[1], 1, "native Log response is invalid");
        if (!responsePresent(fields)) {
            if (handles[0] != 0) {
                TtlvStructure.fromNative(handles[0], null).close();
                throw new InvalidInputException("native absent Log response contains fields");
            }
            return Optional.empty();
        }
        if (handles[0] <= 0) {
            throw new InvalidInputException("native Log response is invalid");
        }
        return Optional.of(new LogResponse(TtlvStructure.fromNative(handles[0], null)));
    }

    static Optional<ExportResponse> parseExportResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Export response is invalid");
        long[] fields = requireLongArray(tuple[0], 3, "native Export response is invalid");
        long[] handles = requireLongArray(tuple[2], 3, "native Export response is invalid");
        long attributesHandle = handles[0];
        long anyObjectHandle = handles[1];
        long responseTtlvHandle = handles[2];
        TtlvStructure attributes = null;
        TtlvStructure anyObject = null;
        TtlvStructure responseTtlv = null;
        try {
            if (fields[0] == 0) {
                if (fields[1] != 0 || fields[2] != 0 || tuple[1] != null
                        || attributesHandle != 0 || anyObjectHandle != 0 || responseTtlvHandle != 0) {
                    throw new InvalidInputException("native absent Export response contains fields");
                }
                return Optional.empty();
            }
            requirePresent(fields[0]);
            if (fields[1] != 0 && fields[1] != 1) {
                throw new InvalidInputException("native Export payload presence is invalid");
            }
            if (responseTtlvHandle <= 0) {
                throw new InvalidInputException("native Export response TTLV is missing");
            }
            responseTtlv = TtlvStructure.fromNative(responseTtlvHandle, null);
            if (fields[1] == 0) {
                if (tuple[1] != null || attributesHandle != 0 || anyObjectHandle != 0) {
                    throw new InvalidInputException("native failed Export response contains payload fields");
                }
                return Optional.of(new ExportResponse(OptionalLong.empty(), Optional.empty(),
                        null, null, responseTtlv));
            }
            if (tuple[1] == null || attributesHandle <= 0 || anyObjectHandle <= 0) {
                throw new InvalidInputException("native successful Export response is incomplete");
            }
            UniqueIdentifier identifier = identifierRecord(tuple[1]);
            attributes = TtlvStructure.fromNative(attributesHandle, null);
            anyObject = TtlvStructure.fromNative(anyObjectHandle, null);
            return Optional.of(new ExportResponse(OptionalLong.of(fields[2]), Optional.of(identifier),
                    attributes, anyObject, responseTtlv));
        } catch (RuntimeException exception) {
            closeExportHandle(attributes, attributesHandle);
            closeExportHandle(anyObject, anyObjectHandle);
            closeExportHandle(responseTtlv, responseTtlvHandle);
            throw exception;
        }
    }

    private static void closeExportHandle(@Nullable TtlvStructure owned, long handle) {
        if (owned != null) owned.close();
        else if (handle > 0) TtlvStructure.fromNative(handle, null).close();
    }

    static DeriveKeyResponse parseDeriveKeyResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Derive Key response is invalid");
        long[] fields = requireLongArray(
                tuple[0], 1, "native Derive Key response is invalid");
        long[] responseTtlvHandle = requireLongArray(
                tuple[2], 1, "native Derive Key response is invalid");
        if (!responsePresent(fields)) {
            if (tuple[1] != null || responseTtlvHandle[0] != 0) {
                if (responseTtlvHandle[0] > 0) {
                    TtlvStructure.fromNative(responseTtlvHandle[0], null).close();
                }
                throw new InvalidInputException("native absent response contains fields");
            }
            throw new InvalidInputException(
                    "native Derive Key success response is missing its Unique Identifier");
        }
        if (responseTtlvHandle[0] <= 0) {
            throw new InvalidInputException("native Derive Key response is invalid");
        }
        TtlvStructure responseTtlv = TtlvStructure.fromNative(responseTtlvHandle[0], null);
        try {
            return new DeriveKeyResponse(identifierRecord(tuple[1]), responseTtlv);
        } catch (RuntimeException exception) {
            responseTtlv.close();
            throw exception;
        }
    }

    static Optional<CreateKeyPairResponse> parseCreateKeyPairResponse(Object[] values) {
        Object[] tuple = requireTuple(values, 3, "native Create Key Pair response is invalid");
        long[] fields = requireLongArray(tuple[0], 1);
        if (fields[0] == 0) {
            return Optional.empty();
        }
        requirePresent(fields[0]);
        return Optional.of(new CreateKeyPairResponse(identifierRecord(tuple[1]), identifierRecord(tuple[2])));
    }

    static Optional<List<UniqueIdentifier>> parseCreateSplitKeyUniqueIdentifiers(Object[] values) {
        Object[] tuple = requireTuple(values, 2, "native Create Split Key response is invalid");
        long[] fields = requireLongArray(tuple[0], 2);
        if (fields[0] == 0) {
            return Optional.empty();
        }
        requirePresent(fields[0]);
        if (fields[1] < 1 || !(tuple[1] instanceof Object[] identifiers)
                || identifiers.length != fields[1]) {
            throw new InvalidInputException("native Create Split Key identifiers are invalid");
        }
        List<UniqueIdentifier> result = new ArrayList<>(identifiers.length);
        for (Object identifier : identifiers) {
            result.add(identifierRecord(identifier));
        }
        return Optional.of(List.copyOf(result));
    }

    private static UniqueIdentifier identifierRecord(Object value) {
        if (!(value instanceof Object[] values) || values.length != 2) {
            throw new InvalidInputException("native Unique Identifier is invalid");
        }
        long[] fields = requireLongArray(values[0], 4);
        requirePresent(fields[0]);
        byte[] text = values[1] == null ? null : requireBytes(values[1]);
        return identifier(fields[1], fields[2], fields[3], text);
    }

    private static UniqueIdentifier identifier(long kind, long enumeration, long integer, Object value) {
        byte[] text = value == null ? null : requireBytes(value);
        return UniqueIdentifier.fromNative(kind, text, enumeration, integer);
    }

    private static long[] requireLongArray(Object value, int length) {
        return requireLongArray(value, length, "native creation response fields are invalid");
    }

    private static long[] requireLongArray(Object value, int length, String message) {
        if (!(value instanceof long[] values) || values.length != length) {
            throw new InvalidInputException(message);
        }
        return values;
    }

    private static Object[] requireTuple(Object[] values, int length, String message) {
        if (values == null || values.length != length) {
            throw new InvalidInputException(message);
        }
        return values;
    }

    private static byte[] requireBytes(Object value) {
        if (!(value instanceof byte[] bytes)) {
            throw new InvalidInputException("native byte field is invalid");
        }
        return bytes;
    }

    private static void requirePresent(long value) {
        if (value != 1) {
            throw new InvalidInputException("native response presence flag is invalid");
        }
    }

    /** Returns the copied Unique Batch Item ID, when the server supplied one. */
    public Optional<byte[]> uniqueBatchItemId() {
        NativeExtensionRegistry.ensureLoaded();
        byte[] value = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseUniqueBatchItemId);
        return value == null ? Optional.empty() : Optional.of(value.clone());
    }

    /** Returns the exact pending correlation bytes, when this result is Pending. */
    public Optional<byte[]> pendingCorrelationValue() {
        NativeExtensionRegistry.ensureLoaded();
        byte[] value = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponsePendingCorrelationValue);
        return value == null ? Optional.empty() : Optional.of(value.clone());
    }

    /** Returns the successful KMIP 3.0 operation's identifier, when its typed response defines one. */
    public Optional<UniqueIdentifier> kmip30Identifier() {
        if (outcomeKind().isPending() || resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        return parseLifecycleIdentifierResponse(
                handle.withValue(NativeExtensionRegistry::clientBatchItemResponseKmip30Identifier),
                "KMIP 3.0");
    }

    /** Returns only the public Data field from a successful Encapsulate response. */
    public Optional<byte[]> encapsulateData() {
        if (outcomeKind().isPending() || resultStatus() != 0) return Optional.empty();
        NativeExtensionRegistry.ensureLoaded();
        byte[] value = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseEncapsulateData);
        return value == null ? Optional.empty() : Optional.of(value.clone());
    }

    /**
     * Returns the ordered Protocol Version list for a successful Discover Versions result.
     * An empty present list is distinct from Pending, failure, or another operation.
     */
    public Optional<List<ProtocolVersion>> supportedVersions() {
        NativeExtensionRegistry.ensureLoaded();
        long[] values = handle.withValue(
                NativeExtensionRegistry::clientBatchItemResponseDiscoverVersionsSupportedVersions);
        return parseSupportedVersions(values);
    }

    static Optional<List<ProtocolVersion>> parseSupportedVersions(long[] values) {
        if (values == null) {
            return Optional.empty();
        }
        if ((values.length & 1) != 0) {
            throw new InvalidInputException("native Discover Versions list is invalid");
        }
        List<ProtocolVersion> versions = new ArrayList<>(values.length / 2);
        for (int index = 0; index < values.length; index += 2) {
            versions.add(new ProtocolVersion(
                    checkedVersionComponent(values[index]),
                    checkedVersionComponent(values[index + 1])));
        }
        return Optional.of(List.copyOf(versions));
    }

    /** Returns outcome, status, reason-present flag, and raw reason as fresh values. */
    public long[] metadata() {
        NativeExtensionRegistry.ensureLoaded();
        long[] values = handle.withValue(NativeExtensionRegistry::clientBatchItemResponseMetadata);
        return parseMetadata(values);
    }

    static long[] parseMetadata(long[] values) {
        return requireLongArray(values, 4, "native batch result metadata is invalid");
    }

    private static int checkedVersionComponent(long value) {
        if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            throw new InvalidInputException("native Discover Versions component is invalid");
        }
        return (int) value;
    }

    @Override
    public void close() {
        handle.close();
    }
}
