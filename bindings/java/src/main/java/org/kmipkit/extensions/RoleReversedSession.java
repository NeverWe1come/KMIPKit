package org.kmipkit.extensions;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.message.ResponseMessage;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvItem;

/**
 * A reversed connection for receiving/responding to server requests and initiating S2C operations.
 */
public final class RoleReversedSession implements AutoCloseable {
    private final NativeHandle handle;

    private RoleReversedSession(long nativeHandle) {
        this.handle = NativeHandle.owned(nativeHandle, NativeExtensionRegistry.ROLE_REVERSED_SESSION);
    }

    public static RoleReversedSession fromNativeHandle(long nativeHandle) {
        return new RoleReversedSession(nativeHandle);
    }

    /** Acknowledges the return to the client role on the same raw TLS connection. */
    /** Configures the username, derived secrets and policy for Hashed Password auth on resume. */
    public void setHashedPassword(String username, long algorithm, byte[] s1, byte[] s2, boolean required) {
        byte[] user = Objects.requireNonNull(username, "username").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        handle.withValue(raw -> {
            NativeExtensionRegistry.roleReversedSessionSetHashedPassword(
                    raw, user, algorithm, s1, s2, required);
            return null;
        });
    }

    /** Acknowledges the return to the client role and resumes client execution. */
    public Client resumeClient(CodecLimits limits, Duration timeout) {
        Objects.requireNonNull(limits, "limits");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        return Client.fromNativeHandle(handle.withValue(raw ->
                NativeExtensionRegistry.roleReversedSessionResumeClient(raw, nativeLimits, timeout.toMillis())));
    }

    /** Acknowledges the return to the client role and wraps the resumed handle in {@link org.kmipkit.client.KmipClient}. */
    public org.kmipkit.client.KmipClient resumeKmipClient(CodecLimits limits, Duration timeout) {
        return org.kmipkit.client.KmipClient.fromClient(resumeClient(limits, timeout));
    }

    public IncomingServerBatch recvBatch(CodecLimits limits, Duration timeout) {
        Objects.requireNonNull(limits, "limits");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        NativeExtensionRegistry.ensureLoaded();
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        long batchHandle = handle.withValue(raw ->
                NativeExtensionRegistry.roleReversedSessionRecvBatch(raw, nativeLimits, timeout.toMillis()));
        return IncomingServerBatch.fromNativeHandle(batchHandle);
    }

    public void sendResponse(ResponseMessage response, Duration timeout) {
        Objects.requireNonNull(response, "response");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        NativeExtensionRegistry.ensureLoaded();
        handle.withValue(raw -> {
            long respHandle = response.nativeHandleOwner().get();
            NativeExtensionRegistry.roleReversedSessionSendResponse(raw, respHandle, timeout.toMillis());
            return null;
        });
    }

    public void setExtensionRegistry(@Nullable ClientExtensionRegistry registry) {
        NativeExtensionRegistry.ensureLoaded();
        handle.withValue(raw -> {
            long regHandle = registry == null ? 0L : registry.handle();
            NativeExtensionRegistry.roleReversedSessionSetExtensionRegistry(raw, regHandle);
            return null;
        });
    }

    public ClientBatchItemResult sendDiscoverVersions(
            ProtocolVersion version,
            List<ProtocolVersion> protocolVersions,
            CodecLimits limits,
            Duration timeout) {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(protocolVersions, "protocolVersions");
        Objects.requireNonNull(limits, "limits");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        int[] flat = new int[protocolVersions.size() * 2];
        for (int i = 0; i < protocolVersions.size(); i++) {
            ProtocolVersion v = Objects.requireNonNull(protocolVersions.get(i), "protocolVersions element");
            flat[i * 2] = v.major();
            flat[i * 2 + 1] = v.minor();
        }
        NativeExtensionRegistry.ensureLoaded();
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        long resultHandle = handle.withValue(raw ->
                NativeExtensionRegistry.roleReversedSessionSendDiscoverVersions(
                        raw, version.major(), version.minor(), flat, nativeLimits, timeout.toMillis()));
        return new ClientBatchItemResult(resultHandle, limits.maxElements(), limits.maxMessageBytes());
    }

    public ClientBatchItemResult sendNotify(
            ProtocolVersion version,
            UniqueIdentifier uniqueIdentifier,
            @Nullable AttributeSet attributes,
            List<AttributeReference> attributeReferences,
            CodecLimits limits,
            Duration timeout) {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier");
        Objects.requireNonNull(attributeReferences, "attributeReferences");
        Objects.requireNonNull(limits, "limits");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        int[] refKinds = new int[attributeReferences.size()];
        long[] refTags = new long[attributeReferences.size()];
        byte[][] refVendors = new byte[attributeReferences.size()][];
        byte[][] refNames = new byte[attributeReferences.size()][];
        for (int i = 0; i < attributeReferences.size(); i++) {
            AttributeReference ref = Objects.requireNonNull(attributeReferences.get(i), "attributeReferences element");
            refKinds[i] = ref.nativeKind();
            refTags[i] = ref.nativeTagValue();
            refVendors[i] = ref.nativeVendorIdentification();
            refNames[i] = ref.nativeAttributeName();
        }
        NativeExtensionRegistry.ensureLoaded();
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        long resultHandle = handle.withValue(raw ->
                NativeExtensionRegistry.roleReversedSessionSendNotify(
                        raw, version.major(), version.minor(),
                        uniqueIdentifier.nativeKind(),
                        uniqueIdentifier.nativeText(),
                        uniqueIdentifier.nativeNumber(),
                        attributes == null ? 0L : attributes.nativeHandleOwner().get(),
                        refKinds, refTags, refVendors, refNames,
                        nativeLimits, timeout.toMillis()));
        return new ClientBatchItemResult(resultHandle, limits.maxElements(), limits.maxMessageBytes());
    }

    public ClientBatchItemResult sendPut(
            ProtocolVersion version,
            long putFunction,
            UniqueIdentifier uniqueIdentifier,
            @Nullable UniqueIdentifier replacedUniqueIdentifier,
            TtlvItem objectItem,
            @Nullable AttributeSet attributes,
            CodecLimits limits,
            Duration timeout) {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier");
        Objects.requireNonNull(objectItem, "objectItem");
        Objects.requireNonNull(limits, "limits");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        NativeExtensionRegistry.ensureLoaded();
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        long resultHandle = handle.withValue(raw ->
                NativeExtensionRegistry.roleReversedSessionSendPut(
                        raw, version.major(), version.minor(), putFunction,
                        uniqueIdentifier.nativeKind(),
                        uniqueIdentifier.nativeText(),
                        uniqueIdentifier.nativeNumber(),
                        replacedUniqueIdentifier == null ? 0 : replacedUniqueIdentifier.nativeKind(),
                        replacedUniqueIdentifier == null ? null : replacedUniqueIdentifier.nativeText(),
                        replacedUniqueIdentifier == null ? 0L : replacedUniqueIdentifier.nativeNumber(),
                        objectItem.nativeHandleOwner().get(),
                        attributes == null ? 0L : attributes.nativeHandleOwner().get(),
                        nativeLimits, timeout.toMillis()));
        return new ClientBatchItemResult(resultHandle, limits.maxElements(), limits.maxMessageBytes());
    }

    public ClientBatchItemResult sendQuery(
            ProtocolVersion version,
            List<Long> queryFunctions,
            CodecLimits limits,
            Duration timeout) {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(queryFunctions, "queryFunctions");
        Objects.requireNonNull(limits, "limits");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        long[] fns = new long[queryFunctions.size()];
        for (int i = 0; i < queryFunctions.size(); i++) {
            fns[i] = Objects.requireNonNull(queryFunctions.get(i), "queryFunctions element");
        }
        NativeExtensionRegistry.ensureLoaded();
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        long resultHandle = handle.withValue(raw ->
                NativeExtensionRegistry.roleReversedSessionSendQuery(
                        raw, version.major(), version.minor(), fns, nativeLimits, timeout.toMillis()));
        return new ClientBatchItemResult(resultHandle, limits.maxElements(), limits.maxMessageBytes());
    }

    public ClientBatchItemResult sendSetEndpointRole(
            ProtocolVersion version,
            long endpointRole,
            CodecLimits limits,
            Duration timeout) {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(limits, "limits");
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        NativeExtensionRegistry.ensureLoaded();
        long[] nativeLimits = NativeExtensionRegistry.codecLimitValues(limits);
        long resultHandle = handle.withValue(raw ->
                NativeExtensionRegistry.roleReversedSessionSendSetEndpointRole(
                        raw, version.major(), version.minor(), endpointRole, nativeLimits, timeout.toMillis()));
        return new ClientBatchItemResult(resultHandle, limits.maxElements(), limits.maxMessageBytes());
    }

    public void closeSession() {
        handle.withValue(raw -> {
            NativeExtensionRegistry.roleReversedSessionClose(raw);
            return null;
        });
    }

    @Override
    public void close() { handle.close(); }
}
