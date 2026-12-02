package org.kmipkit.extensions;

import java.time.Duration;
import java.util.Objects;
import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.message.ResponseMessage;
import org.kmipkit.ttlv.CodecLimits;

/**
 * A reversed connection for receiving and responding to server requests.
 * Originating S2C operations as a server is outside this session API.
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

    public void closeSession() {
        handle.withValue(raw -> {
            NativeExtensionRegistry.roleReversedSessionClose(raw);
            return null;
        });
    }

    @Override
    public void close() { handle.close(); }
}
