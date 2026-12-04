package org.kmipkit.extensions;

import java.util.Objects;
import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.message.ResponseMessage;

/** Dispatches IncomingServerBatch items to a ServerRequestHandler using the C ABI dispatcher. */
public final class ServerRequestDispatcher implements AutoCloseable {
    private final NativeHandle handle;

    private ServerRequestDispatcher(long nativeHandle) {
        this.handle = NativeHandle.owned(nativeHandle, NativeExtensionRegistry.SERVER_REQUEST_DISPATCHER);
    }

    public static ServerRequestDispatcher create() {
        NativeExtensionRegistry.ensureLoaded();
        return new ServerRequestDispatcher(NativeExtensionRegistry.serverRequestDispatcherCreate());
    }

    /** Requires standard Set Endpoint Role payloads when dispatching incoming batches. */
    public static ServerRequestDispatcher createStrictEndpointRole() {
        NativeExtensionRegistry.ensureLoaded();
        return new ServerRequestDispatcher(NativeExtensionRegistry.serverRequestDispatcherCreateStrictEndpointRole());
    }

    /** Configures the username, derived secrets and policy for incoming Hashed Password credentials. */
    public void setHashedPassword(String username, long algorithm, byte[] s1, byte[] s2, boolean required) {
        byte[] user = Objects.requireNonNull(username, "username").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        handle.withValue(dispatcher -> {
            NativeExtensionRegistry.serverRequestDispatcherSetHashedPassword(
                    dispatcher, user, algorithm, s1, s2, required);
            return null;
        });
    }

    public ResponseMessage dispatch(IncomingServerBatch batch, ServerRequestHandler handler) {
        Objects.requireNonNull(batch, "batch");
        Objects.requireNonNull(handler, "handler");
        NativeExtensionRegistry.ensureLoaded();
        long responseHandle = handle.withValue(dispatcher ->
                batch.nativeHandleOwner().withValue(rawBatch ->
                        NativeExtensionRegistry.serverRequestDispatcherDispatchV3(dispatcher, rawBatch, handler)));
        return ResponseMessage.fromNative(responseHandle);
    }

    @Override
    public void close() { handle.close(); }
}
