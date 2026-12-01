package org.kmipkit.extensions;

import java.time.Duration;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.kmipkit.InvalidInputException;
import org.kmipkit.NativeExtensionRegistry;
import org.kmipkit.internal.NativeHandle;

/** Server-to-Client listener bound to TLS or HTTPS. */
public final class ClientListener implements AutoCloseable {
    private final NativeHandle handle;

    private ClientListener(long nativeHandle) {
        this.handle = NativeHandle.owned(nativeHandle, NativeExtensionRegistry.CLIENT_LISTENER);
    }

    public static ClientListener bindRawTls(ListenerTransportConfiguration config) {
        return bind(config, false);
    }

    public static ClientListener bindHttps(ListenerTransportConfiguration config) {
        return bind(config, true);
    }

    /** Binds a raw TLS listener with the registry used for incoming batches. */
    public static ClientListener bindRawTls(ListenerTransportConfiguration config,
            ClientExtensionRegistry registry) {
        return bindWithRegistry(config, false, registry);
    }

    /** Binds an HTTPS listener with the registry used for incoming batches. */
    public static ClientListener bindHttps(ListenerTransportConfiguration config,
            ClientExtensionRegistry registry) {
        return bindWithRegistry(config, true, registry);
    }

    private static ClientListener bindWithRegistry(ListenerTransportConfiguration config,
            boolean https, ClientExtensionRegistry registry) {
        Objects.requireNonNull(registry, "registry");
        ClientListener listener = bind(config, https);
        try {
            listener.setExtensionRegistry(registry);
            return listener;
        } catch (RuntimeException | Error failure) {
            listener.close();
            throw failure;
        }
    }

    /** Sets the registry for future accepted connections. Null clears it. */
    public void setExtensionRegistry(@Nullable ClientExtensionRegistry registry) {
        handle.withValue(raw -> {
            NativeExtensionRegistry.clientListenerSetExtensionRegistry(
                    raw, registry == null ? 0 : registry.handle());
            return null;
        });
    }

    private static ClientListener bind(ListenerTransportConfiguration config, boolean https) {
        Objects.requireNonNull(config, "config");
        NativeExtensionRegistry.ensureLoaded();
        return new ClientListener(NativeExtensionRegistry.clientListenerBindWithOptions(
                https, config.bindHost, config.bindPort, config.flags,
                config.serverCertificates, config.serverCertificatesEncoding,
                config.serverPrivateKey, config.serverPrivateKeyEncoding,
                config.trustCertificates, config.trustCertificatesEncoding,
                config.readTimeoutMs, config.writeTimeoutMs, config.maxRequestBytes,
                config.targetPath, config.revocationLists, config.revocationListsEncoding,
                config.wireEncoding == null ? 0 : config.wireEncoding.nativeValue() + 1));
    }

    public int port() {
        return handle.withValue(NativeExtensionRegistry::clientListenerGetPort);
    }

    public ClientListenerConnection accept(Duration timeout) {
        if (timeout == null || timeout.isNegative()) {
            throw new InvalidInputException("timeout must be non-negative");
        }
        long connHandle = handle.withValue(raw ->
                NativeExtensionRegistry.clientListenerAccept(raw, timeout.toMillis()));
        return ClientListenerConnection.fromNativeHandle(connHandle);
    }

    @Override
    public void close() { handle.close(); }
}
