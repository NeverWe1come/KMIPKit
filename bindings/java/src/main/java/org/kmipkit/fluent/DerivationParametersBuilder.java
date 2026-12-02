package org.kmipkit.fluent;

import java.util.Arrays;
import org.kmipkit.InvalidInputException;
import org.kmipkit.internal.NativeHandle;
import org.kmipkit.protocol.CryptographicParameters;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;

/** Typed fluent builder for KMIP Derivation Parameters. */
public final class DerivationParametersBuilder implements AutoCloseable {
    private final NativeHandle handle;

    private DerivationParametersBuilder() {
        NativeFluentRegistry.ensureLoaded();
        handle = NativeHandle.owned(
                NativeFluentRegistry.derivationParametersBuilderCreate(),
                org.kmipkit.NativeExtensionRegistry.DERIVATION_PARAMETERS_BUILDER);
    }

    /** Creates an empty Derivation Parameters builder. */
    public static DerivationParametersBuilder create() {
        return new DerivationParametersBuilder();
    }

    /** Sets typed Cryptographic Parameters inside Derivation Parameters. */
    public DerivationParametersBuilder cryptographicParameters(CryptographicParameters parameters) {
        if (parameters == null) {
            throw new InvalidInputException("cryptographic parameters cannot be null");
        }
        NativeHandle.withValues(new NativeHandle[] {handle, parameters.nativeHandleOwner()}, values -> {
            NativeFluentRegistry.derivationParametersBuilderSetCryptographicParameters(values[0], values[1]);
            return null;
        });
        return this;
    }

    /** Sets Cryptographic Parameters from a TTLV structure inside Derivation Parameters. */
    public DerivationParametersBuilder cryptographicParameters(TtlvStructure parameters) {
        if (parameters == null) {
            throw new InvalidInputException("cryptographic parameters cannot be null");
        }
        try (CryptographicParameters typed = CryptographicParameters.fromTtlv(parameters)) {
            return cryptographicParameters(typed);
        }
    }

    /** Sets IV / Counter / Nonce bytes inside Derivation Parameters. */
    public DerivationParametersBuilder initializationVector(byte[] bytes) {
        if (bytes == null) {
            throw new InvalidInputException("initialization vector cannot be null");
        }
        byte[] copy = bytes.clone();
        try {
            handle.withValue(builder -> {
                NativeFluentRegistry.derivationParametersBuilderSetInitializationVector(builder, copy);
                return null;
            });
        } finally {
            Arrays.fill(copy, (byte) 0);
        }
        return this;
    }

    /** Sets Derivation Data bytes inside Derivation Parameters. */
    public DerivationParametersBuilder derivationData(byte[] bytes) {
        if (bytes == null) {
            throw new InvalidInputException("derivation data cannot be null");
        }
        byte[] copy = bytes.clone();
        try {
            handle.withValue(builder -> {
                NativeFluentRegistry.derivationParametersBuilderSetDerivationData(builder, copy);
                return null;
            });
        } finally {
            Arrays.fill(copy, (byte) 0);
        }
        return this;
    }

    /** Sets Salt bytes inside Derivation Parameters. */
    public DerivationParametersBuilder salt(byte[] bytes) {
        if (bytes == null) {
            throw new InvalidInputException("salt cannot be null");
        }
        byte[] copy = bytes.clone();
        try {
            handle.withValue(builder -> {
                NativeFluentRegistry.derivationParametersBuilderSetSalt(builder, copy);
                return null;
            });
        } finally {
            Arrays.fill(copy, (byte) 0);
        }
        return this;
    }

    /** Sets Iteration Count inside Derivation Parameters. */
    public DerivationParametersBuilder iterationCount(int count) {
        handle.withValue(builder -> {
            NativeFluentRegistry.derivationParametersBuilderSetIterationCount(builder, count);
            return null;
        });
        return this;
    }

    /** Appends a generic extension TTLV item inside Derivation Parameters. */
    public DerivationParametersBuilder extensionItem(TtlvItem item) {
        if (item == null) {
            throw new InvalidInputException("extension item cannot be null");
        }
        NativeHandle.withValues(new NativeHandle[] {handle, item.nativeHandleOwner()}, values -> {
            NativeFluentRegistry.derivationParametersBuilderAddExtensionItem(values[0], values[1]);
            return null;
        });
        return this;
    }

    /** Materializes an owned Derivation Parameters TTLV structure. */
    public TtlvStructure build() {
        long raw = handle.withValue(NativeFluentRegistry::derivationParametersBuilderBuild);
        return TtlvStructure.fromNative(raw, null);
    }

    @Override
    public void close() {
        handle.close();
    }
}
