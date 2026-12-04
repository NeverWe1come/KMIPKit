package org.kmipkit.fluent;

import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.kmipkit.InvalidInputException;
import org.kmipkit.extensions.UniqueIdentifier;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;

/** Typed fluent builder for KMIP Key Wrapping Specification (§7.18). */
public final class KeyWrappingSpecificationBuilder implements AutoCloseable {
    private static final int TAG_ATTRIBUTE_NAME = 0x0042_000A;
    private static final int TAG_CRYPTOGRAPHIC_PARAMETERS = 0x0042_002B;
    private static final int TAG_ENCRYPTION_KEY_INFORMATION = 0x0042_0036;
    private static final int TAG_MAC_SIGNATURE_KEY_INFORMATION = 0x0042_004E;
    private static final int TAG_UNIQUE_IDENTIFIER = 0x0042_0094;
    private static final int TAG_WRAPPING_METHOD = 0x0042_009E;
    private static final int TAG_ENCODING_OPTION = 0x0042_00A3;

    private final long wrappingMethod;
    private @Nullable UniqueIdentifier encryptionKeyId;
    private @Nullable TtlvStructure encryptionKeyParameters;
    private @Nullable UniqueIdentifier macKeyId;
    private @Nullable TtlvStructure macKeyParameters;
    private final List<String> attributeNames = new ArrayList<>();
    private @Nullable Long encodingOption;
    private boolean closed;

    private KeyWrappingSpecificationBuilder(long wrappingMethod) {
        if (wrappingMethod < 0 || wrappingMethod > 0xffff_ffffL) {
            throw new InvalidInputException("Wrapping Method is outside uint32");
        }
        this.wrappingMethod = wrappingMethod;
    }

    /** Creates a Key Wrapping Specification builder for the required Wrapping Method Enumeration. */
    public static KeyWrappingSpecificationBuilder wrappingMethod(long wrappingMethod) {
        return new KeyWrappingSpecificationBuilder(wrappingMethod);
    }

    /** Sets Encryption Key Information using a key Unique Identifier. */
    public KeyWrappingSpecificationBuilder encryptionKeyInformation(UniqueIdentifier uniqueIdentifier) {
        return encryptionKeyInformation(uniqueIdentifier, null);
    }

    /** Sets Encryption Key Information using a key Unique Identifier and optional Cryptographic Parameters. */
    public KeyWrappingSpecificationBuilder encryptionKeyInformation(
            UniqueIdentifier uniqueIdentifier,
            @Nullable TtlvStructure cryptographicParameters) {
        ensureOpen();
        validateKeyInfoId(uniqueIdentifier, "Encryption Key Information Unique Identifier");
        if (this.encryptionKeyParameters != null) {
            this.encryptionKeyParameters.close();
            this.encryptionKeyParameters = null;
        }
        this.encryptionKeyId = uniqueIdentifier;
        this.encryptionKeyParameters = cryptographicParameters == null ? null : cryptographicParameters.copy();
        return this;
    }

    /** Sets MAC/Signature Key Information using a key Unique Identifier. */
    public KeyWrappingSpecificationBuilder macSignatureKeyInformation(UniqueIdentifier uniqueIdentifier) {
        return macSignatureKeyInformation(uniqueIdentifier, null);
    }

    /** Sets MAC/Signature Key Information using a key Unique Identifier and optional Cryptographic Parameters. */
    public KeyWrappingSpecificationBuilder macSignatureKeyInformation(
            UniqueIdentifier uniqueIdentifier,
            @Nullable TtlvStructure cryptographicParameters) {
        ensureOpen();
        validateKeyInfoId(uniqueIdentifier, "MAC/Signature Key Information Unique Identifier");
        if (this.macKeyParameters != null) {
            this.macKeyParameters.close();
            this.macKeyParameters = null;
        }
        this.macKeyId = uniqueIdentifier;
        this.macKeyParameters = cryptographicParameters == null ? null : cryptographicParameters.copy();
        return this;
    }

    /** Appends an Attribute Name entry to be wrapped with the key. */
    public KeyWrappingSpecificationBuilder attributeName(String attributeName) {
        ensureOpen();
        if (attributeName == null) {
            throw new InvalidInputException("attribute name cannot be null");
        }
        this.attributeNames.add(attributeName);
        return this;
    }

    /** Sets the optional Encoding Option Enumeration. */
    public KeyWrappingSpecificationBuilder encodingOption(long encodingOption) {
        ensureOpen();
        if (encodingOption < 0 || encodingOption > 0xffff_ffffL) {
            throw new InvalidInputException("Encoding Option is outside uint32");
        }
        this.encodingOption = encodingOption;
        return this;
    }

    /** Builds the ordered Key Wrapping Specification TTLV Structure. */
    public TtlvStructure build() {
        ensureOpen();
        if (encryptionKeyId == null && macKeyId == null) {
            throw new InvalidInputException(
                    "Key Wrapping Specification requires Encryption Key Information or MAC/Signature Key Information");
        }
        CodecLimits limits = CodecLimits.defaults();
        TtlvStructure spec = TtlvStructure.create();
        spec = FluentTtlvSupport.appendValue(
                spec, TAG_WRAPPING_METHOD, TtlvValue.Enumeration(wrappingMethod), limits);
        if (encryptionKeyId != null) {
            TtlvStructure info = buildKeyInformation(encryptionKeyId, encryptionKeyParameters, limits);
            try {
                spec = FluentTtlvSupport.appendStructureCopy(
                        spec, TAG_ENCRYPTION_KEY_INFORMATION, info, limits);
            } finally {
                info.close();
            }
        }
        if (macKeyId != null) {
            TtlvStructure info = buildKeyInformation(macKeyId, macKeyParameters, limits);
            try {
                spec = FluentTtlvSupport.appendStructureCopy(
                        spec, TAG_MAC_SIGNATURE_KEY_INFORMATION, info, limits);
            } finally {
                info.close();
            }
        }
        for (String name : attributeNames) {
            spec = FluentTtlvSupport.appendTextString(spec, TAG_ATTRIBUTE_NAME, name, limits);
        }
        if (encodingOption != null) {
            spec = FluentTtlvSupport.appendValue(
                    spec, TAG_ENCODING_OPTION, TtlvValue.Enumeration(encodingOption), limits);
        }
        return spec;
    }

    private static TtlvStructure buildKeyInformation(
            UniqueIdentifier identifier,
            @Nullable TtlvStructure cryptographicParameters,
            CodecLimits limits) {
        TtlvStructure info = TtlvStructure.create();
        info = FluentTtlvSupport.appendUniqueIdentifierValue(
                info, TAG_UNIQUE_IDENTIFIER, identifier, limits);
        if (cryptographicParameters != null) {
            info = FluentTtlvSupport.appendStructureCopy(
                    info, TAG_CRYPTOGRAPHIC_PARAMETERS, cryptographicParameters, limits);
        }
        return info;
    }

    private static void validateKeyInfoId(UniqueIdentifier identifier, String label) {
        if (identifier == null) {
            throw new InvalidInputException(label + " cannot be null");
        }
        if (identifier.kind() == UniqueIdentifier.Kind.IDENTIFIER) {
            throw new InvalidInputException(label + " cannot use KMIP Identifier item type");
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new InvalidInputException("KeyWrappingSpecificationBuilder is closed");
        }
    }

    @Override
    public void close() {
        if (!closed) {
            closed = true;
            if (encryptionKeyParameters != null) {
                encryptionKeyParameters.close();
                encryptionKeyParameters = null;
            }
            if (macKeyParameters != null) {
                macKeyParameters.close();
                macKeyParameters = null;
            }
        }
    }
}
