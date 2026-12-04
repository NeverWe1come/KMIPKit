package org.kmipkit;

import java.nio.ByteBuffer;
import java.util.function.Consumer;
import java.util.function.Function;

import org.jspecify.annotations.Nullable;
import org.kmipkit.ttlv.CodecLimits;
import org.kmipkit.ttlv.TtlvItem;
import org.kmipkit.ttlv.TtlvStructure;
import org.kmipkit.ttlv.TtlvValue;
import org.kmipkit.ttlv.StandardAttribute;
import org.kmipkit.ttlv.TypedAttribute;

/**
 * Internal JNI bridge for the KMIPKit registry API.
 *
 * <p>Applications should use the typed classes in {@code org.kmipkit.extensions}
 * and {@code org.kmipkit.ttlv}. The native library is loaded lazily on the first
 * bridge call. The packaged native library is selected and verified from the
 * current platform resources. Set {@code -Dkmipkit.nativeLibrary=/absolute/path/to/library}
 * to load an administrator-provided library instead.</p>
 */
public final class NativeExtensionRegistry {
    public static native long ttlvItemValueCopy(long source);
    public static native long ttlvStructureCopy(long source);
    public static native long ttlvItemCopy(long source);
    public static native long ttlvItemViewCopy(long source);
    public static final int IDENTITY = 1;
    public static final int COMPATIBILITY = 2;
    public static final int PATH = 3;
    public static final int DISCRIMINATOR = 4;
    public static final int SCHEMA = 5;
    public static final int INFORMATION = 6;
    public static final int DEFINITION = 7;
    public static final int REGISTRY = 8;
    public static final int CONFIGURATION = 9;
    public static final int VALIDATED_VALUE = 10;
    public static final int REGISTERED_VALUE = 11;
    public static final int REQUEST_EXTENSION = 12;
    public static final int BATCH_ITEM = 13;
    public static final int TTLV_VALUE = 14;
    public static final int TTLV_STRUCTURE = 15;
    public static final int TTLV_ITEM = 16;
    public static final int TTLV_STRUCTURE_VIEW = 17;
    public static final int TTLV_ITEM_VIEW = 18;
    public static final int TTLV_VALUE_VIEW = 19;
    public static final int TTLV_PATH = 20;
    public static final int RAW_TAG = 21;
    public static final int TAG = 22;
    public static final int CHILD_RULE = 23;
    public static final int ORDER_CONSTRAINT = 24;
    public static final int RECOGNITION = 25;
    public static final int CODEC_LIMITS = 26;
    public static final int TRANSPORT_CONFIGURATION = 27;
    public static final int CLIENT = 28;
    public static final int CLIENT_BATCH = 29;
    public static final int CLIENT_BATCH_RESPONSE = 30;
    public static final int CLIENT_BATCH_ITEM_RESPONSE = 31;
    public static final int REGISTER_REQUEST = 32;
    public static final int SPLIT_KEY_REFERENCE = 33;
    public static final int USAGE_ALLOCATION_CONTEXT = 34;
    public static final int REVOCATION_REASON = 35;
    public static final int REVOKE_REQUEST = 36;
    public static final int CLIENT_ASYNC_OPERATION_OUTCOME = 37;
    public static final int REQUEST_MESSAGE = 38;
    public static final int REQUEST_HEADER_VIEW = 39;
    public static final int REQUEST_BATCH_ITEM_VIEW = 40;
    public static final int MESSAGE_EXTENSION_VIEW = 41;
    public static final int RESPONSE_MESSAGE = 42;
    public static final int RESPONSE_HEADER_VIEW = 43;
    public static final int RESPONSE_BATCH_ITEM_VIEW = 44;
    public static final int NONCE = 45;
    public static final int CREDENTIAL = 46;
    public static final int ATTESTATION_CREDENTIAL = 47;
    public static final int AUTHENTICATION = 48;
    public static final int CREDENTIAL_VIEW = 49;
    public static final int DEVICE_CREDENTIAL = 50;
    public static final int USERNAME_AND_PASSWORD_CREDENTIAL = 51;
    public static final int SECRET_BYTES = 52;
    public static final int SECRET_TEXT = 53;
    public static final int HASHED_PASSWORD_CREDENTIAL = 54;
    public static final int CREDENTIAL_VALUE = 55;
    public static final int CANCEL_REQUEST = 56;
    public static final int POLL_REQUEST = 57;
    public static final int PROCESS_REQUEST = 58;
    public static final int QUERY_ASYNC_REQUESTS_REQUEST = 59;
    public static final int ADD_ATTRIBUTE_REQUEST = 60;
    public static final int ADJUST_ATTRIBUTE_REQUEST = 61;
    public static final int DELETE_ATTRIBUTE_REQUEST = 62;
    public static final int MODIFY_ATTRIBUTE_REQUEST = 63;
    public static final int SET_ATTRIBUTE_REQUEST = 64;
    public static final int GET_ATTRIBUTES_REQUEST = 65;
    public static final int GET_ATTRIBUTE_LIST_REQUEST = 66;
    public static final int ATTRIBUTE_SET = 67;
    public static final int HASHED_PASSWORD_TIMESTAMP_SEQUENCE = 68;
    public static final int CRYPTOGRAPHIC_PARAMETERS = 69;
    public static final int VALIDATION_REPORT = 70;
    public static final int SYMMETRIC_KEY_BUILDER = 71;
    public static final int LEASE_CONTEXT = 77;
    public static final int CLIENT_LISTENER = 78;
    public static final int CLIENT_LISTENER_CONNECTION = 79;
    public static final int ROLE_REVERSED_SESSION = 80;
    public static final int INCOMING_SERVER_BATCH = 81;
    public static final int SERVER_REQUEST_DISPATCHER = 82;
    public static final int KMIP30_OPERATION_BUILDER = 84;
    public static final int CREATE_CREDENTIAL_OBJECT = 85;
    public static final int ONE_TIME_PASSWORD_CREDENTIAL = 86;
    public static final int ASYNC_REQUEST_ENTRY = 87;
    public static final int DERIVATION_PARAMETERS_BUILDER = 88;
    public static final int DEFAULTS_INFORMATION_BUILDER = 89;

    public static final int ATTRIBUTE_OPERATION_ADD = 0;
    public static final int ATTRIBUTE_OPERATION_ADJUST = 1;
    public static final int ATTRIBUTE_OPERATION_DELETE = 2;
    public static final int ATTRIBUTE_OPERATION_MODIFY = 3;
    public static final int ATTRIBUTE_OPERATION_SET = 4;

    public static final int ATTRIBUTE_FIELD_CURRENT = 0;
    public static final int ATTRIBUTE_FIELD_NEW = 1;

    public static final int PROFILE_CATALOG_CLIENT_PROFILES = 1;
    public static final int PROFILE_CATALOG_CLIENT_REQUIREMENTS = 2;
    public static final int PROFILE_CATALOG_PROFILE_TEST_CASES = 3;

    private static volatile boolean loaded;

    static {
        ensureLoaded();
    }

    private NativeExtensionRegistry() {}

    public static void ensureLoaded() {
        if (loaded) {
            return;
        }
        synchronized (NativeExtensionRegistry.class) {
            if (!loaded) {
                NativeLibraryLoader.load();
                loaded = true;
            }
        }
    }

    public static long[] codecLimitValues(CodecLimits limits) {
        return new long[] {
                limits.maxMessageBytes(), limits.maxStructureDepth(), limits.maxElements()
        };
    }

    static native int nativeAbiVersion();

    public static native long credentialTypeFromRaw(long raw);

    public static native int nonceFromTtlv(long structure, long[] outNonce);
    public static native long nonceTtlvView(long nonce);
    public static native long nonceIntoTtlv(long nonce);

    public static native int credentialFromTtlv(long structure, long[] outCredential);
    public static native long credentialType(long credential);
    public static native long credentialTypeRaw(long credential);
    public static native long credentialTtlvView(long credential);
    public static native long credentialIntoTtlv(long credential);

    public static native int credentialValueFromTtlv(
            long credentialTypeRaw, long structure, long[] outCredentialValue);
    public static native long credentialValueTypeRaw(long credentialValue);
    public static native long credentialValueTtlvView(long credentialValue);
    public static native long credentialValueIntoTtlv(long credentialValue);

    public static native int authenticationCreate(long[] credentials, long[] outAuthentication);
    public static native int authenticationFromTtlv(long structure, long[] outAuthentication);
    public static native long cryptographicParametersFromFields(
            boolean[] present, long[] values, byte[] pSource);
    public static native long cryptographicParametersFromTtlv(long structure);
    public static native long cryptographicParametersIntoTtlv(long parameters);
    public static native byte[] cryptographicParametersReadFields(
            long parameters, boolean[] present, long[] values);

    public static native long validationStructure(long structure, String schema);
    public static native long validationRequest(long batchItem);
    public static native long validationRequestForVersion(long batchItem, int major, int minor);
    public static native boolean validationReportIsValid(long report);
    public static native long validationReportIssueCount(long report);
    public static native String[] validationReportIssueAt(long report, long index);
    public static native long authenticationCredentialCount(long authentication);
    public static native long authenticationCredentialAt(long authentication, long index);
    public static native long authenticationTtlvView(long authentication);
    public static native int authenticationIntoTtlv(long authentication, long[] outStructure);
    public static native long credentialViewType(long credential);
    public static native long credentialViewTypeRaw(long credential);
    public static native long credentialViewTtlvView(long credential);

    public static native int attestationCredentialFromTtlv(
            long structure, long[] outCredential);
    public static native long attestationCredentialTtlvView(long credential);
    public static native long attestationCredentialIntoTtlv(long credential);

    public static native int deviceCredentialFromTtlv(long structure, long[] outCredential);
    public static native long deviceCredentialTtlvView(long credential);
    public static native long deviceCredentialIntoTtlv(long credential);

    public static native int oneTimePasswordCredentialFromTtlv(long structure, long[] outCredential);
    public static native long oneTimePasswordCredentialTtlvView(long credential);
    public static native long oneTimePasswordCredentialIntoTtlv(long credential);

    public static native int usernameAndPasswordCredentialFromTtlv(
            long structure, long[] outCredential);
    public static native long usernameAndPasswordCredentialTtlvView(long credential);
    public static native long usernameAndPasswordCredentialIntoTtlv(long credential);

    public static native int hashedPasswordCredentialFromTtlv(
            long structure, long[] outCredential);
    public static native int hashedPasswordCredentialHashingAlgorithmRaw(
            long credential, long[] outPresentAndRaw);
    public static native long hashedPasswordCredentialEffectiveHashingAlgorithmRaw(long credential);
    public static native long hashedPasswordCredentialTtlvView(long credential);
    public static native long hashedPasswordCredentialIntoTtlv(long credential);

    public static native int hashedPasswordTimestampSequenceNew(
            boolean hasLastTimestamp, long lastTimestamp, long[] outSequence);
    public static native int hashedPasswordTimestampSequenceRecord(long sequence, long timestamp);
    public static native int hashedPasswordTimestampSequenceLastTimestamp(
            long sequence, long[] outPresentAndTimestamp);

    public static native int secretBytesCreate(byte[] data, long[] outSecret);
    public static native Object secretBytesWithBytes(long secret, Function<byte[], Object> callback);
    public static native org.kmipkit.ttlv.TtlvValue secretBytesIntoTtlvValue(long secret);
    public static native int secretTextCreate(byte[] utf8, long[] outSecret);
    public static native Object secretTextWithStr(long secret, Function<byte[], Object> callback);
    public static native org.kmipkit.ttlv.TtlvValue secretTextIntoTtlvValue(long secret);

    public static native void release(int handleKind, long handle);

    public static native long extensionIdentityCreate(String vendorIdentifier, String name, String version);
    public static native long compatibilityCreate(int kmipMinMajor, int kmipMinMinor,
            int kmipMaxMajor, int kmipMaxMinor, String kmipkitMinimum, String kmipkitMaximum);
    public static native long ttlvPathCreate(long firstTag);
    public static native long ttlvPathWithChildTag(long path, long tag);
    public static native long discriminatorCreate(long path, long scalarValue);
    public static native long extensionSchemaScalar(int itemType);
    public static native long extensionSchemaStructure(long[] children, long[] orderConstraints,
            boolean preserveUndeclaredChildren);
    public static native long extensionChildRuleRequired(long tag, long schema);
    public static native long extensionChildRuleOptional(long tag, long schema);
    public static native long extensionChildRuleRepeated(long tag, long schema);
    public static native long extensionOrderConstraintCreate(long beforeTag, long afterTag);
    public static native long extensionSchemaMinimumLength(long schema, long value);
    public static native long extensionSchemaMaximumLength(long schema, long value);
    public static native long extensionSchemaSignedRange(long schema, long minimum, long maximum);
    public static native long extensionSchemaUnsignedRange(long schema, long minimum, long maximum);
    public static native long extensionSchemaAllowedEnumeration(long schema, int value);
    public static native long extensionSchemaAllowedBitMask(long schema, int value);
    public static native long extensionSchemaRequiredBitMask(long schema, int value);
    public static native long extensionDefinitionCreate(long identity, long compatibility,
            long discriminator, long schema);
    public static native long extensionDefinitionValidate(long definition, long value, long[] codecLimits);
    public static native long clientConfigurationCreate(long registry);
    public static native long clientConfigurationWithWireEncoding(long configuration, int encoding);
    public static native long clientConfigurationWithStrictEndpointRole(long config);
    public static native long serverRequestDispatcherCreateStrictEndpointRole();
    public static native long clientConfigurationWithServerHashedPasswordSecrets(
            long configuration, byte[] s1, byte[] s2);
    public static native long clientReverseEndpointRole(long client, long[] limits, long[] timeouts)
            throws ClientOperationException;

    public static native long clientConfigurationWithProtocolVersion(
            long configuration, int major, int minor);
    public static native int clientConfigurationWireEncoding(long configuration);
    public static native long clientConfigurationExtensionRegistry(long configuration);
    public static native long clientExtensionRegistryCreate(long[] definitions, long[] limits);
    public static native long clientExtensionRegistryInspect(long registry, String vendorIdentifier,
            long value, long[] codecLimits);
    public static native long clientExtensionRegistryDefinitionCount(long registry);
    public static native long clientExtensionRegistryDefinitionAt(long registry, long index);
    public static native long clientExtensionRegistryValidate(long registry, long identity,
            long value, long[] codecLimits);
    public static native long clientRequestMessageExtensionCreate(long registeredValue,
            boolean criticalityIndicator);
    public static native long clientBatchItemWithExtension(long item, long requestExtension);
    public static native long clientBatchItemDiscoverVersions();
    public static native long clientBatchItemDiscoverVersionsWithVersions(int[] majors, int[] minors);
    public static native long clientBatchItemOperation(long item);
    public static native long clientBatchItemPing();
    public static native long symmetricKeyBuilderCreate();
    public static native void symmetricKeyBuilderSetAlgorithm(long builder, long algorithm);
    public static native void symmetricKeyBuilderSetLength(long builder, int length);
    public static native void symmetricKeyBuilderSetUsageMask(long builder, int usageMask);
    public static native void symmetricKeyBuilderSetName(long builder, String name);
    public static native long symmetricKeyBuilderBuildBatchItem(long builder);
    public static native long kmip30OperationBuilderCreate(int operation, long attributes,
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            @Nullable byte[] ciphertext);
    public static native long kmip30CreateCredentialBuilderCreate(long attributes, long credentialObject);
    public static native long createCredentialObjectCertificate(long certificateItem);
    public static native long createCredentialObjectPassword(@Nullable byte[] password,
            @Nullable byte[] passwordSalt, boolean hasSaltAlgorithm, long saltAlgorithm,
            @Nullable byte[] saltedPassword, boolean hasIterationCount, int iterationCount);
    public static native long createCredentialObjectDevice(@Nullable byte[] serial,
            @Nullable byte[] identifier, @Nullable byte[] network, @Nullable byte[] machine,
            @Nullable byte[] media);
    public static native long createCredentialObjectHashedPassword(boolean hasHashingAlgorithm,
            long hashingAlgorithm, byte[] hashedUsernamePassword, byte[] hashedPasswordUsername);
    public static native long createCredentialObjectOneTimePassword(long algorithm,
            boolean hasDigest, long digest, @Nullable byte[] serial, @Nullable byte[] seed,
            boolean hasInterval, long interval, boolean hasDigits, int digits);
    public static native void kmip30OperationBuilderSetAttributes(long builder, long attributes);
    public static native void kmip30OperationBuilderSetCryptographicParameters(
            long builder, long parameters);
    public static native void kmip30OperationBuilderSetDeactivationReason(long builder, long reason);
    public static native void kmip30OperationBuilderSetDeactivationReasonTyped(
            long builder, long code, @Nullable byte[] message);
    public static native void kmip30OperationBuilderSetDeactivationDate(long builder, long unixSeconds);
    public static native void kmip30OperationBuilderSetAsynchronousIndicator(long builder, long value);
    public static native void kmip30OperationBuilderValidate(long builder);
    public static native long kmip30OperationBuilderBuildBatchItem(long builder);
    public static native void symmetricKeyBuilderAddAttributeItem(long builder, long item);
    public static native void symmetricKeyBuilderAddCataloguedAttribute(long builder, int tag, long value);
    public static native void symmetricKeyBuilderAddVendorAttribute(
            long builder, String vendor, String name, long valueItem);
    public static native long clientBatchItemQuery(int[] functions, @Nullable byte[][] objectGroups);
    public static native long clientBatchItemQueryWithLimits(
            int[] functions, @Nullable byte[][] objectGroups, long[] codecLimits);
    public static native long clientBatchItemCreate(long objectType, long attributes, long protectionStorageMasks);
    public static native long clientBatchItemCreateGroup(long payload);
    public static native long clientBatchItemObliterate(long payload);
    public static native long clientBatchItemCreateUser(long payload);
    public static native long clientBatchItemCreateCredential(long payload);
    public static native long clientBatchItemDeactivate(long payload);
    public static native long clientBatchItemEncapsulate(long payload);
    public static native long clientBatchItemDecapsulate(long payload);
    public static native long clientBatchItemCreateKeyPair(long commonAttributes, long privateKeyAttributes,
            long publicKeyAttributes, long commonProtectionStorageMasks,
            long privateProtectionStorageMasks, long publicProtectionStorageMasks);
    public static native long clientBatchItemCreateKeyPairV2(long commonAttributes, long privateKeyAttributes,
            long publicKeyAttributes, long commonProtectionStorageMasks,
            long privateProtectionStorageMasks, long publicProtectionStorageMasks,
            @Nullable byte[] seed);
    public static native long clientBatchItemCreateSplitKey(long objectType, int parts, int threshold,
            long method, int identifierKind, byte[] identifierText, long identifierNumber,
            byte[] primeFieldSize, long attributes, long protectionStorageMasks);
    public static native long clientBatchItemCertify(int identifierKind, @Nullable byte[] identifierText,
            long identifierNumber, boolean hasCertificateRequestType, long certificateRequestType,
            @Nullable byte[] certificateRequestValue, long attributes, long protectionStorageMasks);
    public static native long clientBatchItemRecertify(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber,
            int certificateRequestIdentifierKind, @Nullable byte[] certificateRequestIdentifierText,
            long certificateRequestIdentifierNumber, boolean hasCertificateRequestType,
            long certificateRequestType, @Nullable byte[] certificateRequestValue,
            boolean hasOffset, long offset, long attributes, long protectionStorageMasks);
    public static native long clientBatchItemRekey(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber,
            boolean hasOffset, long offset, long attributes, long protectionStorageMasks);
    public static native long clientBatchItemRekeyKeyPair(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber, boolean hasOffset, long offset,
            long commonAttributes, long privateKeyAttributes, long publicKeyAttributes,
            long commonProtectionStorageMasks, long privateProtectionStorageMasks,
            long publicProtectionStorageMasks);
    public static native long clientBatchItemReprovision(long certificateRequest, long certificate);
    public static native long clientBatchItemRngRetrieve(int dataLength);
    public static native long clientBatchItemRngSeed(@Nullable byte[] data);
    public static native long clientBatchItemCheck(int identifierKind, @Nullable byte[] identifierText,
            long identifierNumber, boolean hasUsageLimitsCount, long usageLimitsCount,
            boolean hasCryptographicUsageMask, int cryptographicUsageMask,
            boolean hasLeaseTime, long leaseTime);
    public static native long clientBatchItemDelegatedLogin(long rights, int leaseTimeKind,
            long leaseTimeValue, boolean hasRequestCount, int requestCount, long usageLimits);
    public static native long clientBatchItemLogin(int leaseTimeKind, long leaseTimeValue,
            boolean hasRequestCount, int requestCount, long usageLimits);
    public static native long clientBatchItemLogout(long ticket);
    public static native long clientBatchItemGetUsageAllocation(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber, long usageLimitsCount);
    public static native long clientBatchItemActivate(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber);
    public static native long clientBatchItemArchive(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber);
    public static native long clientBatchItemDestroy(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber);
    public static native long clientBatchItemRecover(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber);
    public static native long clientBatchItemObtainLease(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber);
    public static native long clientBatchItemImport(int identifierKind, byte[] identifierText,
            long identifierNumber, long objectType, boolean hasReplaceExisting,
            boolean replaceExisting, boolean hasKeyWrapType, long keyWrapType,
            long attributes, long anyObject);
    public static native long splitKeyReferenceCreate(int identifierKind, byte[] identifierText,
            long identifierNumber, long splitKeyThreshold);
    public static native long clientBatchItemJoinSplitKey(long objectType, long[] references,
            boolean hasSecretDataType, long secretDataType, long attributes,
            long protectionStorageMasks);
    public static native long clientBatchItemGet(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber,
            boolean hasKeyFormatType, long keyFormatType,
            boolean hasKeyWrapType, long keyWrapType,
            boolean hasKeyCompressionType, long keyCompressionType,
            long keyWrappingSpecification);
    public static native long clientBatchItemLocate(
            boolean hasMaximumItems, int maximumItems,
            boolean hasOffsetItems, int offsetItems,
            boolean hasStorageStatusMask, long storageStatusMask,
            boolean hasObjectGroupMember, long objectGroupMember,
            long attributes);
    public static native long clientBatchItemLocateV2(
            boolean hasMaximumItems, int maximumItems,
            boolean hasOffsetItems, int offsetItems,
            boolean hasStorageStatusMask, long storageStatusMask,
            boolean hasObjectGroupMember, long objectGroupMember,
            boolean hasObjectClassMask, long objectClassMask,
            long attributes);
    public static native long clientBatchItemGetConstraints();
    public static native long clientBatchItemGetAttributeList(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber);
    public static native long clientBatchItemGetAttributes(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber, int[] referenceKinds,
            long[] referenceTags, byte[][] vendorIdentifications, byte[][] attributeNames);
    public static native long clientBatchItemAddAttribute(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long newAttribute);
    public static native long clientBatchItemAdjustAttribute(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            int referenceKind, long referenceTag, @Nullable byte[] vendorIdentification,
            @Nullable byte[] attributeName, long adjustmentType, long adjustmentValue);
    public static native long clientBatchItemDeleteAttribute(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long currentAttribute, int referenceKind, long referenceTag,
            @Nullable byte[] vendorIdentification, @Nullable byte[] attributeName);
    public static native long clientBatchItemModifyAttribute(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long currentAttribute, long newAttribute);
    public static native long clientBatchItemSetAttribute(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long newAttribute);
    public static native long clientBatchItemSetConstraints(long constraints);
    public static native long clientBatchItemSetDefaults(long defaultsInformation);
    public static native long clientBatchItemInterop(long interopFunction, byte[] interopIdentifier);
    public static native long clientBatchItemPkcs11(
            long function, long interfaceStructure, byte[] correlationValue, long inputParameters);
    public static native long clientBatchItemPkcs11WithExtensions(
            long function, long interfaceStructure, byte[] correlationValue, long inputParameters,
            long[] payloadExtensions);
    public static native long clientBatchItemLog(byte[] logMessage);
    public static native long clientBatchItemValidate(long[] certificates,
            int[] identifierKinds, byte[][] identifierTexts, long[] identifierNumbers,
            long[] payloadExtensions,
            boolean hasValidityDate, long validityDate);
    public static native long clientBatchItemExport(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber,
            boolean hasKeyFormatType, long keyFormatType,
            boolean hasKeyWrapType, long keyWrapType,
            boolean hasKeyCompressionType, long keyCompressionType,
            long keyWrappingSpecification);
    public static native long clientBatchItemDeriveKey(long objectType, int[] identifierKinds,
            byte[][] identifierTexts, long[] identifierNumbers, long derivationMethod,
            long derivationParameters, long attributes);
    public static native long clientBatchItemDeriveKeyWithIdPlaceholder(
            long objectType, long derivationMethod, long derivationParameters, long attributes);
    public static native long clientBatchItemEncrypt(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] ivCounterNonce,
            @Nullable byte[] correlationValue, int initIndicator, int finalIndicator,
            @Nullable byte[] authenticatedEncryptionAdditionalData);
    public static native long clientBatchItemDecrypt(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] ivCounterNonce,
            @Nullable byte[] authenticatedEncryptionTag, @Nullable byte[] correlationValue,
            int initIndicator, int finalIndicator,
            @Nullable byte[] authenticatedEncryptionAdditionalData);
    public static native long clientBatchItemHash(
            long parameters, long data, @Nullable byte[] correlationValue,
            int initIndicator, int finalIndicator);
    public static native long clientBatchItemMac(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] correlationValue,
            int initIndicator, int finalIndicator);
    public static native long clientBatchItemMacVerify(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] macData, @Nullable byte[] correlationValue,
            int initIndicator, int finalIndicator);
    public static native long clientBatchItemSign(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] digestedData, @Nullable byte[] correlationValue,
            int initIndicator, int finalIndicator);
    public static native long clientBatchItemSignV2(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] digestedData, @Nullable byte[] correlationValue,
            int initIndicator, int finalIndicator, int deterministic, @Nullable byte[] contextString,
            int externalMu, @Nullable byte[] random);
    public static native long clientBatchItemSignatureVerify(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] digestedData, @Nullable byte[] signatureData,
            @Nullable byte[] correlationValue, int initIndicator, int finalIndicator);
    public static native long clientBatchItemSignatureVerifyV2(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long parameters, long data, @Nullable byte[] digestedData, @Nullable byte[] signatureData,
            @Nullable byte[] correlationValue, int initIndicator, int finalIndicator,
            int deterministic, @Nullable byte[] contextString, int externalMu,
            @Nullable byte[] random);
    public static native long registerRequestCreate(int objectType, long attributes, long object);
    public static native long registerRequestWithOpaqueObjectContext(long request, int context);
    public static native long registerRequestWithProtectionStorageMasks(long request, long masks);
    public static native long clientBatchItemRegister(long request);
    public static native long clientBatchItemCancelFromRequest(long request);
    public static native long clientBatchItemPollFromRequest(long request);
    public static native long clientBatchItemProcessFromRequest(long request);
    public static native long clientBatchItemQueryAsyncRequestsFromRequest(long request);
    public static native long clientBatchItemCreateGroupFromAttributes(long attributes);
    public static native long clientBatchItemCreateUserFromAttributes(long attributes);
    public static native long clientBatchItemObliterateFromIdentifier(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber);
    public static native long clientBatchItemDeactivateFromFields(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long deactivationReason, boolean hasDeactivationDate, long deactivationDate);
    public static native long clientBatchItemCreateCredentialFromFields(
            int credentialType, long objectType, long attributes, long credentialObject);
    public static native long clientBatchItemEncapsulateFromFields(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            long cryptographicParameters, long attributes);
    public static native long clientBatchItemDecapsulateFromFields(
            int identifierKind, @Nullable byte[] identifierText, long identifierNumber,
            byte[] ciphertext, long cryptographicParameters, long attributes);
    public static native long cancelRequestCreate(byte[] correlationValue);
    public static native boolean withCancelRequestCorrelationValue(
            long request, Consumer<ByteBuffer> callback);
    public static native long cancelRequestToTtlvPayload(long request);
    public static native long pollRequestCreate(byte[] correlationValue);
    public static native long pollRequestCreateWithOriginalOperation(
            byte[] correlationValue, long originalOperation);
    public static native boolean withPollRequestCorrelationValue(
            long request, Consumer<ByteBuffer> callback);
    public static native long pollRequestToTtlvPayload(long request);
    public static native long processRequestCreate(byte[] correlationValue);
    public static native long processRequestToTtlvPayload(long request);
    public static native long attributeRequestCreate(
            int operation, int identifierKind, @Nullable byte[] identifierText,
            long identifierNumber, long currentAttribute, long newAttribute,
            int referenceKind, long referenceTag, @Nullable byte[] vendorIdentification,
            @Nullable byte[] attributeName, long adjustmentType, long adjustmentValue);
    public static native TtlvItem attributeRequestTtlvItem(
            int operation, long request, int field);
    public static native TtlvValue attributeRequestTtlvValue(int operation, long request);
    public static native long attributeRequestToTtlvPayload(int operation, long request);
    public static native long clientBatchItemFromAttributeRequest(int operation, long request);
    public static native long attributeSetTryNew(long items);
    public static native long typedAttributeFromItem(int expectedTag, long item);
    public static native long typedAttributeFromValue(int expectedTag, long value);
    public static native long typedAttributeValue(int expectedTag, long item);
    public static native long managedObjectFromItem(int objectType, long item);
    public static native long managedObjectFromFields(int objectType, long[] fields);
    public static native long keyBlockFromItem(long item);
    public static native long keyBlockFromFields(long[] fields);
    public static native long keyValueFromItem(int formatRaw, long item);
    public static native long keyValueFromFields(int formatRaw, long[] fields);
    public static native long keyMaterialFromItem(int formatRaw, long item);
    public static native long keyMaterialFromFields(int formatRaw, long[] fields);
    public static native long keyWrappingDataFromItem(long item);
    public static native long keyWrappingDataFromFields(long[] fields);
    public static native long managedValueFieldRead(
            int ownerKind, int contextRaw, long item, int fieldTag, int readKind,
            byte[] outBytes, long[] outByteLength);
    public static native long managedValueFieldItemRead(
            int ownerKind, int contextRaw, long item, int fieldTag);
    public static native void attributeSetTryPush(long attributes, long item);
    public static native void attributeSetTryPushTyped(
            long attributes, int expectedTag, long item);
    public static native long attributeSetTypedCount(long attributes, int expectedTag);
    public static native TypedAttribute attributeSetTypedAt(
            long attributes, StandardAttribute attribute, long occurrence);
    public static native long attributeSetAsItems(long attributes);
    public static native long attributeSetLen(long attributes);
    public static native boolean attributeSetIsEmpty(long attributes);
    public static native long attributeSetIntoItems(long attributes);
    public static native long queryAsyncRequestsRequestCreate();
    public static native long queryAsyncRequestsRequestWithCorrelationValues(
            long request, byte[][] values);
    public static native long queryAsyncRequestsRequestWithOperations(
            long request, long[] operations);
    public static native long queryAsyncRequestsRequestToTtlvPayload(long request);
    public static native long revocationReasonCreate(long rawCode, @Nullable byte[] message);
    public static native long revokeRequestCreate(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber, long reason,
            boolean hasCompromiseOccurrenceDate, long compromiseOccurrenceDate);
    public static native long revokeRequestCreateV2(int identifierKind,
            @Nullable byte[] identifierText, long identifierNumber, long reason,
            boolean hasCompromiseOccurrenceDate, long compromiseOccurrenceDate);
    public static native long clientBatchItemRevoke(long request);
    public static native long clientBatchItemWithUniqueBatchItemId(long item, byte[] id);
    public static native long clientBatchItemWithEphemeral(long item, long mode);
    public static native long clientBatchItemWithKmip30GroupCompatibility(
            long item, boolean allowLegacyObjectGroups);
    public static native @Nullable byte[] clientBatchItemUniqueBatchItemId(long item);
    public static native long clientBatchItemExtensionCount(long item);
    public static native long clientBatchItemExtensionIdentityAt(long item, long index);
    public static native boolean clientBatchItemExtensionCriticalityIndicatorAt(long item, long index);
    public static native long transportConfigCreate(int endpointKind, String endpoint, int endpointPort,
            int trustKind, int[] clientCertificateSources, int[] clientCertificateEncodings,
            byte[][] clientCertificates, int privateKeySource, int privateKeyEncoding,
            byte[] privateKey, int[] trustCertificateSources, int[] trustCertificateEncodings,
            byte[][] trustCertificates, int[] revocationListSources, int[] revocationListEncodings,
            byte[][] revocationLists, String tlsServerName, String targetUri, long[] timeouts,
            long maxRequestBytes);
    public static native long clientCreate(long extensionConfiguration, long transportConfiguration);
    public static native long clientBatchCreate();
    public static native void clientBatchAddItem(long batch, long item);
    public static native long clientBatchItemAt(long batch, long index);
    public static native void clientBatchSetAsynchronousIndicator(long batch, long indicator);
    public static native void clientBatchSetAuthentication(long batch, long authentication);
    public static native void clientBatchSetRequestTimestamp(long batch, long timestamp);
    public static native java.util.OptionalLong clientBatchRequestTimestamp(long batch);
    public static native void clientBatchSetOrderOption(long batch, boolean enabled);
    public static native void clientBatchSetProtocolVersion(long batch, int major, int minor);
    public static native void clientBatchAddErrorContinuationValue(long batch, long value);
    public static native void clientBatchSetClientCorrelationValue(long batch, byte[] value);
    public static native void clientBatchSetMaximumResponseSize(long batch, int value);
    public static native void clientBatchSetServerCorrelationValue(long batch, byte[] value);
    public static native void clientBatchSetAttestationCapableIndicator(long batch, boolean value);
    public static native void clientBatchAddAttestationType(long batch, long value);
    public static native long clientExecute(long client, long batch, long[] codecLimits);
    public static native long clientExecuteWithOptions(
            long client, long batch, long[] codecLimits, long[] requestTimeouts);
    public static native long clientExecuteWithEncoding(
            long client, long batch, long[] codecLimits, int encodingOverride);
    public static native long clientExecuteWithProfiles(
            long client, long batch, long[] codecLimits, String[] profileIds,
            long[] stateItemIndexes, String[] uniqueIdentifiers, int[] knownFields,
            int[] booleanValues, long[] usageLimitsTotals, long[] usageLimitsCounts,
            long[] requestTimeouts);
    public static native long clientExecutePoll(long client, byte[] correlationValue, long[] codecLimits);
    public static native long clientExecutePollWithOptions(
            long client, byte[] correlationValue, long[] codecLimits, long[] requestTimeouts);
    public static native long clientExecuteCancel(long client, byte[] correlationValue, long[] codecLimits);
    public static native long clientExecuteCancelWithOptions(
            long client, byte[] correlationValue, long[] codecLimits, long[] requestTimeouts);
    public static native long clientExecuteProcess(
            long client, byte[] correlationValue, boolean hasAsynchronousIndicator,
            long asynchronousIndicator, long[] codecLimits);
    public static native long clientExecuteProcessWithOptions(
            long client, byte[] correlationValue, boolean hasAsynchronousIndicator,
            long asynchronousIndicator, long[] codecLimits, long[] requestTimeouts);
    public static native long clientExecuteQueryAsyncRequests(
            long client, byte[][] correlationValues, long[] operations,
            boolean hasAsynchronousIndicator, long asynchronousIndicator, long[] codecLimits);
    public static native long clientExecuteQueryAsyncRequestsWithOptions(
            long client, byte[][] correlationValues, long[] operations,
            boolean hasAsynchronousIndicator, long asynchronousIndicator,
            long[] codecLimits, long[] requestTimeouts);
    public static native Object[] clientAsyncOperationOutcomeMetadataV1(long outcome);
    public static native boolean withClientAsyncOperationOutcomeCorrelationValue(
            long outcome, Consumer<ByteBuffer> callback);
    public static native long clientAsyncOperationOutcomeResponsePayloadTtlv(long outcome);
    public static native long clientAsyncOperationOutcomeExtensionCount(long outcome);
    public static native long clientAsyncOperationOutcomeExtensionTtlvAt(long outcome, long index);
    public static native long usageAllocationContextCreate(
            long itemResponse, long requestedUnits, long usageLimitsUnit);
    public static native long usageAllocationContextUsageLimitsUnit(long context);
    public static native long usageAllocationContextAllocatedUnits(long context);
    public static native long usageAllocationContextAvailableUnits(long context);
    public static native long usageAllocationContextReservedUnits(long context);
    public static native Object[] usageAllocationContextUniqueIdentifier(long context);
    public static native long clientExecuteGuardedProtectionItem(
            long client, long context, long item, long cost, long[] codecLimits);
    public static native long clientExecuteGuardedProtectionItemWithAsynchronousIndicator(
            long client, long context, long item, long cost, long asynchronousIndicator,
            long[] codecLimits);
    public static native long clientBatchResponseItemCount(long response);
    public static native long clientBatchResponseItemAt(long response, long index);
    public static native long[] clientBatchItemResponseMetadata(long itemResponse);
    public static native Object[] clientBatchItemResponseMetadataV2(long itemResponse);
    public static native @Nullable byte[] clientBatchItemResponseUniqueBatchItemId(long itemResponse);
    public static native long clientBatchItemResponseExtensionCount(long itemResponse);
    public static native long clientBatchItemResponseExtensionTtlvAt(long itemResponse, long index);
    public static native @Nullable byte[] clientBatchItemResponsePendingCorrelationValue(long itemResponse);
    public static native Object[] clientBatchItemResponseKmip30Identifier(long itemResponse);
    public static native @Nullable byte[] clientBatchItemResponseEncapsulateData(long itemResponse);
    public static native @Nullable long[] clientBatchItemResponseDiscoverVersionsSupportedVersions(
            long itemResponse);
    public static native Object[] clientBatchItemResponseCreate(long itemResponse);
    public static native Object[] clientBatchItemResponseCertify(long itemResponse);
    public static native Object[] clientBatchItemResponseRecertify(long itemResponse);
    public static native Object[] clientBatchItemResponseRekey(long itemResponse);
    public static native Object[] clientBatchItemResponseRekeyKeyPair(long itemResponse);
    public static native Object[] clientBatchItemResponseReprovision(long itemResponse);
    public static native Object[] clientBatchItemResponseReprovisionTtlv(long itemResponse);
    public static native Object[] clientBatchItemResponseRegister(long itemResponse);
    public static native Object[] clientBatchItemResponseRevoke(long itemResponse);
    public static native Object[] clientBatchItemResponseRngRetrieve(long itemResponse);
    public static native Object[] clientBatchItemResponseRngSeed(long itemResponse);
    public static native Object[] clientBatchItemResponseActivate(long itemResponse);
    public static native Object[] clientBatchItemResponseArchive(long itemResponse);
    public static native Object[] clientBatchItemResponseDestroy(long itemResponse);
    public static native Object[] clientBatchItemResponseRecover(long itemResponse);
    public static native Object[] clientBatchItemResponseCheck(long itemResponse);
    public static native Object[] clientBatchItemResponseDelegatedLogin(long itemResponse);
    public static native Object[] clientBatchItemResponseLogin(long itemResponse);
    public static native long[] clientBatchItemResponseLogout(long itemResponse);
    public static native Object[] clientBatchItemResponseGetUsageAllocation(long itemResponse);
    public static native Object[] clientBatchItemResponseObtainLease(long itemResponse);
    public static native Object[] clientBatchItemResponseImport(long itemResponse);
    public static native Object[] clientBatchItemResponseJoinSplitKey(long itemResponse);
    public static native Object[] clientBatchItemResponseGet(long itemResponse);
    public static native Object[] clientBatchItemResponseEphemeralIdentifiers(long itemResponse);
    public static native Object[] clientBatchItemResponseLocate(long itemResponse);
    public static native Object[] clientBatchItemResponseGetConstraints(long itemResponse);
    public static native Object[] clientBatchItemResponseGetAttributeList(
            long itemResponse, long maxElements, long maxMessageBytes);
    public static native Object[] clientBatchItemResponseGetAttributes(long itemResponse);
    public static native Object[] clientBatchItemResponseAddAttribute(long itemResponse);
    public static native Object[] clientBatchItemResponseAdjustAttribute(long itemResponse);
    public static native Object[] clientBatchItemResponseDeleteAttribute(long itemResponse);
    public static native Object[] clientBatchItemResponseModifyAttribute(long itemResponse);
    public static native Object[] clientBatchItemResponseSetAttribute(long itemResponse);
    public static native Object[] clientBatchItemResponseSetConstraints(long itemResponse);
    public static native Object[] clientBatchItemResponseSetDefaults(long itemResponse);
    public static native Object[] clientBatchItemResponseValidate(long itemResponse);
    public static native long[] clientBatchItemResponsePing(long itemResponse);
    public static native Object[] clientBatchItemResponseQueryTtlv(long itemResponse);
    public static native long[] clientBatchItemResponseQueryFieldCount(long itemResponse);
    public static native long[] clientBatchItemResponseQueryFieldAt(long itemResponse, long index);
    public static native org.kmipkit.credentials.SecretBytes clientBatchItemResponseTtlvHex(long itemResponse, long[] limits);
    public static native org.kmipkit.credentials.SecretBytes clientBatchItemResponseJson(long itemResponse, long[] limits);
    public static native org.kmipkit.credentials.SecretBytes clientBatchItemResponseXml(long itemResponse, long[] limits);
    public static native byte[] clientBatchItemResponseWireBytes(long itemResponse);
    public static native Object[] clientBatchItemResponseRawTtlv(long itemResponse);
    public static native long clientBatchItemResponseHeaderTtlv(long itemResponse);
    public static native Object[] clientBatchItemResponseInterop(long itemResponse);
    public static native Object[] clientBatchItemResponsePkcs11(long itemResponse);
    public static native Object[] clientBatchItemResponseLog(long itemResponse);
    public static native Object[] clientBatchItemResponseExport(long itemResponse);
    public static native Object[] clientBatchItemResponseDeriveKey(long itemResponse);
    public static native Object[] clientBatchItemResponseCreateKeyPair(long itemResponse);
    public static native Object[] clientBatchItemResponseCreateSplitKey(long itemResponse);
    public static native Object[] clientBatchItemResponseHash(long itemResponse);
    public static native Object[] clientBatchItemResponseMac(long itemResponse);
    public static native Object[] clientBatchItemResponseMacVerify(long itemResponse);
    public static native Object[] clientBatchItemResponseSign(long itemResponse);
    public static native Object[] clientBatchItemResponseSignatureVerify(long itemResponse);
    public static native Object[] clientBatchItemResponseDecrypt(long itemResponse);
    public static native Object[] clientBatchItemResponseEncrypt(long itemResponse);
    public static native Object[] clientBatchItemResponseCreateGroup(long itemResponse);
    public static native Object[] clientBatchItemResponseCreateUser(long itemResponse);
    public static native Object[] clientBatchItemResponseCreateCredential(long itemResponse);
    public static native long[] clientBatchItemResponseObliterate(long itemResponse);
    public static native Object[] clientBatchItemResponseDeactivate(long itemResponse);
    public static native Object[] clientBatchItemResponseEncapsulate(long itemResponse);
    public static native Object[] clientBatchItemResponseDecapsulate(long itemResponse);
    public static native long extensionInformationCreate(String extensionName);
    public static native long extensionInformationWithTag(long information, int tag);
    public static native long extensionInformationWithType(long information, int type);
    public static native long extensionInformationWithEnumeration(long information, int enumeration);
    public static native long extensionInformationWithAttribute(long information, boolean attribute);
    public static native long extensionInformationWithParentStructureTag(long information, int tag);
    public static native long extensionInformationWithDescription(long information, String description);
    public static native long extensionInformationToTtlv(long information);
    public static native long extensionDefinitionWithInformation(long definition, long information);
    public static native long extensionDefinitionInformation(long definition);
    public static native long clientExtensionRegistryDefinitionForIdentity(long registry, long identity);
    public static native boolean extensionRecognitionIsRecognized(long recognition);
    public static native long extensionRecognitionValidatedValue(long recognition);
    public static native long extensionRecognitionGenericValue(long recognition);
    public static native long validatedExtensionValueIdentity(long value);
    public static native long validatedExtensionValueGenericValue(long value);
    public static native long validatedExtensionValueValueAt(long value, long path);
    public static native String extensionIdentityVendorIdentifier(long identity);
    public static native String extensionIdentityName(long identity);
    public static native String extensionIdentityVersion(long identity);
    public static native long rawTagCreate(int raw);
    public static native int rawTagValue(long rawTag);
    public static native long rawTagChecked(long rawTag);
    public static native int tagValue(long tag);
    public static native long ttlvValueInteger(int value);
    public static native long ttlvValueLongInteger(long value);
    public static native long ttlvValueEnumeration(long value);
    public static native long ttlvValueBoolean(boolean value);
    public static native long ttlvValueDateTime(long value);
    public static native long ttlvValueInterval(long value);
    public static native long ttlvValueDateTimeExtended(long value);
    public static native long ttlvValueBigInteger(byte[] value, long[] codecLimits);
    public static native long ttlvValueTextString(byte[] value, long[] codecLimits);
    public static native long ttlvValueByteString(byte[] value, long[] codecLimits);
    public static native long ttlvValueStructure(long structure, long[] codecLimits);
    public static native long ttlvStructureCreate();
    public static native long ttlvItemCreate(long tag, long value, long[] codecLimits);
    public static native long ttlvStructureWithItem(long structure, long item, long[] codecLimits);
    public static native long ttlvStructureView(long structure);
    public static native long ttlvStructureViewItemAt(long structureView, long index);
    public static native long ttlvItemViewValue(long itemView);
    public static native long ttlvValueView(long value);
    public static native long ttlvValueViewStructure(long valueView);
    public static native int ttlvItemViewTag(long itemView);
    public static native int ttlvItemViewType(long itemView);
    public static native int ttlvValueViewType(long valueView);
    public static native int ttlvValueViewInteger(long valueView);
    public static native long ttlvValueViewLongInteger(long valueView);
    public static native long ttlvValueViewEnumeration(long valueView);
    public static native boolean ttlvValueViewBoolean(long valueView);
    public static native long ttlvValueViewDateTime(long valueView);
    public static native long ttlvValueViewInterval(long valueView);
    public static native long ttlvValueViewDateTimeExtended(long valueView);
    public static native long ttlvValueViewByteLength(long valueView);
    public static native short ttlvValueViewByteAt(long valueView, long index);
    public static native byte[] ttlvValueViewBytes(long valueView);
    public static native long ttlvStructureViewItemCount(long structureView);
    public static native long[] requestMessageFromTtlv(long structure);
    public static native long requestMessageTtlv(long message);
    public static native long requestMessageHeader(long message);
    public static native long requestHeaderViewTtlv(long header);
    public static native int[] requestHeaderViewProtocolVersion(long header);
    public static native int requestHeaderViewBatchCount(long header);
    public static native long requestMessageBatchItemCount(long message);
    public static native long requestMessageBatchItemAt(long message, long index);
    public static native long requestBatchItemViewTtlv(long item);
    public static native long[] requestBatchItemViewOperation(long item);
    public static native long requestBatchItemExtensionCount(long item);
    public static native long requestBatchItemExtensionAt(long item, long extensionIndex);
    public static native long[] responseMessageFromTtlv(long structure);
    public static native long responseMessageTtlv(long message);
    public static native long responseMessageHeader(long message);
    public static native long responseHeaderViewTtlv(long header);
    public static native int[] responseHeaderViewProtocolVersion(long header);
    public static native long responseHeaderViewTimeStamp(long header);
    public static native int responseHeaderViewBatchCount(long header);
    public static native long responseMessageBatchItemCount(long message);
    public static native long responseMessageBatchItemAt(long message, long index);
    public static native long responseBatchItemViewTtlv(long item);
    public static native long[] responseBatchItemViewOperation(long item);
    public static native long[] responseBatchItemViewResultStatus(long item);
    public static native long responseBatchItemExtensionCount(long item);
    public static native long responseBatchItemExtensionAt(long item, long extensionIndex);
    public static native long messageExtensionViewTtlv(long extension);
    public static native long codecLimitsCreate(long maxMessageBytes, long maxStructureDepth, long maxElements);

    public static native long profileReadinessCreate(
            String profileId, String[] requirementIds, boolean[] passed);
    public static native String[] profileReadinessView(long readiness);
    public static native String[] profileReadinessBlockerAt(long readiness, long index);
    public static native void profileReadinessRelease(long readiness);
    public static native long profileCatalogTableCount(int table);
    public static native String[] profileCatalogRow(int table, long index);
    public static native long profileCatalogRelationCount(int table, long rowIndex, int relation);
    public static native String[] profileCatalogRelationRow(
            int table, long rowIndex, int relation, long relationIndex);

    public static native long profileValidationSelectionValidate(String[] profileIds);
    public static native long profileValidationResultProfileIdCount(long result);
    public static native String profileValidationResultProfileIdAt(long result, long index);
    public static native long profileValidationResultRequirementIdCount(long result);
    public static native String profileValidationResultRequirementIdAt(long result, long index);
    public static native void profileValidationResultValidateTransport(long result, int transport);
    public static native void profileValidationResultValidateRequest(long result, long request);
    public static native void profileValidationResultValidateRequestWithContext(
            long result, long request, long[] itemIndexes, String[] uniqueIdentifiers,
            int[] knownFields, int[] booleanValues, long[] usageLimitsTotals,
            long[] usageLimitsCounts);
    public static native void profileValidationResultValidateResponse(
            long result, long request, long response);
    public static native void profileValidationResultValidateResponseWithContext(
            long result, long request, long response, long[] itemIndexes,
            String[] uniqueIdentifiers, int[] knownFields, int[] booleanValues,
            long[] usageLimitsTotals, long[] usageLimitsCounts);
    public static native void profileValidationResultRelease(long result);

    // TTLV 3.0 primitive constructors
    public static native long ttlvValueIdentifier(byte[] value, long[] limits);
    public static native long ttlvValueReference(byte[] value, long[] limits);
    public static native long ttlvValueNameReference(byte[] value, long[] limits);

    // Framing batch counts and ephemeral
    public static native int requestHeaderViewWireBatchCount(long rawHeader);
    public static native int responseHeaderViewWireBatchCount(long rawHeader);
    public static native long requestBatchItemViewEphemeralMode(long rawItem);
    public static native boolean requestBatchItemViewIsEphemeral(long rawItem);

    // CryptographicParameters v2
    public static native long cryptographicParametersFromFieldsV2(
            boolean[] present, long[] values, byte[] pSource,
            byte[] contextString, byte[] seed, byte[] inputKeyMaterial);
    public static native byte[][] cryptographicParametersReadFieldsV2(
            long rawParameters, boolean[] outPresent, long[] outValues);

    // CryptographicParameters v3
    public static native long cryptographicParametersFromFieldsV3(
            boolean[] present, long[] values, byte[] pSource,
            byte[] contextString, byte[] seed, byte[] inputKeyMaterial, byte[] random);
    public static native byte[][] cryptographicParametersReadFieldsV3(
            long rawParameters, boolean[] outPresent, long[] outValues);

    // Link Normalizer
    public static native long linkNormalizerV2ToV3(long rawItem);
    public static native long linkNormalizerV3ToV2(long rawItem);

    // Version Gate
    public static native boolean versionGateValidateOperation(int major, int minor, long operation);
    public static native boolean versionGateValidateTag(int major, int minor, long tag);
    public static native boolean versionGateValidateAttributeMutation(int major, int minor, long attributeTag);
    public static native int[] versionGateOperationSpan(long operation);
    public static native int[] versionGateTagSpan(long tag);

    // NIST Key Lifecycle
    public static native boolean nistKeyLifecycleCanOriginate(long stateEnum);
    public static native boolean nistKeyLifecycleCanProcess(long stateEnum);

    // Lease Context
    public static native long leaseContextCreate(
            int uidKind, byte[] uidText, long uidNumber, long obtainedAtUnixSecs, long leaseTimeSecs);
    public static native org.kmipkit.extensions.UniqueIdentifier leaseContextUniqueIdentifier(long rawContext);
    public static native long leaseContextExpiresAt(long rawContext);
    public static native boolean leaseContextIsExpired(long rawContext, long currentTimeUnixSecs);
    public static native void leaseContextCheckValid(long rawContext, long currentTimeUnixSecs);

    // Client SetEndpointRole
    public static native long clientBatchItemSetEndpointRole(long endpointRole, byte[] vendorIdentification);
    public static native Object[] clientBatchItemResponseSetEndpointRole(long rawResponse);
    public static native long clientSetEndpointRole(long rawClient, long endpointRole, byte[] vendorIdentification, long[] limits);
    public static native long clientSetEndpointRoleWithOptions(
            long rawClient, long endpointRole, byte[] vendorIdentification, long[] limits, long[] requestOptions);

    // S2C Listener, Connection, Session, Batch, Dispatcher
    public static native long clientListenerBindRawTls(
            String bindHost, int bindPort, int flags,
            byte[][] serverCerts, int serverCertsEncoding,
            byte[] serverPrivateKey, int serverPrivateKeyEncoding,
            byte[][] trustCerts, int trustCertsEncoding,
            long readTimeoutMs, long writeTimeoutMs, long maxRequestBytes);
    public static native long clientListenerBindHttps(
            String bindHost, int bindPort, int flags,
            byte[][] serverCerts, int serverCertsEncoding,
            byte[] serverPrivateKey, int serverPrivateKeyEncoding,
            byte[][] trustCerts, int trustCertsEncoding,
            long readTimeoutMs, long writeTimeoutMs, long maxRequestBytes);
    public static native long clientListenerBindWithOptions(
            boolean https, String bindHost, int bindPort, int flags,
            byte[][] serverCerts, int serverCertsEncoding,
            byte[] serverPrivateKey, int serverPrivateKeyEncoding,
            byte[][] trustCerts, int trustCertsEncoding,
            long readTimeoutMs, long writeTimeoutMs, long maxRequestBytes,
            String targetPath, byte[][] revocationLists, int revocationListsEncoding, int wireEncoding);
    public static native void clientListenerSetExtensionRegistry(long listener, long registry);
    public static native int clientListenerGetPort(long rawListener);
    public static native long clientListenerAccept(long rawListener, long timeoutMs);

    public static native long clientListenerConnectionRecvBatch(long rawConnection, long[] limits, long timeoutMs);
    public static native void clientListenerConnectionSendResponse(long rawConnection, long rawResponse, long timeoutMs);
    public static native long clientListenerConnectionIntoRoleReversed(long rawConnection);
    public static native void clientListenerConnectionClose(long rawConnection);

    public static native void roleReversedSessionSetHashedPassword(
            long rawSession, byte[] username, long algorithm, byte[] s1, byte[] s2, boolean required);
    public static native long roleReversedSessionResumeClient(long rawSession, long[] limits, long timeoutMs);
    public static native void serverRequestDispatcherSetHashedPassword(
            long dispatcher, byte[] username, long algorithm, byte[] s1, byte[] s2, boolean required);
    public static native long roleReversedSessionRecvBatch(long rawSession, long[] limits, long timeoutMs);
    public static native void roleReversedSessionSendResponse(long rawSession, long rawResponse, long timeoutMs);
    public static native void roleReversedSessionSetExtensionRegistry(long rawSession, long rawRegistry);
    public static native long roleReversedSessionSendDiscoverVersions(
            long rawSession, int major, int minor, int[] protocolVersions, long[] limits, long timeoutMs);
    public static native long roleReversedSessionSendNotify(
            long rawSession, int major, int minor,
            int uidKind, byte[] uidText, long uidNumber,
            long rawAttributes,
            int[] refKinds, long[] refTags, byte[][] refVendors, byte[][] refNames,
            long[] limits, long timeoutMs);
    public static native long roleReversedSessionSendPut(
            long rawSession, int major, int minor, long putFunction,
            int uidKind, byte[] uidText, long uidNumber,
            int replacedUidKind, byte[] replacedUidText, long replacedUidNumber,
            long rawObjectItem, long rawAttributes,
            long[] limits, long timeoutMs);
    public static native long roleReversedSessionSendQuery(
            long rawSession, int major, int minor, long[] queryFunctions, long[] limits, long timeoutMs);
    public static native long roleReversedSessionSendSetEndpointRole(
            long rawSession, int major, int minor, long endpointRole, long[] limits, long timeoutMs);
    public static native void roleReversedSessionClose(long rawSession);

    public static native long incomingServerBatchDecode(byte[] data, int encoding, long[] limits);
    public static native long incomingServerBatchDecodeWithRegistry(
            byte[] data, int encoding, long[] limits, long registry);
    public static native int[] incomingServerBatchProtocolVersion(long rawBatch);
    public static native int incomingServerBatchItemCount(long rawBatch);
    public static native long incomingServerBatchItemOperation(long rawBatch, int index);
    public static native byte[] incomingServerBatchItemUniqueBatchItemId(long rawBatch, int index);
    public static native int[] incomingServerBatchItemDiscoverVersions(long rawBatch, int index);
    public static native byte[] incomingServerBatchItemNotify(long rawBatch, int index);
    public static native Object[] incomingServerBatchItemNotifyV2(long rawBatch, int index);
    public static native Object[] incomingServerBatchItemPutV2(long rawBatch, int index);
    public static native long incomingServerBatchItemQuery(long rawBatch, int index);
    public static native long[] incomingServerBatchItemQueryFunctions(long rawBatch, int index);
    public static native long incomingServerBatchItemSetEndpointRole(long rawBatch, int index);

    public static native long serverRequestDispatcherCreate();
    public static native long serverRequestDispatcherDispatchV2(
            long rawDispatcher, long rawBatch, org.kmipkit.extensions.ServerRequestHandler handler);
    public static native long serverRequestDispatcherDispatchV3(
            long rawDispatcher, long rawBatch, org.kmipkit.extensions.ServerRequestHandler handler);

    // S2C standalone utilities
    public static native int[] s2cDiscoverVersionsNegotiate(
            int requestedMajor, int requestedMinor, int[] packedSupportedVersions);
    public static native int[] s2cDiscoverVersionsNegotiateList(int[] requested, int[] supported);
    public static native long s2cPutEffectiveFunction(
            long requestedPutFunction, boolean replacedObjectExistsLocally);
    public static native long s2cQueryRespondTtlv(
            long queryFunctionFlags, byte[] vendorIdentification);
    public static native long s2cQueryRespondWithCapabilities(
            long queryFunctionFlags, long[] operations, long[] objectTypes, byte[] vendorIdentification, long[] extensionTags);
    public static native long s2cQueryRespondWithCapabilitiesV2(
            int major, int minor, long queryFunctionFlags, long[] operations, long[] objectTypes,
            byte[] vendorIdentification, long[] extensionTags, long[] extensionInformation);
    public static native long s2cQueryRespondWithCapabilitiesV3(
            int major, int minor, long queryFunctionFlags, long[] operations, long[] objectTypes,
            @Nullable byte[] vendorIdentification, long[] extensionTags, long[] extensionInformation,
            long serverInformation, String[] applicationNamespaces, long[] attestationTypes,
            long[] rngParameters, long[] profileInformation, long[] validationInformation,
            long[] capabilityInformation, long[] clientRegistrationMethods,
            long defaultsInformation, long protectionStorageMasks, long[] credentialInformation);
    public static native long s2cQueryRespondWithCapabilitiesV4(
            int major, int minor, long[] queryFunctions, long[] operations, long[] objectTypes,
            @Nullable byte[] vendorIdentification, long[] extensionTags, long[] extensionInformation,
            long serverInformation, String[] applicationNamespaces, long[] attestationTypes,
            long[] rngParameters, long[] profileInformation, long[] validationInformation,
            long[] capabilityInformation, long[] clientRegistrationMethods,
            long defaultsInformation, long protectionStorageMasks, long[] credentialInformation);
    public static native boolean s2cNotifyRequestValidate(long rawItemView);
    public static native boolean s2cPutRequestValidate(long rawItemView);
    public static native boolean s2cQueryRequestValidate(long rawItemView);
    public static native boolean s2cDiscoverVersionsRequestValidate(long rawItemView);
    public static native long s2cBuildResponseTtlv(
            int major, int minor, long[] rawItemStructures);

    // Phase 2 batch item async response accessors & QueryAsyncRequests entry accessors
    public static native long[] clientBatchItemResponseCancelV1(long item);
    public static native long[] clientBatchItemResponsePollV1(long item);
    public static native long[] clientBatchItemResponseProcessV1(long item);
    public static native long[] clientBatchItemResponseQueryAsyncRequestsV1(long item);
    public static native boolean withClientBatchItemResponseCancelCorrelationValueV1(
            long item, Consumer<ByteBuffer> callback);
    public static native boolean withClientBatchItemResponsePollCorrelationValueV1(
            long item, Consumer<ByteBuffer> callback);
    public static native boolean withClientBatchItemResponseProcessCorrelationValueV1(
            long item, Consumer<ByteBuffer> callback);
    public static native boolean withClientBatchItemResponseQueryAsyncRequestsCorrelationValueV1(
            long item, Consumer<ByteBuffer> callback);
    public static native long clientBatchItemResponseQueryAsyncRequestsEntryCountV1(long item);
    public static native long clientBatchItemResponseQueryAsyncRequestsEntryAtV1(long item, long index);
    public static native Object[] asyncRequestEntryMetadataV1(long entry);
    public static native long asyncRequestEntryBatchItemTtlvV1(long entry);
}
