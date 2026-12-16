package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;

/**
 * <em>Cryptographic Parameters</em>, by its fields: how a key is used by
 * <em>Encrypt</em>, <em>Sign</em>, <em>MAC</em> and the other operations that
 * take them, and an attribute. Every field is optional; {@link #item()} gives
 * what the {@code cryptographicParameters} of a request takes (or {@link
 * Attributes#addItem(Item)}, as an attribute).
 *
 * <pre>{@code
 * Item gcm = new CryptographicParameters()
 *     .blockCipherMode(BlockCipherMode.GCM)
 *     .tagLength(16)
 *     .randomIv(true)
 *     .item();
 * client.encrypt(new EncryptRequest()
 *     .uniqueIdentifier(key)
 *     .cryptographicParameters(gcm)
 *     .data(plaintext));
 * }</pre>
 *
 * <p>The library builds the structure (C's {@code
 * kmip_item_cryptographic_parameters}). A field of KMIP 3.0 makes a request of
 * an older version fail when it is sent, before anything leaves. A value no
 * version defines (a vendor's) is sent as given. Not safe to change from
 * several threads at once.
 */
public final class CryptographicParameters {
    private static final long BLOCK_CIPHER_MODE = offset("block_cipher_mode");
    private static final long PADDING_METHOD = offset("padding_method");
    private static final long HASHING_ALGORITHM = offset("hashing_algorithm");
    private static final long KEY_ROLE_TYPE = offset("key_role_type");
    private static final long DIGITAL_SIGNATURE_ALGORITHM = offset("digital_signature_algorithm");
    private static final long CRYPTOGRAPHIC_ALGORITHM = offset("cryptographic_algorithm");
    private static final long RANDOM_IV = offset("random_iv");
    private static final long IV_LENGTH = offset("iv_length");
    private static final long TAG_LENGTH = offset("tag_length");
    private static final long FIXED_FIELD_LENGTH = offset("fixed_field_length");
    private static final long INVOCATION_FIELD_LENGTH = offset("invocation_field_length");
    private static final long COUNTER_LENGTH = offset("counter_length");
    private static final long INITIAL_COUNTER_VALUE = offset("initial_counter_value");
    private static final long SALT_LENGTH = offset("salt_length");
    private static final long MASK_GENERATOR = offset("mask_generator");
    private static final long MASK_GENERATOR_HASHING_ALGORITHM = offset("mask_generator_hashing_algorithm");
    private static final long P_SOURCE = offset("p_source");
    private static final long TRAILER_FIELD = offset("trailer_field");
    private static final long KEM_ALGORITHM = offset("kem_algorithm");
    private static final long DETERMINISTIC = offset("deterministic");
    private static final long CONTEXT_STRING = offset("context_string");
    private static final long INPUT_KEY_MATERIAL = offset("input_key_material");
    private static final long INTERNAL = offset("internal");
    private static final long EXTERNAL_MU = offset("external_mu");
    private static final long RANDOM = offset("random");

    private static long offset(String field) {
        return Layouts.offset(Structs.KMIP_CRYPTOGRAPHIC_PARAMETERS, field);
    }

    private int blockCipherMode;
    private int paddingMethod;
    private int hashingAlgorithm;
    private int keyRoleType;
    private int digitalSignatureAlgorithm;
    private int cryptographicAlgorithm;
    private Boolean randomIv;
    private Integer ivLength;
    private Integer tagLength;
    private Integer fixedFieldLength;
    private Integer invocationFieldLength;
    private Integer counterLength;
    private Integer initialCounterValue;
    private Integer saltLength;
    private int maskGenerator;
    private int maskGeneratorHashingAlgorithm;
    private byte[] pSource;
    private Integer trailerField;
    private int kemAlgorithm;
    private Boolean deterministic;
    private byte[] contextString;
    private byte[] inputKeyMaterial;
    private Boolean internal;
    private Boolean externalMu;
    private byte[] random;

    /** Parameters with no field set. */
    public CryptographicParameters() {}

    /**
     * <em>Block Cipher Mode</em>.
     *
     * @param value a value of {@link io.github.kmipkit.spec.BlockCipherMode}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters blockCipherMode(int value) {
        blockCipherMode = value;
        return this;
    }

    /**
     * <em>Padding Method</em>.
     *
     * @param value a value of {@link io.github.kmipkit.spec.PaddingMethod}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters paddingMethod(int value) {
        paddingMethod = value;
        return this;
    }

    /**
     * <em>Hashing Algorithm</em>.
     *
     * @param value a value of {@link io.github.kmipkit.spec.HashingAlgorithm}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters hashingAlgorithm(int value) {
        hashingAlgorithm = value;
        return this;
    }

    /**
     * <em>Key Role Type</em>.
     *
     * @param value a value of {@link io.github.kmipkit.spec.KeyRoleType}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters keyRoleType(int value) {
        keyRoleType = value;
        return this;
    }

    /**
     * <em>Digital Signature Algorithm</em>.
     *
     * @param value a value of {@link io.github.kmipkit.spec.DigitalSignatureAlgorithm}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters digitalSignatureAlgorithm(int value) {
        digitalSignatureAlgorithm = value;
        return this;
    }

    /**
     * <em>Cryptographic Algorithm</em>.
     *
     * @param value a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters cryptographicAlgorithm(int value) {
        cryptographicAlgorithm = value;
        return this;
    }

    /**
     * <em>Random IV</em>: whether the server generates the IV.
     *
     * @param value true for the server to make it; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters randomIv(Boolean value) {
        randomIv = value;
        return this;
    }

    /**
     * <em>IV Length</em>, in bits (96 for GCM).
     *
     * @param value the length; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters ivLength(Integer value) {
        ivLength = value;
        return this;
    }

    /**
     * <em>Tag Length</em>, in bytes, for authenticated encryption.
     *
     * @param value the length; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters tagLength(Integer value) {
        tagLength = value;
        return this;
    }

    /**
     * <em>Fixed Field Length</em>, in bits.
     *
     * @param value the length; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters fixedFieldLength(Integer value) {
        fixedFieldLength = value;
        return this;
    }

    /**
     * <em>Invocation Field Length</em>, in bits.
     *
     * @param value the length; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters invocationFieldLength(Integer value) {
        invocationFieldLength = value;
        return this;
    }

    /**
     * <em>Counter Length</em>, in bits.
     *
     * @param value the length; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters counterLength(Integer value) {
        counterLength = value;
        return this;
    }

    /**
     * <em>Initial Counter Value</em>.
     *
     * @param value the value; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters initialCounterValue(Integer value) {
        initialCounterValue = value;
        return this;
    }

    /**
     * <em>Salt Length</em>, in bytes.
     *
     * @param value the length; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters saltLength(Integer value) {
        saltLength = value;
        return this;
    }

    /**
     * <em>Mask Generator</em>; MGF1 if absent.
     *
     * @param value a value of {@link io.github.kmipkit.spec.MaskGenerator}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters maskGenerator(int value) {
        maskGenerator = value;
        return this;
    }

    /**
     * <em>Mask Generator Hashing Algorithm</em>; SHA-1 if absent.
     *
     * @param value a value of {@link io.github.kmipkit.spec.HashingAlgorithm}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters maskGeneratorHashingAlgorithm(int value) {
        maskGeneratorHashingAlgorithm = value;
        return this;
    }

    /**
     * <em>P Source</em>: the encoding input P of OAEP.
     *
     * @param value the bytes (copied); null leaves it out
     * @return these parameters
     */
    public CryptographicParameters pSource(byte[] value) {
        pSource = copy(value);
        return this;
    }

    /**
     * <em>Trailer Field</em> of PSS.
     *
     * @param value the value; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters trailerField(Integer value) {
        trailerField = value;
        return this;
    }

    /**
     * <em>KEM Algorithm</em>. KMIP 3.0.
     *
     * @param value a value of {@link io.github.kmipkit.spec.KemAlgorithm}; 0 leaves it out
     * @return these parameters
     */
    public CryptographicParameters kemAlgorithm(int value) {
        kemAlgorithm = value;
        return this;
    }

    /**
     * <em>Deterministic</em>. KMIP 3.0.
     *
     * @param value the value; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters deterministic(Boolean value) {
        deterministic = value;
        return this;
    }

    /**
     * <em>Context String</em>. KMIP 3.0.
     *
     * @param value the bytes (copied); null leaves it out
     * @return these parameters
     */
    public CryptographicParameters contextString(byte[] value) {
        contextString = copy(value);
        return this;
    }

    /**
     * <em>Input Key Material</em>. KMIP 3.0.
     *
     * @param value the bytes (copied); null leaves it out
     * @return these parameters
     */
    public CryptographicParameters inputKeyMaterial(byte[] value) {
        inputKeyMaterial = copy(value);
        return this;
    }

    /**
     * <em>Internal</em>. KMIP 3.0.
     *
     * @param value the value; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters internal(Boolean value) {
        internal = value;
        return this;
    }

    /**
     * <em>External Mu</em>, for ML-DSA. KMIP 3.0.
     *
     * @param value the value; null leaves it out
     * @return these parameters
     */
    public CryptographicParameters externalMu(Boolean value) {
        externalMu = value;
        return this;
    }

    /**
     * <em>Random</em>. KMIP 3.0.
     *
     * @param value the bytes (copied); null leaves it out
     * @return these parameters
     */
    public CryptographicParameters random(byte[] value) {
        random = copy(value);
        return this;
    }

    /**
     * The structure, for the {@code cryptographicParameters} of a request or
     * as an attribute.
     *
     * @return the item
     */
    public Item item() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment c = marshal.sized(Structs.KMIP_CRYPTOGRAPHIC_PARAMETERS);
            marshal.integer(c, BLOCK_CIPHER_MODE, blockCipherMode);
            marshal.integer(c, PADDING_METHOD, paddingMethod);
            marshal.integer(c, HASHING_ALGORITHM, hashingAlgorithm);
            marshal.integer(c, KEY_ROLE_TYPE, keyRoleType);
            marshal.integer(c, DIGITAL_SIGNATURE_ALGORITHM, digitalSignatureAlgorithm);
            marshal.integer(c, CRYPTOGRAPHIC_ALGORITHM, cryptographicAlgorithm);
            marshal.optionalBool(c, RANDOM_IV, randomIv);
            marshal.optionalInteger(c, IV_LENGTH, ivLength);
            marshal.optionalInteger(c, TAG_LENGTH, tagLength);
            marshal.optionalInteger(c, FIXED_FIELD_LENGTH, fixedFieldLength);
            marshal.optionalInteger(c, INVOCATION_FIELD_LENGTH, invocationFieldLength);
            marshal.optionalInteger(c, COUNTER_LENGTH, counterLength);
            marshal.optionalInteger(c, INITIAL_COUNTER_VALUE, initialCounterValue);
            marshal.optionalInteger(c, SALT_LENGTH, saltLength);
            marshal.integer(c, MASK_GENERATOR, maskGenerator);
            marshal.integer(c, MASK_GENERATOR_HASHING_ALGORITHM, maskGeneratorHashingAlgorithm);
            marshal.bytes(c, P_SOURCE, pSource);
            marshal.optionalInteger(c, TRAILER_FIELD, trailerField);
            marshal.integer(c, KEM_ALGORITHM, kemAlgorithm);
            marshal.optionalBool(c, DETERMINISTIC, deterministic);
            marshal.bytes(c, CONTEXT_STRING, contextString);
            marshal.bytes(c, INPUT_KEY_MATERIAL, inputKeyMaterial);
            marshal.optionalBool(c, INTERNAL, internal);
            marshal.optionalBool(c, EXTERNAL_MU, externalMu);
            marshal.bytes(c, RANDOM, random);
            return Item.owned(Native.kmip_item_cryptographic_parameters(c), "the cryptographic parameters");
        }
    }

    private static byte[] copy(byte[] value) {
        return value == null ? null : Arrays.copyOf(value, value.length);
    }
}
