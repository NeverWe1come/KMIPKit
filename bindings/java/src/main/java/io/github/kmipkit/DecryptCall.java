package io.github.kmipkit;

import java.util.Objects;

/**
 * The shortcut of <em>Decrypt</em>: what {@code decrypt(id, data)} returns.
 * Rust: {@code Call<DecryptRequest>}.
 *
 * <pre>{@code
 * DecryptResponse decrypted = client.decrypt(key, encrypted.data())
 *     .parameters(gcm)
 *     .iv(encrypted.ivCounterNonce())
 *     .tag(encrypted.authenticatedEncryptionTag())
 *     .additionalData(context)
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link DecryptResponse}, or its future
 */
public final class DecryptCall<T> extends CryptographicCall<DecryptRequest, T, DecryptCall<T>> {
    private static final Fields<DecryptRequest> FIELDS = new Fields<>(DecryptRequest::cryptographicParameters,
        DecryptRequest::initIndicator, DecryptRequest::correlationValue, DecryptRequest::finalIndicator);

    DecryptCall(DecryptRequest request, Via<DecryptRequest, T> via) {
        super(request, via, FIELDS);
    }

    @Override
    DecryptCall<T> self() {
        return this;
    }

    /**
     * Gives the IV, counter or nonce the data was encrypted with:
     * <em>IV/Counter/Nonce</em>. Rust: {@code .iv(bytes)}.
     *
     * @param iv the bytes
     * @return this shortcut
     */
    public DecryptCall<T> iv(byte[] iv) {
        request().ivCounterNonce(Objects.requireNonNull(iv, "iv"));
        return this;
    }

    /**
     * Gives the additional data that was authenticated with the ciphertext
     * (AEAD modes): <em>Authenticated Encryption Additional Data</em>. Rust:
     * {@code .additional_data(bytes)}.
     *
     * @param data the bytes
     * @return this shortcut
     */
    public DecryptCall<T> additionalData(byte[] data) {
        request().authenticatedEncryptionAdditionalData(Objects.requireNonNull(data, "data"));
        return this;
    }

    /**
     * Gives the authentication tag of the ciphertext (AEAD modes):
     * <em>Authenticated Encryption Tag</em>. Rust: {@code .tag(bytes)}.
     *
     * @param tag the bytes
     * @return this shortcut
     */
    public DecryptCall<T> tag(byte[] tag) {
        request().authenticatedEncryptionTag(Objects.requireNonNull(tag, "tag"));
        return this;
    }
}
