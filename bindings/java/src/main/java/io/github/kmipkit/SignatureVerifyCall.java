package io.github.kmipkit;

/**
 * The shortcut of <em>Signature Verify</em>: what {@code signatureVerify(id, data, signature)} returns. Rust:
 * {@code Call<SignatureVerifyRequest>}.
 *
 * @param <T> what {@link #send()} returns: {@link SignatureVerifyResponse}, or its future
 */
public final class SignatureVerifyCall<T> extends CryptographicCall<SignatureVerifyRequest, T, SignatureVerifyCall<T>> {
    private static final Fields<SignatureVerifyRequest> FIELDS = new Fields<>(SignatureVerifyRequest::cryptographicParameters,
        SignatureVerifyRequest::initIndicator, SignatureVerifyRequest::correlationValue, SignatureVerifyRequest::finalIndicator);

    SignatureVerifyCall(SignatureVerifyRequest request, Via<SignatureVerifyRequest, T> via) {
        super(request, via, FIELDS);
    }

    @Override
    SignatureVerifyCall<T> self() {
        return this;
    }
}
