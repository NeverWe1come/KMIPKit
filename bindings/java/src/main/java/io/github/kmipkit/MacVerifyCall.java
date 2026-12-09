package io.github.kmipkit;

/**
 * The shortcut of <em>MAC Verify</em>: what {@code macVerify(id, data, mac)} returns. Rust:
 * {@code Call<MacVerifyRequest>}.
 *
 * @param <T> what {@link #send()} returns: {@link MacVerifyResponse}, or its future
 */
public final class MacVerifyCall<T> extends CryptographicCall<MacVerifyRequest, T, MacVerifyCall<T>> {
    private static final Fields<MacVerifyRequest> FIELDS = new Fields<>(MacVerifyRequest::cryptographicParameters,
        MacVerifyRequest::initIndicator, MacVerifyRequest::correlationValue, MacVerifyRequest::finalIndicator);

    MacVerifyCall(MacVerifyRequest request, Via<MacVerifyRequest, T> via) {
        super(request, via, FIELDS);
    }

    @Override
    MacVerifyCall<T> self() {
        return this;
    }
}
