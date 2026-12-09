package io.github.kmipkit;

/**
 * The shortcut of <em>MAC</em>: what {@code mac(id, data)} returns. Rust:
 * {@code Call<MacRequest>}.
 *
 * @param <T> what {@link #send()} returns: {@link MacResponse}, or its future
 */
public final class MacCall<T> extends CryptographicCall<MacRequest, T, MacCall<T>> {
    private static final Fields<MacRequest> FIELDS = new Fields<>(MacRequest::cryptographicParameters,
        MacRequest::initIndicator, MacRequest::correlationValue, MacRequest::finalIndicator);

    MacCall(MacRequest request, Via<MacRequest, T> via) {
        super(request, via, FIELDS);
    }

    @Override
    MacCall<T> self() {
        return this;
    }
}
