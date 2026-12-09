package io.github.kmipkit;

/**
 * The shortcut of <em>Sign</em>: what {@code sign(id, data)} returns. Rust:
 * {@code Call<SignRequest>}.
 *
 * @param <T> what {@link #send()} returns: {@link SignResponse}, or its future
 */
public final class SignCall<T> extends CryptographicCall<SignRequest, T, SignCall<T>> {
    private static final Fields<SignRequest> FIELDS = new Fields<>(SignRequest::cryptographicParameters,
        SignRequest::initIndicator, SignRequest::correlationValue, SignRequest::finalIndicator);

    SignCall(SignRequest request, Via<SignRequest, T> via) {
        super(request, via, FIELDS);
    }

    @Override
    SignCall<T> self() {
        return this;
    }
}
