package io.github.kmipkit;

import java.time.Instant;

/**
 * The shortcut of <em>Revoke</em>: what {@code revoke(id, reason)} returns.
 * Rust: {@code Call<RevokeRequest>}.
 *
 * <pre>{@code
 * client.revoke(key, Structures.revocationReason(RevocationReasonCode.KEY_COMPROMISE))
 *     .compromisedAt(Instant.parse("2026-12-01T00:00:00Z"))
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link RevokeResponse}, or its future
 */
public final class RevokeCall<T> extends Shortcut<RevokeRequest, T, RevokeCall<T>> {
    RevokeCall(RevokeRequest request, Via<RevokeRequest, T> via) {
        super(request, via);
    }

    @Override
    RevokeCall<T> self() {
        return this;
    }

    /**
     * Says when the object was compromised: <em>Compromise Occurrence
     * Date</em>. Rust: {@code .compromised_at(seconds)}.
     *
     * @param seconds seconds since 1970-01-01 UTC
     * @return this shortcut
     */
    public RevokeCall<T> compromisedAt(long seconds) {
        request().compromiseOccurrenceDate(seconds);
        return this;
    }

    /**
     * {@link #compromisedAt(long)} with a moment, to the second.
     *
     * @param instant when
     * @return this shortcut
     */
    public RevokeCall<T> compromisedAt(Instant instant) {
        return compromisedAt(instant.getEpochSecond());
    }
}
