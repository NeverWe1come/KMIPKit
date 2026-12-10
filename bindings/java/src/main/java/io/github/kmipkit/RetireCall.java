package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * An object being retired: what {@link Client#retire(String, Item)} returns
 * (a client of a {@link Pool} too).
 * Rust: {@code kmipkit::client::Retire}.
 *
 * <p>Retiring is a convenience of this library over standard operations, not
 * an operation of KMIP. KMIP lets a Pre-Active, Deactivated or Compromised
 * object be destroyed but not an Active one, which must be revoked first; and
 * a server may refuse to revoke an object that is not Active (Cosmian KMS
 * 5.30.0 refuses it for a Pre-Active one). So {@link #send()} sends, in this
 * order, each in a message of its own:
 *
 * <ol>
 * <li><em>Get Attributes</em> of the object's <em>State</em>, unless
 *     {@link #state(int)} gave it. Only the state is read: an attribute of
 *     the answer that cannot be read is set aside
 *     ({@link UnreadableAttributes#KEEP}) whatever the options say;</li>
 * <li><em>Revoke</em> with the reason, only if the state is <em>Active</em>;</li>
 * <li><em>Destroy</em>, whose response {@link #send()} returns.</li>
 * </ol>
 *
 * <p>An object whose state the server does not give is destroyed without
 * revoking it. The first request that fails ends the call with its error, and
 * what was done stays done: an object revoked and not destroyed is
 * Deactivated (or Compromised, as the reason says).
 *
 * <pre>{@code
 * Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
 * client.retire(key, reason).send();
 * // A program that knows the state saves the Get Attributes.
 * client.retire(other, reason).state(State.ACTIVE).send();
 * }</pre>
 *
 * <p>It does nothing until it is sent. Over C: {@code kmip_retire}.
 */
public final class RetireCall {
    private final Client client;
    private final String id;
    private final Item reason;
    private int state;

    RetireCall(Client client, String id, Item reason) {
        this.client = client;
        this.id = Objects.requireNonNull(id, "id");
        this.reason = Objects.requireNonNull(reason, "reason");
    }

    /**
     * The object's state, as the program knows it: no <em>Get Attributes</em>
     * is sent, and the object is revoked only if it is
     * {@link io.github.kmipkit.spec.State#ACTIVE}. Rust: {@code .state(state)}.
     *
     * @param state a value of {@link io.github.kmipkit.spec.State}; 0 reads it
     *     from the server, as when this is not called
     * @return this call
     */
    public RetireCall state(int state) {
        this.state = state;
        return this;
    }

    /**
     * Sends the requests (above) and returns the response to <em>Destroy</em>.
     * Rust: {@code .send()}.
     *
     * @return the response to <em>Destroy</em>
     * @throws KmipException if one of the requests could not be sent, or the
     *     server refused it; or ({@link ErrorKind#INVALID_ARGUMENT}, nothing
     *     sent) if the reason is not a <em>Revocation Reason</em>
     */
    public DestroyResponse send() {
        DestroyRequest destroy = new DestroyRequest();
        return client.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment response = marshal.sized(destroy.responseLayout());
                MemorySegment error = marshal.pointer();
                int status = Native.kmip_retire(client.pointer(), marshal.cText(id, "id"),
                    marshal.cItem(reason), state, response, error);
                try {
                    KmipException.check(status, error);
                    return destroy.read(response);
                } finally {
                    // Accepts a structure the call did not fill.
                    Native.kmip_response_free(response);
                }
            }
        });
    }

    @Override
    public String toString() {
        return Show.structure("RetireCall", "id", id, "state", state == 0 ? null : state);
    }
}
