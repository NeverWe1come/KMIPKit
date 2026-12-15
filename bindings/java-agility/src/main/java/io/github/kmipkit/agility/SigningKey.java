package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

/** A private key that signs policies (docs/rust/agility.md#signed-policies). */
public final class SigningKey extends Owned {
    private SigningKey(MemorySegment pointer) {
        super(pointer, Native.SIGNING_KEY_FREE);
    }

    /**
     * The private key in {@code pem}, of any algorithm OpenSSL signs with.
     *
     * @param pem the key, PEM
     * @return the key
     * @throws AgilityException {@link AgilityException#SIGNATURE} if it is not a key
     */
    public static SigningKey fromPem(byte[] pem) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, pem);
            try {
                Native.check(arena, error -> (int) Native.SIGNING_KEY_FROM_PEM.invokeExact(
                    bytes, (long) pem.length, out, error));
            } finally {
                bytes.fill((byte) 0);
            }
            return new SigningKey(out.get(ADDRESS, 0));
        }
    }

    /**
     * {@code text} with its signature as the last line.
     *
     * @param text the policy
     * @return the signed policy
     */
    public String sign(String text) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.SIGNING_KEY_SIGN.invokeExact(
                pointer(), Native.c(arena, text), out, error), this);
            return Native.owned(out.get(ADDRESS, 0));
        }
    }
}
