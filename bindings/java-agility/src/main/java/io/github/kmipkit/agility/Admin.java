package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.util.List;

/**
 * The commands of whoever administers a central server's folder: check it,
 * deprecate a policy, restore it (docs/agility/central-server.md). A policy
 * is never deleted: deprecated, it is no longer applied.
 */
public final class Admin {
    private Admin() {}

    /**
     * Checks a folder as a central server would publish it, without starting
     * anything: each file, that no two say the same name, the assignments,
     * and with the server's state folder, that no serial goes down.
     *
     * @param folder the folder
     * @param clients the assignments; null for {@code clients.yaml} in the folder
     * @param keys the keys policies must be signed by; none: no signature asked for
     * @param state the server's state folder, or null
     * @return one line per mistake, as a compiler writes them; none if it can be published
     */
    public static List<String> validate(Path folder, Path clients, List<TrustedKey> keys, Path state) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.VALIDATE.invokeExact(
                Native.c(arena, folder), Native.c(arena, clients), Native.pointers(arena, keys),
                (long) keys.size(), Native.c(arena, state), out, error), keys);
            return Native.strings(out.get(ADDRESS, 0));
        }
    }

    /**
     * Deprecates the policy {@code name} of {@code folder}: a new version of
     * its file, with {@code deprecated: true} and its serial raised by one.
     *
     * @param folder the folder
     * @param name the policy's name
     * @param signing the key a signed file is signed again with, or null
     * @return the file written
     * @throws AgilityException {@link AgilityException#FAILED} if it cannot be written
     */
    public static Path deprecate(Path folder, String name, SigningKey signing) {
        return mark(Native.DEPRECATE, folder, name, signing);
    }

    /**
     * Restores the deprecated policy {@code name} of {@code folder}.
     *
     * @param folder the folder
     * @param name the policy's name
     * @param signing the key a signed file is signed again with, or null
     * @return the file written
     * @throws AgilityException {@link AgilityException#FAILED} if it cannot be written
     */
    public static Path restore(Path folder, String name, SigningKey signing) {
        return mark(Native.RESTORE, folder, name, signing);
    }

    private static Path mark(MethodHandle command, Path folder, String name, SigningKey signing) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment key = signing == null ? MemorySegment.NULL : signing.pointer();
            Native.check(arena, error -> (int) command.invokeExact(
                Native.c(arena, folder), Native.c(arena, name), key, out, error), signing);
            return Path.of(Native.owned(out.get(ADDRESS, 0)));
        }
    }
}
