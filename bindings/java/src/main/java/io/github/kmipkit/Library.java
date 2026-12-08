package io.github.kmipkit;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Finds the C library ({@code kmipkit_c}) and its functions.
 *
 * <p>Where it is looked for, in order:
 *
 * <ol>
 *   <li>the file the system property {@value #PROPERTY} names;
 *   <li>the file the environment variable {@value #VARIABLE} names;
 *   <li>by its name ({@code libkmipkit_c.so}, {@code libkmipkit_c.dylib},
 *       {@code kmipkit_c.dll}), where the system's loader looks for libraries
 *       ({@code LD_LIBRARY_PATH}, {@code DYLD_LIBRARY_PATH}, {@code PATH}, the
 *       system's directories);
 *   <li>in the directories of {@code java.library.path}.
 * </ol>
 */
@SuppressWarnings("restricted")
final class Library {
    /** The system property that names the file of the library. */
    static final String PROPERTY = "kmipkit.library.path";

    /** The environment variable that names the file of the library. */
    static final String VARIABLE = "KMIPKIT_LIBRARY";

    /** The name of the library, without what each system adds to it. */
    static final String NAME = "kmipkit_c";

    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LOOKUP = lookup();

    private Library() {}

    private static SymbolLookup lookup() {
        // The layouts of the ABI are those of a 64-bit system: a size_t is a
        // long, as on every system the JDK's foreign function support runs on.
        MemoryLayout size = LINKER.canonicalLayouts().get("size_t");
        if (size == null || size.byteSize() != 8) {
            throw new UnsatisfiedLinkError("KMIPKit for Java needs a 64-bit system");
        }
        String named = System.getProperty(PROPERTY);
        String from = "the system property " + PROPERTY;
        if (named == null || named.isBlank()) {
            named = System.getenv(VARIABLE);
            from = "the environment variable " + VARIABLE;
        }
        if (named != null && !named.isBlank()) {
            Path path = Path.of(named);
            if (!Files.isRegularFile(path)) {
                throw new UnsatisfiedLinkError(from + " names " + path + ", which is not a file");
            }
            return SymbolLookup.libraryLookup(path, Arena.global());
        }
        try {
            return SymbolLookup.libraryLookup(System.mapLibraryName(NAME), Arena.global());
        } catch (IllegalArgumentException notFound) {
            try {
                System.loadLibrary(NAME);
                return SymbolLookup.loaderLookup();
            } catch (UnsatisfiedLinkError alsoNotFound) {
                UnsatisfiedLinkError error = new UnsatisfiedLinkError(
                    "cannot find the KMIPKit library (" + System.mapLibraryName(NAME)
                        + "): name its file with -D" + PROPERTY + "=<path> or the environment "
                        + "variable " + VARIABLE + ", or put it where the system finds libraries "
                        + "(docs/java.md)");
                error.addSuppressed(alsoNotFound);
                throw error;
            }
        }
    }

    /**
     * The function {@code name} of the library, to call as {@code descriptor}
     * says. A function the library does not export gives a handle that fails
     * with {@link UnsupportedOperationException} when it is called.
     */
    static MethodHandle function(String name, FunctionDescriptor descriptor) {
        return LOOKUP.find(name)
            .map(address -> LINKER.downcallHandle(address, descriptor))
            .orElseGet(() -> missing(name, descriptor));
    }

    private static MethodHandle missing(String name, FunctionDescriptor descriptor) {
        // The type a handle to it would have had: the address it takes first
        // when it is not bound to one is left out.
        MethodType type = LINKER.downcallHandle(descriptor).type().dropParameterTypes(0, 1);
        MethodHandle thrower = MethodHandles.throwException(
            type.returnType(), UnsupportedOperationException.class);
        thrower = MethodHandles.insertArguments(thrower, 0, new UnsupportedOperationException(
            "the KMIPKit library has no function " + name
                + " (built without the feature it belongs to?)"));
        return MethodHandles.dropArguments(thrower, 0, type.parameterList());
    }

    /** An upcall stub for {@code target}, which lives as long as the program. */
    static java.lang.foreign.MemorySegment upcall(MethodHandle target, FunctionDescriptor descriptor) {
        return LINKER.upcallStub(target, descriptor, Arena.global());
    }

    /** What a call through a method handle threw, as an unchecked exception. */
    static RuntimeException rethrow(Throwable failure) {
        if (failure instanceof RuntimeException runtime) {
            return runtime;
        }
        if (failure instanceof Error error) {
            throw error;
        }
        return new IllegalStateException(failure);
    }
}
