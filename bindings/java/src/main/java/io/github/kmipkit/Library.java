package io.github.kmipkit;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.GroupLayout;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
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
 *
 * <p>The library found must be of the version of this jar ({@link #VERSION}),
 * unless the system property {@value #CHECK_VERSION} is {@code false}.
 *
 * <p>A library that cannot be used (not found, not a library, of another
 * version, native access denied) does not fail the loading of the classes:
 * every call of a function of it throws an {@link UnsatisfiedLinkError} that
 * says which file and why, the first call and every later one alike.
 */
@SuppressWarnings("restricted")
final class Library {
    /** The system property that names the file of the library. */
    static final String PROPERTY = "kmipkit.library.path";

    /** The environment variable that names the file of the library. */
    static final String VARIABLE = "KMIPKIT_LIBRARY";

    /**
     * The system property that, {@code false}, lets a library of another
     * version than the jar's be used.
     */
    static final String CHECK_VERSION = "kmipkit.library.checkVersion";

    /**
     * The version of the jar, which the library must have
     * ({@code kmip_library_version()}): the {@code version} of pom.xml.
     */
    static final String VERSION = "0.1.0";

    /** The name of the library, without what each system adds to it. */
    static final String NAME = "kmipkit_c";

    private static final Linker LINKER = Linker.nativeLinker();

    /** {@link #failure()}, for the handles of a library that cannot be used. */
    private static final MethodHandle FAILURE_OF;

    static {
        try {
            FAILURE_OF = MethodHandles.lookup().findStatic(
                Library.class, "failure", MethodType.methodType(UnsatisfiedLinkError.class));
        } catch (ReflectiveOperationException impossible) {
            throw new AssertionError(impossible);
        }
    }

    /** The library's functions, or null when it cannot be used. */
    private static final SymbolLookup LOOKUP;

    /** Why the library cannot be used, or null. */
    private static final UnsatisfiedLinkError FAILURE;

    static {
        SymbolLookup lookup = null;
        UnsatisfiedLinkError failure = null;
        try {
            lookup = lookup();
            String problem = Boolean.parseBoolean(System.getProperty(CHECK_VERSION, "true"))
                ? versionProblem(lookup) : null;
            if (problem != null) {
                lookup = null;
                failure = new UnsatisfiedLinkError(problem);
            }
        } catch (UnsatisfiedLinkError refused) {
            failure = refused;
        } catch (IllegalCallerException denied) {
            failure = new UnsatisfiedLinkError(
                "native access is denied to KMIPKit: start Java with "
                    + "--enable-native-access=ALL-UNNAMED, or =io.github.kmipkit for a jar on the "
                    + "module path (docs/java/install.md#native-access)");
            failure.initCause(denied);
        } catch (RuntimeException unexpected) {
            failure = new UnsatisfiedLinkError("the KMIPKit library cannot be loaded: " + unexpected);
            failure.initCause(unexpected);
        }
        LOOKUP = lookup;
        FAILURE = failure;
    }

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
            return open(path, from);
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

    /** The library in the file {@code path}, which {@code from} named. */
    private static SymbolLookup open(Path path, String from) {
        try {
            return SymbolLookup.libraryLookup(path, Arena.global());
        } catch (IllegalArgumentException refused) {
            // Java says only that it cannot; System.load says what the
            // system's loader answered (a missing OpenSSL, not an ELF file).
            String absolute = path.toAbsolutePath().toString();
            String why;
            try {
                System.load(absolute);
                return SymbolLookup.loaderLookup();
            } catch (UnsatisfiedLinkError | IllegalCallerException reason) {
                why = reason.getMessage();
            }
            // The loader's text begins with the path, once or twice.
            while (why != null && why.startsWith(absolute + ": ")) {
                why = why.substring(absolute.length() + 2);
            }
            UnsatisfiedLinkError error = new UnsatisfiedLinkError(
                from + " names " + path + ", which cannot be loaded as a library"
                    + (why == null || why.isBlank() ? "" : ": " + why)
                    + " (docs/java/troubleshooting.md#the-library-is-found-but-cannot-be-loaded)");
            error.initCause(refused);
            throw error;
        }
    }

    /** Why the library is not of the version of the jar, or null. */
    private static String versionProblem(SymbolLookup lookup) {
        MemorySegment function = lookup.find("kmip_library_version").orElse(null);
        if (function == null) {
            return "the library found has no function kmip_library_version: it is not the "
                + "KMIPKit library";
        }
        String version;
        try {
            MemorySegment text = (MemorySegment) LINKER
                .downcallHandle(function, FunctionDescriptor.of(ValueLayout.ADDRESS))
                .invokeExact();
            version = text.equals(MemorySegment.NULL)
                ? "unknown" : text.reinterpret(Long.MAX_VALUE).getString(0);
        } catch (Throwable failure) {
            throw rethrow(failure);
        }
        return versionProblem(version, VERSION);
    }

    /**
     * Why a library of {@code version} cannot be used by a jar of
     * {@code expected}, or null if it can.
     */
    static String versionProblem(String version, String expected) {
        if (version.equals(expected)) {
            return null;
        }
        return "the KMIPKit library is version " + version + ", and this jar is version " + expected
            + ": use the library built from the same commit as the jar, or -D" + CHECK_VERSION
            + "=false to use it anyway (docs/java/troubleshooting.md#the-library-is-of-another-version)";
    }

    /** What every use of a library that cannot be used throws: a new one each time. */
    static UnsatisfiedLinkError failure() {
        UnsatisfiedLinkError error = new UnsatisfiedLinkError(FAILURE.getMessage());
        if (FAILURE.getCause() != null) {
            error.initCause(FAILURE.getCause());
        }
        for (Throwable suppressed : FAILURE.getSuppressed()) {
            error.addSuppressed(suppressed);
        }
        return error;
    }

    /**
     * The function {@code name} of the library, to call as {@code descriptor}
     * says. A function the library does not export gives a handle that fails
     * with {@link UnsupportedOperationException} when it is called; every
     * function of a library that cannot be used, one that fails with an
     * {@link UnsatisfiedLinkError}.
     */
    static MethodHandle function(String name, FunctionDescriptor descriptor) {
        if (LOOKUP == null) {
            return unusable(descriptor);
        }
        return LOOKUP.find(name)
            .map(address -> LINKER.downcallHandle(address, descriptor))
            .orElseGet(() -> missing(name, descriptor));
    }

    /**
     * The type a handle to a function of {@code descriptor} has: that of its
     * layouts, and first a {@code SegmentAllocator} when it returns a
     * structure, as {@link Linker#downcallHandle} makes it.
     */
    private static MethodType type(FunctionDescriptor descriptor) {
        MethodType type = descriptor.toMethodType();
        if (descriptor.returnLayout().filter(GroupLayout.class::isInstance).isPresent()) {
            type = type.insertParameterTypes(0, SegmentAllocator.class);
        }
        return type;
    }

    private static MethodHandle missing(String name, FunctionDescriptor descriptor) {
        MethodType type = type(descriptor);
        MethodHandle thrower = MethodHandles.throwException(
            type.returnType(), UnsupportedOperationException.class);
        thrower = MethodHandles.insertArguments(thrower, 0, new UnsupportedOperationException(
            "the KMIPKit library has no function " + name
                + " (built without the feature it belongs to?)"));
        return MethodHandles.dropArguments(thrower, 0, type.parameterList());
    }

    private static MethodHandle unusable(FunctionDescriptor descriptor) {
        MethodType type = type(descriptor);
        MethodHandle thrower = MethodHandles.throwException(
            type.returnType(), UnsatisfiedLinkError.class);
        thrower = MethodHandles.foldArguments(thrower, FAILURE_OF);
        return MethodHandles.dropArguments(thrower, 0, type.parameterList());
    }

    /**
     * An upcall stub for {@code target}, which lives as long as the program;
     * {@code NULL} when the library cannot be used, which then fails the
     * call it would have been given to.
     */
    static MemorySegment upcall(MethodHandle target, FunctionDescriptor descriptor) {
        if (LOOKUP == null) {
            return MemorySegment.NULL;
        }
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
