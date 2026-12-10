package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The library's logs in Java: each line the C library writes, given to the
 * {@link System.Logger} of its target ({@code io.github.kmipkit.client} for
 * {@code kmipkit::client}...), all under {@code io.github.kmipkit}.
 *
 * <p>The function the library calls is made once and lives as long as the
 * program; it catches everything, since nothing may be thrown into C.
 */
@SuppressWarnings("restricted")
final class Logs {
    /** The name every logger of the library is under. */
    static final String LOGGER = "io.github.kmipkit";

    /** The system property that turns the logs on to the standard error. */
    static final String PROPERTY = "kmipkit.log";

    /** What comes before the hint in the line of a failure. */
    private static final String HINT = "; hint: ";

    private static final AtomicBoolean HOOKED = new AtomicBoolean();

    private Logs() {}

    /** The C function: made when the logs are first turned on. */
    private static final class Function {
        static final MemorySegment STUB;

        static {
            try {
                STUB = Library.upcall(
                    MethodHandles.lookup().findStatic(
                        Logs.class, "line", Native.KMIP_LOG_FUNCTION.toMethodType()),
                    Native.KMIP_LOG_FUNCTION);
            } catch (ReflectiveOperationException missing) {
                throw new IllegalStateException(missing);
            }
        }

        private Function() {}
    }

    /** Called by the library, from any thread, for each line. */
    static void line(MemorySegment context, int level, MemorySegment target, MemorySegment text) {
        Upcalls.guarded(() -> {
            System.Logger logger = System.getLogger(loggerName(Read.cText(target)));
            System.Logger.Level of = level(level);
            if (logger.isLoggable(of)) {
                logger.log(of, inJava(Read.cText(text)));
            }
        });
    }

    /**
     * A line with the hint at its end, if it has one, in the names of Java;
     * the rest as it is: it may be the server's words.
     */
    static String inJava(String line) {
        int hint = line.lastIndexOf(HINT);
        return hint < 0 ? line : line.substring(0, hint) + CNames.translate(line.substring(hint));
    }

    /** {@code kmipkit::client} is {@code io.github.kmipkit.client}. */
    static String loggerName(String target) {
        if (target == null || !target.startsWith("kmipkit")) {
            return LOGGER;
        }
        return LOGGER + target.substring("kmipkit".length()).replace("::", ".");
    }

    private static System.Logger.Level level(int level) {
        return switch (level) {
            case Abi.LOG_ERROR -> System.Logger.Level.ERROR;
            case Abi.LOG_WARN -> System.Logger.Level.WARNING;
            case Abi.LOG_INFO -> System.Logger.Level.INFO;
            case Abi.LOG_DEBUG -> System.Logger.Level.DEBUG;
            default -> System.Logger.Level.TRACE;
        };
    }

    /** The level of the C library for a level of {@code System.Logger}. */
    static int number(System.Logger.Level level) {
        return switch (level) {
            case OFF -> Abi.LOG_OFF;
            case ERROR -> Abi.LOG_ERROR;
            case WARNING -> Abi.LOG_WARN;
            case INFO -> Abi.LOG_INFO;
            case DEBUG -> Abi.LOG_DEBUG;
            case TRACE, ALL -> Abi.LOG_TRACE;
        };
    }

    /** The level a text names: off, error, warn, info, debug, trace; -1 for none. */
    static int parse(String text) {
        return switch (text.trim().toLowerCase(Locale.ROOT)) {
            case "off" -> Abi.LOG_OFF;
            case "error" -> Abi.LOG_ERROR;
            case "warn", "warning" -> Abi.LOG_WARN;
            case "info" -> Abi.LOG_INFO;
            case "debug" -> Abi.LOG_DEBUG;
            case "trace" -> Abi.LOG_TRACE;
            default -> -1;
        };
    }

    static void enable(System.Logger.Level level) {
        int number = number(level);
        if (number == Abi.LOG_OFF) {
            disable();
            return;
        }
        // Before the program ends, the library stops calling Java.
        if (HOOKED.compareAndSet(false, true)) {
            Runtime.getRuntime().addShutdownHook(new Thread(Logs::quiet, "kmipkit-logs-off"));
        }
        set(number, Function.STUB);
    }

    static void disable() {
        set(Abi.LOG_OFF, MemorySegment.NULL);
    }

    private static void quiet() {
        try {
            Native.kmip_log_set(Abi.LOG_OFF, MemorySegment.NULL, MemorySegment.NULL);
        } catch (Throwable ignored) {
            // The library may not be usable: then it calls nothing either.
        }
    }

    private static void set(int level, MemorySegment function) {
        int status = Native.kmip_log_set(level, function, MemorySegment.NULL);
        if (status != 0) {
            throw KmipException.ofBinding(ErrorKind.of(status), "the library refused the level of its logs");
        }
    }

    /**
     * {@code -Dkmipkit.log=debug}: the logs to the standard error, as
     * {@code KMIPKIT_LOG} does, when the library is loaded. Called while
     * {@link Library} is being initialized, perhaps from {@link Native}'s own
     * initialization, whose handles are not there yet: hence one of its own.
     */
    static void fromProperty() {
        String value = System.getProperty(PROPERTY);
        if (value == null || value.isBlank()) {
            return;
        }
        int number = parse(value);
        if (number < 0) {
            System.err.println("KMIPKit: -D" + PROPERTY + "=\"" + value
                + "\" is not a level (off, error, warn, info, debug, trace): the library's logs stay as they were");
            return;
        }
        try {
            MethodHandle set = Library.function("kmip_log_set",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS));
            int status = (int) set.invokeExact(number, MemorySegment.NULL, MemorySegment.NULL);
        } catch (Throwable failure) {
            // The logs are a help: the library works without them.
            System.err.println("KMIPKit: -D" + PROPERTY + " cannot turn the library's logs on: " + failure.getMessage());
        }
    }
}
