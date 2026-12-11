package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.util.concurrent.CountDownLatch;
import java.util.function.Consumer;

/**
 * Measures what a KMIP server needs beyond the standard, setting by setting,
 * and writes it as a {@link Profile}, leaving nothing of its own on the server
 * that can be used (docs/java/probe.md).
 *
 * <pre>{@code
 * ProbeResult result = Probe.run(new ProbeOptions()
 *     .connection(new ClientOptions().host("kms.example.com").caFile(Path.of("ca.pem")))
 *     .ledger(Path.of("kmipkit-probe.ledger")));
 * }</pre>
 *
 * <p>It is also the command {@code kmipkit-probe} of every language
 * ({@link #main}): {@code java -jar kmipkit-VERSION.jar --help}.
 *
 * <p>Whatever ends a run, its objects are destroyed first: the end of what it
 * measures, an error, {@link Thread#interrupt()} and the end of the JVM
 * (Ctrl-C, SIGTERM, {@link System#exit}), which waits for that. Only a JVM
 * that is killed, or ended with {@link Runtime#halt}, leaves them:
 * {@link #cleanup} then destroys them.
 */
public final class Probe {
    private Probe() {}

    /**
     * Measures a server. It takes from some seconds to minutes, and opens its
     * own connections.
     *
     * <p>Whatever was found is a result, not an exception: so is a run that
     * could not be done ({@link ProbeResult#exit()},
     * {@link ProbeResult#problems()}).
     *
     * <p>Interrupting the thread stops the measuring: the request under way
     * is waited for (at most {@link ClientOptions#timeout}), the objects of
     * the run are destroyed, and the result says what remains, with
     * {@link ProbeExit#FAILED} and no profile. The thread stays interrupted.
     *
     * @param options the server, and what to do
     * @return what was found
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the options
     *     cannot be, before anything is sent
     * @throws IllegalStateException if the JVM is already ending
     */
    public static ProbeResult run(ProbeOptions options) {
        return call(options, Native::kmip_probe_run);
    }

    /**
     * Destroys what a run that was killed left, and nothing else: the objects
     * the {@link ProbeOptions#ledger} lists, or those with the names of the
     * {@link ProbeOptions#run}. Of the other options it reads the connection,
     * the ports and the transports, which are those of the run. It can be
     * repeated, and nothing stops it once it has started.
     *
     * @param options the server, and the run to clean up after
     * @return what became of each object
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the options
     *     cannot be, before anything is sent
     * @throws IllegalStateException if the JVM is already ending
     */
    public static ProbeResult cleanup(ProbeOptions options) {
        return call(options, Native::kmip_probe_cleanup);
    }

    /**
     * The command {@code kmipkit-probe}, whole, with its options
     * (docs/probe.md) and the variables {@code KMIPKIT_PROBE_*}, where the
     * passwords go: it writes on the standard output and error of the process
     * and the files of the run. Interrupting the thread stops it as Ctrl-C
     * does.
     *
     * @param arguments its arguments
     * @return its exit code: the number of a {@link ProbeExit}
     * @throws IllegalStateException if the JVM is already ending
     */
    public static int command(String... arguments) {
        try (Running running = new Running()) {
            int[] code = {ProbeExit.FAILED.number()};
            Throwable[] failure = new Throwable[1];
            // In a thread of its own: the command calls no function of Java's
            // where this thread could see that it was interrupted.
            Thread work = new Thread(() -> code[0] = command(arguments, running.stop), "kmipkit-probe");
            work.setUncaughtExceptionHandler((thread, thrown) -> failure[0] = thrown);
            work.start();
            boolean interrupted = false;
            while (work.isAlive()) {
                try {
                    work.join();
                } catch (InterruptedException told) {
                    interrupted = true;
                    running.stop();
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
            if (failure[0] != null) {
                throw Library.rethrow(failure[0]);
            }
            return code[0];
        }
    }

    private static int command(String[] arguments, MemorySegment stop) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment texts = marshal.arena().allocate(ADDRESS, Math.max(arguments.length, 1));
            for (int index = 0; index < arguments.length; index++) {
                texts.setAtIndex(ADDRESS, index, marshal.cText(arguments[index], "an argument"));
            }
            MemorySegment code = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_probe_command(texts, arguments.length, stop, code, error);
            KmipException.check(status, error);
            return code.get(JAVA_INT, 0);
        }
    }

    /**
     * The command as a program. It ends the JVM with the exit code of the
     * command, also after Ctrl-C or SIGTERM, which stop it: what it had made
     * is destroyed first.
     *
     * @param arguments its arguments
     */
    public static void main(String[] arguments) {
        CountDownLatch over = new CountDownLatch(1);
        int[] code = {ProbeExit.FAILED.number()};
        // A JVM that a signal ends gives the code of the signal, whatever the
        // command says: this waits for the command and gives its own.
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                over.await();
            } catch (InterruptedException nobodyDoes) {
                return;
            }
            Runtime.getRuntime().halt(code[0]);
        }, "kmipkit-probe-exit"));
        try {
            code[0] = command(arguments);
        } catch (KmipException | UnsatisfiedLinkError | UnsupportedOperationException failure) {
            System.err.println("kmipkit-probe: " + failure.getMessage());
        } finally {
            over.countDown();
        }
        System.exit(code[0]);
    }

    private interface Function {
        int call(MemorySegment options, MemorySegment result, MemorySegment error);
    }

    private static ProbeResult call(ProbeOptions options, Function function) {
        if (options.connection() == null) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, "ProbeOptions.connection is not set");
        }
        Consumer<Event> trace = options.connection().trace();
        MemorySegment traceUser = trace == null ? MemorySegment.NULL : Upcalls.register(trace);
        MemorySegment progressUser = MemorySegment.NULL;
        try (Running running = new Running(); Marshal marshal = new Marshal()) {
            progressUser = Upcalls.register(running.before(options.progress()));
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            int status = function.call(
                options.write(marshal, traceUser, progressUser, running.stop), out, error);
            KmipException.check(status, error);
            MemorySegment result = out.get(ADDRESS, 0);
            try {
                return ProbeResult.read(result);
            } finally {
                Native.kmip_probe_result_free(result);
            }
        } finally {
            Upcalls.unregister(traceUser);
            Upcalls.unregister(progressUser);
        }
    }

    /**
     * A run under way, which the end of the JVM stops and waits for: Java
     * ends without waiting for a native call, and the objects of the run
     * would stay on the server.
     */
    private static final class Running implements AutoCloseable {
        final MemorySegment stop = Native.kmip_probe_stop_new();
        private final Thread hook = new Thread(this::end, "kmipkit-probe-cleanup");
        private boolean over;

        Running() {
            try {
                Runtime.getRuntime().addShutdownHook(hook);
            } catch (IllegalStateException ending) {
                Native.kmip_probe_stop_free(stop);
                throw ending;
            }
        }

        synchronized void stop() {
            if (!over) {
                Native.kmip_probe_stop_now(stop);
            }
        }

        /**
         * The progress function of the run: {@code progress}, if any, and the
         * interruption of the thread, seen here before each request.
         */
        ProbeOptions.Progress before(ProbeOptions.Progress progress) {
            return (number, what) -> {
                try {
                    if (progress != null) {
                        progress.request(number, what);
                    }
                } finally {
                    if (Thread.currentThread().isInterrupted()) {
                        stop();
                    }
                }
            };
        }

        /** The JVM is ending. */
        private synchronized void end() {
            stop();
            while (!over) {
                try {
                    wait();
                } catch (InterruptedException ignored) {
                    // The end of the JVM waits all the same.
                }
            }
        }

        @Override
        public void close() {
            synchronized (this) {
                over = true;
                notifyAll();
                Native.kmip_probe_stop_free(stop);
            }
            try {
                Runtime.getRuntime().removeShutdownHook(hook);
            } catch (IllegalStateException ending) {
                // The JVM is ending, and the hook with it.
            }
        }
    }
}
