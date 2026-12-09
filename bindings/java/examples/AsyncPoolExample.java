import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Retry;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Use the server without blocking a thread while a request is in flight.
 *
 * <p>The asynchronous pool takes the same options and the same requests as
 * the client of the other examples, and its methods return a
 * {@link CompletableFuture} at once. The pool has a thread of its own that
 * sends the requests over its connections; a hundred requests in flight are
 * one thread, not a hundred.
 */
public final class AsyncPoolExample {
    private static final int TASKS = 8;
    private static final int CONNECTIONS = 3;
    private static final int MESSAGES = 10;

    private AsyncPoolExample() {}

    /** A task: MESSAGES messages to encrypt, one after the other. */
    static CompletableFuture<EncryptResponse> task(AsyncPool pool, String key, Item parameters, int number) {
        CompletableFuture<EncryptResponse> previous = CompletableFuture.completedFuture(null);
        for (int message = 0; message < MESSAGES; message++) {
            byte[] data = ("message " + message + " of task " + number).getBytes(StandardCharsets.UTF_8);
            // Each message is sent when the one before has been answered.
            previous = previous.thenCompose(answered -> pool.encrypt(new EncryptRequest()
                .uniqueIdentifier(key)
                .cryptographicParameters(parameters)
                .data(data)));
        }
        return previous;
    }

    static void example() {
        // The options are the ones of the synchronous client: what they say
        // about retries, connections per request, the trace or the encoding
        // means the same. The first connection is opened now, to agree with
        // the server on the version of KMIP.
        ClientOptions options = Common.options().retry(Retry.of(3, Duration.ofMillis(100)));
        try (AsyncPool pool = AsyncPool.open(options, CONNECTIONS)) {
            Item parameters = new CryptographicParameters()
                .blockCipherMode(BlockCipherMode.GCM)
                .cryptographicAlgorithm(CryptographicAlgorithm.AES)
                .item();
            // join() waits for one answer: here, the key, before anything else.
            String key = pool.create(new CreateRequest()
                    .objectType(ObjectType.SYMMETRIC_KEY)
                    .attributes(new Attributes()
                        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                        .addName(Common.uniqueName("async"))
                        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)))
                .join().uniqueIdentifier().text();
            try {
                pool.activate(new ActivateRequest().uniqueIdentifier(key)).join();

                // The tasks: all of them are in flight at once, over the
                // connections of the pool, and no thread waits meanwhile.
                long started = System.nanoTime();
                List<CompletableFuture<EncryptResponse>> tasks = new ArrayList<>();
                for (int i = 0; i < TASKS; i++) {
                    tasks.add(task(pool, key, parameters, i));
                }
                CompletableFuture.allOf(tasks.toArray(CompletableFuture[]::new)).join();
                System.out.printf("%d messages encrypted by %d tasks over %d connections in %.3f ms%n",
                    TASKS * MESSAGES, TASKS, pool.idle(), (System.nanoTime() - started) / 1e6);
            } finally {
                // Remove the key, whatever happened. Only an active key needs
                // revoking: the result of that does not matter.
                pool.revoke(new RevokeRequest()
                        .uniqueIdentifier(key)
                        .revocationReason(Common.revocationReason(null)))
                    .exceptionally(notActive -> null)
                    .thenCompose(revoked -> pool.destroy(new DestroyRequest().uniqueIdentifier(key)))
                    .join();
            }
        }
        // Closing the pool waits for everything in flight, then stops its thread.
    }

    public static void main(String[] arguments) {
        try {
            example();
        } catch (CompletionException failure) {
            // A future that failed gives its error wrapped: unwrap it.
            if (failure.getCause() instanceof KmipException error) {
                System.exit(Common.report(error));
            }
            throw failure;
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
