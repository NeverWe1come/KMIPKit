import io.github.kmipkit.Attributes;
import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.DestroyResponse;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.spec.BatchErrorContinuationOption;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.UniqueIdentifier;

/**
 * Send several requests in one message: a batch.
 *
 * <p>The server performs the requests of a batch in order and answers them
 * all in one message. A request may leave out the object it acts on: the
 * server then uses the object of the request before it (the <em>ID
 * Placeholder</em>), so a key can be created and read, or created and
 * activated, without a round trip in between.
 */
public final class BatchExample {
    private BatchExample() {}

    static void example(Client client) {
        Id key;

        // 1. Two requests, one message. The requests are built as usual and
        //    added to the batch instead of sent. The second names no object:
        //    it acts on the one the first made.
        try (Batch batch = client.batch()) {
            Receipt<CreateResponse> created = batch.add(new CreateRequest()
                .objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(new Attributes()
                    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                    .addName(Common.uniqueName("batch"))
                    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                        CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)));
            Receipt<GetResponse> fetched = batch.add(new GetRequest()
                .uniqueIdentifier(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)));
            BatchResults results = batch.send();

            // A receipt remembers the operation, so each answer has its own type.
            key = results.get(created).uniqueIdentifier();
            byte[] bytes = client.keyBytes(results.get(fetched).object());
            System.out.println("one message created " + key + " and returned its "
                + bytes.length + " bytes");
        }

        // 2. Each request has its own outcome. send() fails only if the
        //    message could not be exchanged; a request the server refuses is
        //    an error of that request alone. By default the server stops at
        //    the first failure; Continue asks it to go on.
        try (Batch batch = client.batch()) {
            batch.onError(BatchErrorContinuationOption.CONTINUE);
            Receipt<DestroyResponse> destroyed = batch.add(new DestroyRequest().uniqueIdentifier(key));
            Receipt<GetResponse> fetched = batch.add(new GetRequest().uniqueIdentifier(key));
            BatchResults results = batch.send();

            System.out.println("destroy: " + outcome(results, destroyed));
            System.out.println("get after destroy: " + outcome(results, fetched));
            // The key must be gone whatever the second request said.
            results.get(destroyed);
        }
    }

    /** What became of one request of a batch. */
    static String outcome(BatchResults results, Receipt<?> receipt) {
        try {
            results.get(receipt);
            return "done";
        } catch (KmipException error) {
            return "refused (" + error.getMessage() + ")";
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(BatchExample::example));
    }
}
