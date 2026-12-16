import io.github.kmipkit.Client;
import io.github.kmipkit.agility.CentralServer;
import io.github.kmipkit.agility.CheckAnswer;
import io.github.kmipkit.agility.CheckOutcome;
import io.github.kmipkit.agility.Connection;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.KmsCheck;
import io.github.kmipkit.agility.KmsReport;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.agility.RecipeCheck;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.agility.Store;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * Whether a KMS can make the keys of a policy, before the policy is
 * published: asked by the program of its own KMS, and by a central server of
 * the KMSs each program registered. The KMS is sent a <em>Query</em> and
 * nothing else, and no program applies the policy.
 *
 * <p>The folder is the first argument, and the variables are those of
 * {@code CentralExample}.
 */
public final class PolicyCheckExample {
    /** The policy its author thinks of publishing. */
    private static final String NEXT = """
        format: 1
        name: next
        recipes:
          next-dek:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
          next-legacy:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
          next-signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ML-DSA-65}
        """;

    private PolicyCheckExample() {}

    /** A connection to {@code host}, with the certificates of the environment. */
    private static Connection connection(String host, int port) {
        return new Connection(host).port(port).caFile(Common.required("KMIP_CA"))
            .identityFiles(Common.required("KMIP_CERT"), Common.required("KMIP_KEY"));
    }

    private static void show(String indent, KmsReport report) {
        for (RecipeCheck recipe : report.recipes()) {
            System.out.println(indent + Common.escaped(recipe.recipe()) + ": " + recipe.can() + ", "
                + Common.escaped(recipe.why()));
        }
    }

    public static void main(String[] args) throws InterruptedException {
        if (args.length < 1) {
            System.err.println("usage: PolicyCheckExample <the server's folder>");
            System.exit(2);
        }
        // [alone]
        try (Client client = Client.connect(Common.options()); Policy policy = Policy.fromYaml(NEXT)) {
            show("", policy.check(client));
        }
        // [/alone]

        String host = Common.variable("KMIP_HOST");
        String port = Common.variable("KMIP_PORT");
        Connection kms = connection(host != null ? host : "localhost", port != null ? Integer.parseInt(port) : 0);
        try (CentralServer central = CentralServer.builder(Path.of(args[0]), Common.required("CENTRAL_CERT"),
                 Common.required("CENTRAL_KEY"), Common.required("KMIP_CA")).address("127.0.0.1:0").start();
             Store store = Store.of(Source.central(connection("localhost", central.port())))) {
            ask(central, store, kms);
        }
    }

    private static void ask(CentralServer central, Store store, Connection kms) throws InterruptedException {
        // [ask]
        // The program says which of its KMSs may be checked: here two names
        // for one KMS.
        store.checkWith("main", kms);
        store.checkWith("backup", kms);
        List<CheckAnswer> answers = List.of();
        try (Guard guard = store.guard(Mode.ENFORCE)) {
            System.err.println("the program applies its policies: " + guard.mode());
            // The server asks every program, for 30 seconds at most. Just
            // started, the program may not listen yet: asked again, for 10
            // seconds.
            for (int tries = 0; tries < 100; tries++) {
                answers = central.check(NEXT, "*", Duration.ofSeconds(30));
                if (answers.stream().anyMatch(answer -> answer.outcome().state() == CheckOutcome.State.CHECKED)) {
                    break;
                }
                Thread.sleep(100);
            }
        }
        for (CheckAnswer answer : answers) {
            System.out.println(Common.escaped(answer.cn()) + ": " + answer.outcome().state());
            for (KmsCheck checked : answer.outcome().connections()) {
                if (checked.report() == null) {
                    System.out.println("  " + Common.escaped(checked.name()) + ": not checked: "
                        + Common.escaped(checked.error()));
                } else {
                    System.out.println("  " + Common.escaped(checked.name()) + ": KMIP " + checked.report().version());
                    show("    ", checked.report());
                }
            }
        }
        // [/ask]
        if (answers.stream().noneMatch(answer -> answer.outcome().state() == CheckOutcome.State.CHECKED)) {
            System.err.println("error: the program does not listen to the server");
            System.exit(1);
        }
    }
}
