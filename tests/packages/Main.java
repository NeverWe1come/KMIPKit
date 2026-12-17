import io.github.kmipkit.Kmip;
import io.github.kmipkit.agility.Policy;

/** A program of an empty project: the jars and nothing else (try.sh). */
public class Main {
    public static void main(String[] args) {
        System.out.println("kmipkit_c " + Kmip.libraryVersion() + ", " + Kmip.openSslVersion());
        Policy policy = Policy.fromYaml("format: 1\nname: smoke\nrules: []\n");
        System.out.println("kmipkit_agility_c read the policy " + policy.name());
    }
}
