package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;

/**
 * What one program answered to {@link CentralServer#check}.
 *
 * @param cn the Common Name of the program's certificate
 * @param connection the number of its connection, from 1, as in the server's
 *     status: two programs may have one name; null if it is not connected
 * @param outcome what it answered
 * @param hasTrouble whether it did not answer, or one of its KMSs could not
 *     be asked or cannot make the key of a recipe; a recipe not known, or a
 *     program without connections to check, is not trouble
 */
public record CheckAnswer(String cn, Long connection, CheckOutcome outcome, boolean hasTrouble) {
    /** The answers the library's JSON says. */
    static List<CheckAnswer> all(String json) {
        return ((List<?>) Json.read(json)).stream()
            .map(answer -> (Map<?, ?>) answer)
            .map(answer -> new CheckAnswer((String) answer.get("cn"), (Long) answer.get("connection"),
                CheckOutcome.of((Map<?, ?>) answer.get("outcome")), (boolean) answer.get("trouble")))
            .toList();
    }
}
