package io.github.kmipkit.jetbrains;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.List;
import org.junit.Test;

public class ToolTest {
    @Test
    public void policiesAreToldByTheirNameOrTheSchemaComment() {
        assertTrue(Tool.isPolicyFile("payments.kmip-policy.yaml", ""));
        assertTrue(Tool.isPolicyFile("p.yaml",
            "# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json\n"));
        assertFalse(Tool.isPolicyFile("clients.yaml", "format: 1\n"));
    }

    @Test
    public void theArgumentsAreAListWithTheFileAsItIs() {
        String file = "/tmp/a b;rm -rf $HOME`x`.kmip-policy.yaml";
        assertEquals(List.of("/opt/kmipkit", "policy", "validate", file, "--json"), Tool.validate("/opt/kmipkit", file));
    }

    @Test
    public void theProblemsOfValidateArePlacesInTheFile() {
        String json = "{\"path\":\"p/\",\"valid\":false,\"problems\":["
            + "{\"file\":\"p/a.yaml\",\"line\":6,\"column\":17,\"message\":\"rules[0].deny: ECD\"},"
            + "{\"file\":\"p/b.yaml\",\"line\":1,\"column\":1,\"message\":\"other\"},"
            + "{\"file\":null,\"line\":null,\"column\":null,\"message\":\"clients.yaml\"}]}";
        assertEquals(List.of(new Tool.Problem(5, 16, "rules[0].deny: ECD"), new Tool.Problem(0, 0, "clients.yaml")),
            Tool.problems(json, "p/a.yaml"));
        assertEquals(List.of(), Tool.problems("{\"path\":\"a\",\"valid\":true,\"problems\":[]}", "a"));
        assertThrows(IllegalArgumentException.class, () -> Tool.problems("{\"error\":{}}", "a"));
        assertThrows(IllegalArgumentException.class, () -> Tool.problems("not json", "a"));
    }
}
