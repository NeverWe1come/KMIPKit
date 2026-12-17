package io.github.kmipkit.jetbrains;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * What the plugin needs of the tool {@code kmipkit}, without the IDE: its
 * arguments, always a list given to the program as they are (never a line
 * of a shell), and the reading of what it prints.
 */
public final class Tool {
    private Tool() {}

    /** A problem of a policy, its line and column counted from 0. */
    public record Problem(int line, int column, String message) {}

    private static final Pattern SCHEMA_COMMENT =
        Pattern.compile("(?m)^# yaml-language-server: \\$schema=\\S*kmip-policy\\.schema\\.json");

    /** Whether a file is a policy: by its name, or by the comment that names the schema. */
    public static boolean isPolicyFile(String name, CharSequence text) {
        return name.matches(".*\\.kmip-policy\\.ya?ml") || SCHEMA_COMMENT.matcher(text).find();
    }

    /** {@code kmipkit policy validate FILE --json}. */
    public static List<String> validate(String tool, String file) {
        return List.of(tool, "policy", "validate", file, "--json");
    }

    /**
     * The problems that {@code policy validate --json} printed for {@code file}; one
     * without a place is put at the start, one of another file is left out.
     *
     * @throws IllegalArgumentException when the output is not that document
     */
    public static List<Problem> problems(String json, String file) {
        JsonArray found;
        try {
            JsonElement document = JsonParser.parseString(json);
            found = document.getAsJsonObject().getAsJsonArray("problems");
        } catch (RuntimeException e) {
            found = null;
        }
        if (found == null) {
            throw new IllegalArgumentException("kmipkit policy validate --json did not print its document");
        }
        List<Problem> out = new ArrayList<>();
        for (JsonElement element : found) {
            JsonObject problem = element.getAsJsonObject();
            String of = text(problem, "file");
            if (of != null && !of.equals(file)) {
                continue;
            }
            out.add(new Problem(place(problem, "line"), place(problem, "column"), String.valueOf(text(problem, "message"))));
        }
        return out;
    }

    private static String text(JsonObject object, String key) {
        JsonElement value = object.get(key);
        return value == null || value.isJsonNull() ? null : value.getAsString();
    }

    private static int place(JsonObject object, String key) {
        JsonElement value = object.get(key);
        return value == null || value.isJsonNull() ? 0 : Math.max(value.getAsInt() - 1, 0);
    }
}
