package io.github.kmipkit.agility;

import java.util.List;
import java.util.Map;

/**
 * The keys a client sees ({@link Guard#inventory(io.github.kmipkit.Client)}).
 *
 * @param keys the keys
 * @param complete false if the server did not give every key it says it has
 */
public record Inventory(List<InventoryKey> keys, boolean complete) {
    /** The inventory the library's JSON says. */
    static Inventory of(Map<?, ?> json) {
        return new Inventory(
            ((List<?>) json.get("keys")).stream().map(key -> InventoryKey.of((Map<?, ?>) key)).toList(),
            (Boolean) json.get("complete"));
    }
}
