package io.github.kmipkit;

import java.util.Objects;

/**
 * The shortcut of <em>Modify Attribute</em>: what
 * {@code modifyAttribute(id, attribute)} returns. Rust:
 * {@code Call<ModifyAttributeRequest>}.
 *
 * @param <T> what {@link #send()} returns: {@link ModifyAttributeResponse}, or its future
 */
public final class ModifyAttributeCall<T> extends Shortcut<ModifyAttributeRequest, T, ModifyAttributeCall<T>> {
    ModifyAttributeCall(ModifyAttributeRequest request, Via<ModifyAttributeRequest, T> via) {
        super(request, via);
    }

    @Override
    ModifyAttributeCall<T> self() {
        return this;
    }

    /**
     * Says which value to change, for an attribute that has several:
     * <em>Current Attribute</em>. Rust: {@code .replacing(current)}.
     *
     * @param current the value the object has now
     * @return this shortcut
     */
    public ModifyAttributeCall<T> replacing(Item current) {
        request().currentAttribute(Objects.requireNonNull(current, "current"));
        return this;
    }
}
