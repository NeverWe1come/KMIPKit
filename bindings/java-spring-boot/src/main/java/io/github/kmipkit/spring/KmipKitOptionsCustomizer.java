package io.github.kmipkit.spring;

import io.github.kmipkit.ClientOptions;

/**
 * Changes in code the options made from {@code kmipkit.*}, before the pool
 * is opened: a bean of this type, as many as wanted, in their order.
 */
@FunctionalInterface
public interface KmipKitOptionsCustomizer {
    /**
     * Changes the options.
     *
     * @param options the options, as the properties made them
     */
    void customize(ClientOptions options);
}
