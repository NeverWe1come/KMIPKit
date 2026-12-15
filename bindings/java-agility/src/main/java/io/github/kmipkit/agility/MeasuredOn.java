package io.github.kmipkit.agility;

/**
 * The version of a product whose verification a {@link KmsReport} compares
 * with: the server's own may be another.
 *
 * @param product the product
 * @param version the version verified
 */
public record MeasuredOn(String product, String version) {}
