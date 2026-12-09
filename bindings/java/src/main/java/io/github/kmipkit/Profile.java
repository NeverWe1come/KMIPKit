package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * A server profile: one product at one version, whose settings the library
 * keeps (docs/profiles.md). Given to {@link ClientOptions#profile(Profile)},
 * its settings apply to the connection wherever the options, a call or a
 * batch say nothing.
 *
 * <pre>{@code
 * Profile cosmian = Profile.find("Cosmian KMS", "5.30.0");
 * Client client = Client.connect(options.profile(cosmian));
 * }</pre>
 *
 * <p>A profile knows only the versions it was prepared for: any other is an
 * error that names the known ones, for the program to choose one explicitly.
 * A newer server may have fixed what a profile works around, or broken
 * something else, and the library does not guess.
 */
public final class Profile {
    private final String product;
    private final String version;

    private Profile(String product, String version) {
        this.product = product;
        this.version = version;
    }

    /**
     * The profile of {@code product} at {@code version}, if the library has
     * one ({@code kmip_profile_check} in C).
     *
     * @param product the product, as people name it ({@code "Cosmian KMS"}), in
     *     any case, or the name of its function in Rust ({@code "cosmian_kms"})
     * @param version its version ({@code "5.30.0"})
     * @return the profile
     * @throws KmipException of kind {@link ErrorKind#INVALID_ARGUMENT} if the
     *     library has no profile of that product, or none of that version: the
     *     message names the products or the versions it knows
     */
    public static Profile find(String product, String version) {
        Objects.requireNonNull(product, "product");
        Objects.requireNonNull(version, "version");
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_check(
                marshal.cText(product, "product"), marshal.cText(version, "version"), error), error);
        }
        return new Profile(product, version);
    }

    /**
     * The product, as it was given to {@link #find}.
     *
     * @return the product
     */
    public String product() {
        return product;
    }

    /**
     * The version of the product.
     *
     * @return the version
     */
    public String version() {
        return version;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Profile that && product.equals(that.product) && version.equals(that.version);
    }

    @Override
    public int hashCode() {
        return Objects.hash(product, version);
    }

    /** The product and its version: {@code "Cosmian KMS 5.30.0"}. */
    @Override
    public String toString() {
        return product + " " + version;
    }
}
