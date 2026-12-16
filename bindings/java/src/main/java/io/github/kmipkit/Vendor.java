package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * A product of a vendor the server is, so that what it adds to KMIP has names
 * (docs/vendors.md).
 *
 * @param product the product: {@code "Cosmian KMS"}
 *     ({@link io.github.kmipkit.vendors.Cosmian#PRODUCT}), or its first word
 * @param versioned whether the version below is given
 * @param major the version of the product
 * @param minor the version of the product
 * @param patch the version of the product
 */
public record Vendor(String product, boolean versioned, int major, int minor, int patch) {
    private static final long PRODUCT = Layouts.offset(Structs.KMIP_VENDOR, "product");
    private static final long VERSIONED = Layouts.offset(Structs.KMIP_VENDOR, "versioned");
    private static final long MAJOR = Layouts.offset(Structs.KMIP_VENDOR, "major");
    private static final long MINOR = Layouts.offset(Structs.KMIP_VENDOR, "minor");
    private static final long PATCH = Layouts.offset(Structs.KMIP_VENDOR, "patch");

    /**
     * Checks the product is named, and the version.
     *
     * @throws IllegalArgumentException if a number of the version is not from
     *     0 to 65535, what the C ABI takes
     */
    public Vendor {
        Objects.requireNonNull(product, "product");
        for (int number : new int[] {major, minor, patch}) {
            if (number < 0 || number > 65535) {
                throw new IllegalArgumentException("not a number of a version, from 0 to 65535: " + number);
            }
        }
    }

    /**
     * A product, whatever its version.
     *
     * @param product its name
     * @return the vendor
     */
    public static Vendor of(String product) {
        return new Vendor(product, false, 0, 0, 0);
    }

    /**
     * A product in a version: what it added later is not used with an older one.
     *
     * @param product its name
     * @param major the version
     * @param minor the version
     * @param patch the version
     * @return the vendor
     */
    public static Vendor of(String product, int major, int minor, int patch) {
        return new Vendor(product, true, major, minor, patch);
    }

    void write(Marshal marshal, MemorySegment structure, long offset) {
        // Each element of a list starts with its size too (kmip_vendor).
        structure.set(JAVA_LONG, offset, Structs.KMIP_VENDOR.byteSize());
        structure.set(ADDRESS, offset + PRODUCT, marshal.cText(product, "Vendor.product"));
        structure.set(JAVA_BOOLEAN, offset + VERSIONED, versioned);
        structure.set(JAVA_SHORT, offset + MAJOR, (short) major);
        structure.set(JAVA_SHORT, offset + MINOR, (short) minor);
        structure.set(JAVA_SHORT, offset + PATCH, (short) patch);
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.sized(Structs.KMIP_VENDOR);
        write(marshal, structure, 0);
        return structure;
    }
}
