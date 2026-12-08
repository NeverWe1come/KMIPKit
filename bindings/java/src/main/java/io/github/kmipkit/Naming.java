package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.List;

/**
 * How names are written and read in JSON and XML besides the names of the
 * specification: which products' names are understood, whether they are
 * written, and whether the values of KMIP's enumerations are written as
 * numbers ({@code kmip_naming} in C).
 */
public final class Naming {
    private static final long SIZE = Layouts.offset(Structs.KMIP_NAMING, "size");
    private static final long VENDORS = Layouts.offset(Structs.KMIP_NAMING, "vendors");
    private static final long VENDOR_NAMES = Layouts.offset(Structs.KMIP_NAMING, "vendor_names");
    private static final long HEXADECIMAL = Layouts.offset(Structs.KMIP_NAMING, "hexadecimal_enumerations");

    private final List<String> vendors = new ArrayList<>();
    private boolean vendorNames;
    private boolean hexadecimalEnumerations;

    /** The names of the specification only. */
    public Naming() {}

    /**
     * Understands the names of a product when reading.
     *
     * @param product its name ({@link Kmip#vendorProduct(String)})
     * @return this naming
     */
    public Naming vendor(String product) {
        vendors.add(product);
        return this;
    }

    /**
     * Whether the items of those products are written by name instead of in
     * hexadecimal.
     *
     * @param byName true to write them by name
     * @return this naming
     */
    public Naming vendorNames(boolean byName) {
        this.vendorNames = byName;
        return this;
    }

    /**
     * Whether the values of KMIP's enumerations are written in hexadecimal
     * instead of by name.
     *
     * @param hexadecimal true to write them as numbers
     * @return this naming
     */
    public Naming hexadecimalEnumerations(boolean hexadecimal) {
        this.hexadecimalEnumerations = hexadecimal;
        return this;
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.allocate(Structs.KMIP_NAMING);
        structure.set(JAVA_LONG, SIZE, Structs.KMIP_NAMING.byteSize());
        marshal.texts(structure, VENDORS, vendors, "Naming.vendors");
        structure.set(JAVA_BOOLEAN, VENDOR_NAMES, vendorNames);
        structure.set(JAVA_BOOLEAN, HEXADECIMAL, hexadecimalEnumerations);
        return structure;
    }

    @Override
    public String toString() {
        return "Naming[vendors=" + vendors + ", vendorNames=" + vendorNames
            + ", hexadecimalEnumerations=" + hexadecimalEnumerations + "]";
    }
}
