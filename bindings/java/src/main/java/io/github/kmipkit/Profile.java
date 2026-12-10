package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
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
 *
 * <p>What a profile sets, and why, is in {@link #entries()}; every profile
 * the library has is in {@link #all()}. The library keeps them for as long
 * as the program runs: a profile can be used from any thread.
 */
public final class Profile {
    private static final long SETTING = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "setting");
    private static final long VALUE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "value");
    private static final long SINCE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "since");
    private static final long UNTIL = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "until");
    private static final long DATE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "date");
    private static final long CHANGE = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "change");
    private static final long REASON = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "reason");
    private static final long STANDARD = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "standard");
    private static final long TESTED = Layouts.offset(Structs.KMIP_PROFILE_ENTRY, "tested");

    /** The library's profile: never freed. */
    private final MemorySegment pointer;
    private final String product;
    private final String version;

    private Profile(MemorySegment pointer) {
        this.pointer = pointer;
        this.product = Read.cText(Native.kmip_profile_product(pointer));
        this.version = Read.cText(Native.kmip_profile_version(pointer));
    }

    /**
     * One setting of a profile, with why the profile sets it.
     *
     * @param setting the setting, as docs/profiles.md and the C ABI name it:
     *     {@code "mask_names"}, {@code "negotiation"}...
     * @param value the value the profile gives it: the constant of that
     *     setting's enumeration ({@link MaskNames#NUMBER},
     *     {@link Negotiation#UNREADABLE_IS_REFUSAL}...)
     * @param since the first version of the product that needs it:
     *     {@code "5.30.0"}
     * @param until the last version that needs it, or null if the later ones
     *     the profile knows need it too
     * @param note why
     */
    public record Entry(String setting, Enum<?> value, String since, String until, Note note) {}

    /**
     * Why a profile makes a choice: the fields of the {@code INTEROP} note the
     * library keeps with it (docs/interop.md).
     *
     * @param date when the behaviour of the server was observed, {@code YYYY-MM-DD}
     * @param change what the client does with the setting that it would not do without
     * @param reason what the server does, as observed
     * @param standard what the specification or the KMIP Profiles say, with the section
     * @param tested the test that shows what the setting does without the server
     */
    public record Note(String date, String change, String reason, String standard, String tested) {}

    /**
     * Every profile the library has, one per product and version it was
     * prepared for ({@code kmip_profile_count} and {@code kmip_profile_at} in C).
     *
     * @return the profiles
     */
    public static List<Profile> all() {
        List<Profile> all = new ArrayList<>();
        long count = Native.kmip_profile_count();
        for (long index = 0; index < count; index++) {
            all.add(new Profile(Native.kmip_profile_at(index)));
        }
        return Collections.unmodifiableList(all);
    }

    /**
     * The profile of {@code product} at {@code version}, if the library has
     * one ({@code kmip_profile_find} in C).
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
            MemorySegment found = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_find(
                marshal.cText(product, "product"), marshal.cText(version, "version"), found, error), error);
            return new Profile(found.get(ADDRESS, 0));
        }
    }

    /**
     * The product, as people call it: {@code "Cosmian KMS"}, whatever name
     * {@link #find} was given.
     *
     * @return the product
     */
    public String product() {
        return product;
    }

    /**
     * The version of the product: {@code "5.30.0"}.
     *
     * @return the version
     */
    public String version() {
        return version;
    }

    /**
     * The name of the profile's function in Rust, which {@link #find} also
     * accepts: {@code "cosmian_kms"}.
     *
     * @return the name
     */
    public String name() {
        return Read.cText(Native.kmip_profile_name(pointer));
    }

    /**
     * The product a connection with this profile is told, as
     * {@link ClientOptions#vendor} would, at the profile's version; null if the
     * library has no extensions of the product.
     *
     * @return the product, or null
     */
    public Vendor vendor() {
        String vendor = Read.cText(Native.kmip_profile_vendor(pointer));
        if (vendor == null) {
            return null;
        }
        String[] parts = version.split("\\.");
        return Vendor.of(vendor, Integer.parseInt(parts[0]), Integer.parseInt(parts[1]),
            Integer.parseInt(parts[2]));
    }

    /**
     * What the profile sets, one entry per setting, each with why.
     *
     * @return the entries
     */
    @SuppressWarnings("restricted") // an entry of the library, which lives for ever
    public List<Entry> entries() {
        List<Entry> entries = new ArrayList<>();
        long count = Native.kmip_profile_entry_count(pointer);
        for (long index = 0; index < count; index++) {
            MemorySegment entry = Native.kmip_profile_entry_at(pointer, index)
                .reinterpret(Structs.KMIP_PROFILE_ENTRY.byteSize());
            String setting = Read.text(entry, SETTING);
            entries.add(new Entry(setting, value(setting, entry.get(JAVA_INT, VALUE)),
                Read.text(entry, SINCE), Read.text(entry, UNTIL),
                new Note(Read.text(entry, DATE), Read.text(entry, CHANGE), Read.text(entry, REASON),
                    Read.text(entry, STANDARD), Read.text(entry, TESTED))));
        }
        return Collections.unmodifiableList(entries);
    }

    /** The constant of the enumeration of {@code setting} with that number; null for one this binding does not know. */
    private static Enum<?> value(String setting, int number) {
        return switch (setting) {
            case "tag_names" -> TagNames.of(number);
            case "enumeration_names" -> EnumerationNames.of(number);
            case "mask_names" -> MaskNames.of(number);
            case "extension_names" -> ExtensionNames.of(number);
            case "json_numbers" -> JsonNumbers.of(number);
            case "json_date_times" -> JsonDateTimes.of(number);
            case "structure_types" -> StructureTypes.of(number);
            case "xml_namespace" -> XmlNamespace.of(number);
            case "text_reading" -> TextReading.of(number);
            case "unreadable_attributes" -> UnreadableAttributes.of(number);
            case "identifier_check" -> IdentifierCheck.of(number);
            case "negotiation" -> Negotiation.of(number);
            default -> null;
        };
    }

    /**
     * What the profile sets, as one value: null where it says nothing. The
     * agreement on the version is apart, in {@link #negotiation()}.
     *
     * @return the settings
     */
    public Settings settings() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment settings = Settings.empty(marshal);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_profile_settings(pointer, settings, error), error);
            return Settings.read(settings);
        }
    }

    /**
     * What the profile says of the agreement on the KMIP version.
     *
     * @return what, or null if it says nothing
     */
    public Negotiation negotiation() {
        int number = Native.kmip_profile_negotiation(pointer);
        return number == 0 ? null : Negotiation.of(number);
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
