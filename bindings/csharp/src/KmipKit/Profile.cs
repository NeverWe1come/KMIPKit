#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;

namespace KmipKit;

/// <summary>Rationale note attached to a <see cref="ProfileEntry"/>.</summary>
public sealed record ProfileNote(
    string? Date,
    string? Change,
    string? Reason,
    string? Standard,
    string? Tested);

/// <summary>One wire-compatibility setting declared by a <see cref="Profile"/>.</summary>
public sealed record ProfileEntry(
    string Setting,
    Enum? Value,
    string? ValueName,
    string? Since,
    string? Until,
    ProfileNote Note);

/// <summary>How a server identifies itself as belonging to a <see cref="Profile"/>.</summary>
public sealed record ProfileIdentifies(
    string? VendorIdentification,
    string? ServerName,
    string? ProductName,
    VersionFrom? VersionFrom);

/// <summary>Result of identifying a KMIP server via <see cref="Client.DetectProfile"/> or <see cref="Profile.Identify"/>.</summary>
public sealed class DetectedProfile
{
    private DetectedProfile(
        string? vendorIdentification,
        string? serverName,
        string? productName,
        string? serverVersion,
        string? version,
        string? product,
        IReadOnlyList<Profile> profiles,
        Profile? nearest,
        string text)
    {
        VendorIdentification = vendorIdentification;
        ServerName = serverName;
        ProductName = productName;
        ServerVersion = serverVersion;
        Version = version;
        Product = product;
        Profiles = profiles;
        Nearest = nearest;
        Text = text;
    }

    /// <summary>Trimmed Vendor Identification reported by the server.</summary>
    public string? VendorIdentification { get; }

    /// <summary>Server Name from Server Information.</summary>
    public string? ServerName { get; }

    /// <summary>Product Name from Server Information.</summary>
    public string? ProductName { get; }

    /// <summary>Raw Server Version text reported by the server.</summary>
    public string? ServerVersion { get; }

    /// <summary>Parsed <c>major.minor.patch</c> version, if available.</summary>
    public string? Version { get; }

    /// <summary>Recognized product name, if any profile matched.</summary>
    public string? Product { get; }

    /// <summary>Exact matching profiles (loaded profiles before built-in ones).</summary>
    public IReadOnlyList<Profile> Profiles { get; }

    /// <summary>First exact matching profile, or null if none matched.</summary>
    public Profile? Profile => Profiles.Count > 0 ? Profiles[0] : null;

    /// <summary>Nearest older known profile when no exact match exists.</summary>
    public Profile? Nearest { get; }

    /// <summary>Human-readable one-sentence summary of the detection result.</summary>
    public string Text { get; }

    internal static DetectedProfile Read(nint ptr)
    {
        nuint count = Native.kmip_detected_profile_count(ptr);
        var list = new List<Profile>(checked((int)count));
        for (nuint i = 0; i < count; i++)
        {
            nint p = Native.kmip_detected_profile_at(ptr, i);
            if (p != 0)
            {
                list.Add(new Profile(p));
            }
        }
        nint nearestPtr = Native.kmip_detected_nearest(ptr);
        return new DetectedProfile(
            NativeRead.Text(Native.kmip_detected_vendor_identification(ptr)),
            NativeRead.Text(Native.kmip_detected_server_name(ptr)),
            NativeRead.Text(Native.kmip_detected_product_name(ptr)),
            NativeRead.Text(Native.kmip_detected_server_version(ptr)),
            NativeRead.Text(Native.kmip_detected_version(ptr)),
            NativeRead.Text(Native.kmip_detected_product(ptr)),
            list.AsReadOnly(),
            nearestPtr == 0 ? null : new Profile(nearestPtr),
            NativeRead.Text(Native.kmip_detected_text(ptr)) ?? string.Empty);
    }

    /// <inheritdoc />
    public override string ToString() => Text;
}

/// <summary>
/// A server compatibility profile (<c>kmip_profile</c> in C): one product at one version,
/// carrying the settings required for interoperability.
/// </summary>
public sealed class Profile : IEquatable<Profile>
{
    private readonly nint _pointer;

    internal Profile(nint pointer)
    {
        _pointer = pointer;
        Product = NativeRead.Text(Native.kmip_profile_product(pointer)) ?? string.Empty;
        Version = NativeRead.Text(Native.kmip_profile_version(pointer)) ?? string.Empty;
    }

    /// <summary>Product display name (e.g., <c>"Cosmian KMS"</c>).</summary>
    public string Product { get; }

    /// <summary>Product version (e.g., <c>"5.30.0"</c>).</summary>
    public string Version { get; }

    /// <summary>Snake-case code identifier (e.g., <c>"cosmian_kms"</c>).</summary>
    public string Name => NativeRead.Text(Native.kmip_profile_name(_pointer)) ?? string.Empty;

    /// <summary>Provenance / measurement source declared by the profile.</summary>
    public string Source => NativeRead.Text(Native.kmip_profile_source(_pointer)) ?? string.Empty;

    /// <summary>True if built into <c>kmipkit_c</c>; false if loaded at runtime.</summary>
    public bool BuiltIn => Native.kmip_profile_built_in(_pointer);

    /// <summary>How a server identifies itself for this profile, or null if not detectable.</summary>
    public unsafe ProfileIdentifies? Identifies()
    {
        using var arena = new MarshalArena();
        var id = (KmipProfileIdentity*)arena.Alloc((nuint)sizeof(KmipProfileIdentity));
        id->Size = (nuint)sizeof(KmipProfileIdentity);
        if (!Native.kmip_profile_identifies(_pointer, (nint)id))
        {
            return null;
        }
        VersionFrom? from = id->VersionFrom == 0 ? null : (VersionFrom)id->VersionFrom;
        return new ProfileIdentifies(
            NativeRead.Text(id->VendorIdentification),
            NativeRead.Text(id->ServerName),
            NativeRead.Text(id->ProductName),
            from);
    }

    /// <summary>Vendor extension table associated with this profile, or null if none.</summary>
    public Vendor? Vendor()
    {
        string? product = NativeRead.Text(Native.kmip_profile_vendor(_pointer));
        if (product is null)
        {
            return null;
        }
        string[] parts = Version.Split('.');
        if (parts.Length == 3
            && ushort.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out ushort major)
            && ushort.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out ushort minor)
            && ushort.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out ushort patch))
        {
            return new Vendor(product, major, minor, patch);
        }
        return new Vendor(product);
    }

    /// <summary>All entries declared by this profile, each with its rationale note.</summary>
    public unsafe IReadOnlyList<ProfileEntry> Entries()
    {
        nuint count = Native.kmip_profile_entry_count(_pointer);
        var entries = new List<ProfileEntry>(checked((int)count));
        for (nuint i = 0; i < count; i++)
        {
            nint ptr = Native.kmip_profile_entry_at(_pointer, i);
            if (ptr == 0)
            {
                continue;
            }
            var e = *(KmipProfileEntry*)ptr;
            string setting = NativeRead.Text(e.Setting) ?? string.Empty;
            entries.Add(new ProfileEntry(
                setting,
                ParseEntryValue(setting, e.Value),
                NativeRead.Text(e.ValueName),
                NativeRead.Text(e.Since),
                NativeRead.Text(e.Until),
                new ProfileNote(
                    NativeRead.Text(e.Date),
                    NativeRead.Text(e.Change),
                    NativeRead.Text(e.Reason),
                    NativeRead.Text(e.Standard),
                    NativeRead.Text(e.Tested))));
        }
        return entries.AsReadOnly();
    }

    private static Enum? ParseEntryValue(string setting, uint number) => setting switch
    {
        "tag_names" => (TagNames)number,
        "enumeration_names" => (EnumerationNames)number,
        "mask_names" => (MaskNames)number,
        "extension_names" => (ExtensionNames)number,
        "json_numbers" => (JsonNumbers)number,
        "json_date_times" => (JsonDateTimes)number,
        "structure_types" => (StructureTypes)number,
        "xml_namespace" => (XmlNamespace)number,
        "text_reading" => (TextReading)number,
        "unreadable_attributes" => (UnreadableAttributes)number,
        "identifier_check" => (IdentifierCheck)number,
        "negotiation" => (Negotiation)number,
        _ => null,
    };

    /// <summary>The combined <see cref="KmipKit.Settings"/> specified by this profile.</summary>
    public unsafe Settings Settings()
    {
        using var arena = new MarshalArena();
        var s = (KmipSettings*)arena.Alloc((nuint)sizeof(KmipSettings));
        s->Size = (nuint)sizeof(KmipSettings);
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_profile_settings(_pointer, (nint)s, errPtr), errPtr);
        return KmipKit.Settings.FromNative(*s);
    }

    /// <summary>Negotiation setting specified by this profile, or null if unset.</summary>
    public Negotiation? Negotiation()
    {
        uint num = Native.kmip_profile_negotiation(_pointer);
        return num == 0 ? null : (Negotiation)num;
    }

    /// <summary>All built-in and dynamically loaded profiles known to the library.</summary>
    public static IReadOnlyList<Profile> All()
    {
        Library.EnsureLoaded();
        nuint count = Native.kmip_profile_count();
        var list = new List<Profile>(checked((int)count));
        for (nuint i = 0; i < count; i++)
        {
            nint p = Native.kmip_profile_at(i);
            if (p != 0)
            {
                list.Add(new Profile(p));
            }
        }
        return list.AsReadOnly();
    }

    /// <summary>Looks up a known profile by product name (display or snake_case) and exact version.</summary>
    public static unsafe Profile Find(string product, string version)
    {
        ArgumentNullException.ThrowIfNull(product);
        ArgumentNullException.ThrowIfNull(version);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_profile_find(
                arena.WriteText(product, nameof(product)),
                arena.WriteText(version, nameof(version)),
                outPtr,
                errPtr),
            errPtr);
        return new Profile(*(nint*)outPtr);
    }

    /// <summary>Identifies matching profiles from an already-received <see cref="QueryResponse"/>.</summary>
    public static unsafe DetectedProfile Identify(QueryResponse answer)
    {
        ArgumentNullException.ThrowIfNull(answer);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        var q = (QueryResponse.NativeStruct*)arena.Alloc((nuint)sizeof(QueryResponse.NativeStruct));
        q->Size = (nuint)sizeof(QueryResponse.NativeStruct);
        q->VendorIdentification = arena.WriteText(answer.VendorIdentification, "QueryResponse.VendorIdentification");
        q->ServerInformation = arena.WriteItem(answer.ServerInformation);
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_profile_identify((nint)q, outPtr, errPtr), errPtr);
        nint detectedPtr = *(nint*)outPtr;
        try
        {
            return DetectedProfile.Read(detectedPtr);
        }
        finally
        {
            Native.kmip_detected_free(detectedPtr);
        }
    }

    /// <summary>Loads a profile YAML file into the process registry and returns the profile for <paramref name="version"/>.</summary>
    public static unsafe Profile FromFile(string path, string version)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(version);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_profile_load_file(
                arena.WriteText(path, nameof(path)),
                arena.WriteText(version, nameof(version)),
                outPtr,
                errPtr),
            errPtr);
        return new Profile(*(nint*)outPtr);
    }

    /// <summary>Loads a profile from YAML text into the process registry and returns the profile for <paramref name="version"/>.</summary>
    public static unsafe Profile FromString(string text, string version)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(version);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_profile_load_text(
                arena.WriteText(text, nameof(text)),
                arena.WriteText(version, nameof(version)),
                outPtr,
                errPtr),
            errPtr);
        return new Profile(*(nint*)outPtr);
    }

    /// <summary>Loads all versions in a profile YAML file into the process registry.</summary>
    public static void Load(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_profile_load_file(arena.WriteText(path, nameof(path)), 0, 0, errPtr),
            errPtr);
    }

    /// <summary>Loads all versions from profile YAML text into the process registry.</summary>
    public static void LoadText(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_profile_load_text(arena.WriteText(text, nameof(text)), 0, 0, errPtr),
            errPtr);
    }

    /// <summary>Validates profile YAML text without loading it.</summary>
    public static void Validate(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        Library.EnsureLoaded();
        using var arena = new MarshalArena();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_profile_validate(arena.WriteText(text, nameof(text)), errPtr),
            errPtr);
    }

    /// <inheritdoc />
    public bool Equals(Profile? other) =>
        other is not null && Product == other.Product && Version == other.Version;

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is Profile other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => HashCode.Combine(Product, Version);

    /// <inheritdoc />
    public override string ToString() => $"{Product} {Version}";
}
