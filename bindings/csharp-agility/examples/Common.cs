#nullable enable

using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// What the examples share: how to connect to the server the environment names, as the examples of the core do
/// (KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT, KMIP_KEY), a unique name, and how to leave nothing behind.
/// </summary>
internal static class Common
{
    /// <summary>A variable of the environment, or null if it is not set or is empty.</summary>
    internal static string? Variable(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    /// <summary>A variable that must be set; the program ends if it is not.</summary>
    internal static string Required(string name)
    {
        if (Variable(name) is { } value)
        {
            return value;
        }
        Console.Error.WriteLine($"error: {name} is not set");
        Environment.Exit(1);
        return string.Empty;
    }

    /// <summary>The port KMIP_PORT says; 5696 if it is not set.</summary>
    internal static ushort Port() =>
        Variable("KMIP_PORT") is { } port ? ushort.Parse(port, CultureInfo.InvariantCulture) : (ushort)5696;

    /// <summary>How to connect to the server the environment names.</summary>
    internal static ClientOptions Options()
    {
        ClientOptions options = new ClientOptions(Variable("KMIP_HOST") ?? "localhost").WithPort(Port());
        if (Variable("KMIP_CA") is { } ca)
        {
            options.WithCaFile(ca);
        }
        if (Variable("KMIP_CERT") is { } certificate && Variable("KMIP_KEY") is { } key)
        {
            options.WithCertificateFile(certificate).WithKeyFile(key);
        }
        return options;
    }

    /// <summary>
    /// <paramref name="text"/> with its control and format characters escaped: text of another program or of a KMS may
    /// hold anything, and it goes to a terminal.
    /// </summary>
    internal static string Escaped(string? text) => string.Concat((text ?? string.Empty).EnumerateRunes().Select(rune =>
        Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.PrivateUse
            or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
            ? $"\\u{{{rune.Value:x}}}"
            : rune.ToString()));

    /// <summary>A name no other run of the example has.</summary>
    internal static string UniqueName(string what) => $"kmipkit-example-{what}-{Environment.ProcessId}";

    /// <summary>A symmetric key of <paramref name="algorithm"/>, written by the program, not by a recipe.</summary>
    internal static CreateRequest SymmetricKey(uint algorithm, int length) => new()
    {
        ObjectType = ObjectType.SymmetricKey,
        Attributes = new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, algorithm)
            .AddInteger(Tag.CryptographicLength, length),
    };

    /// <summary>Puts a new version in the folder as a whole: written apart, then renamed over the old one.</summary>
    internal static void Write(string folder, string text)
    {
        string temporary = Path.Combine(folder, ".payments.yaml.new");
        File.WriteAllText(temporary, text);
        File.Move(temporary, Path.Combine(folder, "payments.yaml"), overwrite: true);
    }

    /// <summary>Removes an object from the server whatever state it is in.</summary>
    internal static void Retire(Client client, string identifier)
    {
        try
        {
            client.Retire(identifier, Structures.RevocationReason(RevocationReasonCode.CessationOfOperation)).Send();
        }
        catch (KmipException error)
        {
            Console.Error.WriteLine($"could not destroy {identifier}: {error.Message}");
        }
    }
}
