#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

/// <summary>
/// No ToString of the binding shows a secret: every byte string, password and one time password is
/// filled with a marker, and the marker never appears.
/// </summary>
public sealed class SecretsTest
{
    private const string Mark = "MARK-5e3c7a";

    private static byte[] Bytes => System.Text.Encoding.UTF8.GetBytes(Mark);

    /// <summary>An item with every kind of secret a structure can hold.</summary>
    private static Item SecretItem() => Item.Structure(
        Tag.CredentialValue,
        Item.Text(Tag.Username, "someone"),
        Item.Text(Tag.Password, Mark),
        Item.Text(Tag.OneTimePassword, Mark),
        Item.Bytes(Tag.KeyMaterial, Bytes));

    private static void Hidden(object value)
    {
        string text = value.ToString()!;
        Assert.False(text.Contains(Mark), $"{value.GetType().Name} shows a secret: {text}");
        Assert.DoesNotContain(Convert.ToHexString(Bytes), text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(Bytes), text);
    }

    /// <summary>A value of <paramref name="type"/> that holds the marker wherever it can, or null.</summary>
    private static object? Value(Type type)
    {
        if (type == typeof(byte[])) return Bytes;
        if (type == typeof(IReadOnlyList<byte[]>)) return new[] { Bytes };
        if (type == typeof(Item)) return SecretItem();
        if (type == typeof(IReadOnlyList<Item>)) return new[] { SecretItem() };
        if (type == typeof(OperationData)) return OperationData.Of(Bytes);
        if (type == typeof(Attributes)) return new Attributes().AddItem(SecretItem()).AddBytes(Tag.KeyMaterial, Bytes);
        // No text of a request or a response is a secret (checked below).
        if (type == typeof(string)) return "public";
        if (type == typeof(Id)) return Id.Of("an-id");
        return type.IsValueType ? Activator.CreateInstance(type) : null;
    }

    [Fact]
    public void NoRequestOrResponseShowsASecret()
    {
        TestServer.EnsureLibraryLoaded();
        var types = typeof(Client).Assembly.GetExportedTypes()
            .Where(type => !type.IsAbstract && (type.IsAssignableTo(typeof(Request)) || type.IsAssignableTo(typeof(Response))))
            .ToList();
        Assert.True(types.Count > 100, $"found {types.Count}");
        int filled = 0;
        foreach (Type type in types)
        {
            var constructor = type.GetConstructors().OrderByDescending(one => one.GetParameters().Length).First();
            object value = constructor.Invoke(constructor.GetParameters().Select(one => Value(one.ParameterType)).ToArray());
            foreach (var property in type.GetProperties())
            {
                Type kind = property.PropertyType;
                if (property.CanWrite && Value(kind) is { } given)
                {
                    property.SetValue(value, given);
                }
                filled += kind == typeof(byte[]) || kind == typeof(Item) || kind == typeof(Attributes) ? 1 : 0;
                // A text named for a secret would print in clear: there is none.
                Assert.False(
                    kind == typeof(string) && new[] { "Password", "Secret", "Passphrase" }.Any(property.Name.Contains),
                    $"{type.Name}.{property.Name} is a secret text that ToString would show");
            }
            Hidden(value);
        }
        Assert.True(filled > 100, $"filled {filled}");
    }

    [Fact]
    public void NoHandWrittenValueShowsASecret()
    {
        TestServer.EnsureLibraryLoaded();
        Hidden(SecretItem());
        Hidden(Item.Text(Tag.Password, Mark));
        Hidden(Item.Text(Tag.OneTimePassword, Mark));
        // Of a credential the library does not know: its value, or an item of a vendor in it.
        Hidden(Item.Text(Tag.CredentialValue, Mark));
        Hidden(Item.Structure(Tag.CredentialValue, Item.Text(0x540001, Mark)));
        Hidden(new Attributes().AddText(Tag.Password, Mark).AddItem(SecretItem()).AddBytes(Tag.KeyMaterial, Bytes));
        Hidden(new Call().WithExtension(SecretItem()));
        Hidden(OperationData.Of(Bytes));
        Hidden(new Reply(Bytes, 0));
        Hidden(new ClientOptions("h").WithCredential("someone", Mark).WithKeyPem(Bytes).WithCertificatePem(Bytes)
            .WithCaPem(Bytes).WithPkcs12(Bytes, Mark).WithKeyPassphrase(Mark));
        Hidden(new ListenerOptions("127.0.0.1:0").WithKeyPem(Bytes).WithCertificatePem(Bytes).WithCaPem(Bytes)
            .WithPkcs12(Bytes, Mark).WithKeyPassphrase(Mark));
    }

    [Fact]
    public void ATextOnSeveralLinesStaysOnItsLine()
    {
        TestServer.EnsureLibraryLoaded();
        string text = Item.Text(Tag.NameValue, "a\r\n\tb\u001b\u0085\u2028\u2029c").ToString();
        Assert.Contains(@"a\r\n\tb\u{1b}\u{85}\u{2028}\u{2029}c", text);
        Assert.Contains("cl\u00e9 \u2603", Item.Text(Tag.NameValue, "cl\u00e9 \u2603").ToString());
    }

    [Fact]
    public void ANameReferenceIsAnItemLikeTheOthers()
    {
        TestServer.EnsureLibraryLoaded();
        Item item = Item.NameReference(Tag.UniqueIdentifier, "x");
        Assert.Equal("x", item.TextValue);
        Item again = Item.Decode(Encoding.Ttlv, item.Encode(Encoding.Ttlv));
        Assert.Equal(ItemType.NameReference, again.Type);
        Assert.Equal("x", again.TextValue);
    }
}
