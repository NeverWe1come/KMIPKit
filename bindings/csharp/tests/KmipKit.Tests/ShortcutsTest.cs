#nullable enable

using System;
using System.Text;
using KmipKit.Spec;
using Xunit;

namespace KmipKit.Tests;

public sealed class ShortcutsTest
{
    [Fact]
    public void ExercisesKeyAttributesCryptoAndLifecycleShortcuts()
    {
        var server = TestServer.Get();
        using var client = Client.Connect(server.Options());

        // CreateAesKey + Validate + Preview
        var createCall = client.CreateAesKey(256)
            .WithName("csharp-shortcut-aes")
            .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .WithAttribute(Item.Text(Tag.ContactInformation, "ops@example.com"));
        createCall.Validate();
        Assert.Contains("Create", createCall.Preview());

        Id keyId = createCall.Send().UniqueIdentifier!;

        // GetAttributes shortcut (the test server includes a non-standard Short Unique Identifier attribute)
        var attrs = client.GetAttributes(keyId)
            .WithAttribute(Tag.State)
            .WithAttribute(Tag.ContactInformation)
            .WithCall(new Call().WithUnreadableAttributes(UnreadableAttributes.Keep))
            .Send();
        Assert.Equal(State.PreActive, attrs.Attributes?.First(Tag.State)?.EnumerationValue);

        // AddAttribute, ModifyAttribute, DeleteAttribute
        client.AddAttribute(keyId, Item.Text(Tag.ObjectGroup, "tier-1")).Send();
        client.ModifyAttribute(keyId, Item.Text(Tag.ContactInformation, "sec@example.com")).Send();
        client.DeleteAttribute(keyId, Tag.ContactInformation).Send();

        // Locate shortcut
        var located = client.Locate().WithName("csharp-shortcut-aes").WithMaximumItems(10).Send();
        Assert.Contains(keyId, located.UniqueIdentifiers ?? []);

        // Activate + Encrypt/Decrypt shortcut
        client.Activate(keyId).Send();
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("shortcut crypto payload");
        var enc = client.Encrypt(keyId, plaintext).Send();
        Assert.NotNull(enc.Data);
        var dec = client.Decrypt(keyId, enc.Data!)
            .With(r => { if (enc.IvCounterNonce is not null) r.IvCounterNonce = enc.IvCounterNonce; })
            .Send();
        Assert.Equal(plaintext, dec.Data);

        // Register shortcut
        byte[] rawSecret = new byte[32];
        Random.Shared.NextBytes(rawSecret);
        Item symObj = Structures.SymmetricKey(Structures.KeyBlock(
            KeyFormatType.Raw, rawSecret, CryptographicAlgorithm.Aes, 256));
        Id regId = client.Register(symObj).WithName("csharp-registered").WithUsage(CryptographicUsageMask.Encrypt).Send().UniqueIdentifier!;
        Assert.False(string.IsNullOrEmpty(regId.Text));

        // Invalid Register argument
        var badReg = Assert.Throws<KmipLibraryException>(() => client.Register(Item.Text(Tag.NameValue, "not-an-object")));
        Assert.Equal(ErrorKind.InvalidArgument, badReg.Kind);

        // Validate & preview shortcuts for operations not implemented by the fake test server
        var pairCall = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048)
            .WithName("csharp-rsa-pair")
            .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
        pairCall.Validate();
        Assert.Contains("CreateKeyPair", pairCall.Preview());

        var rekeyCall = client.ReKey(keyId).WithName("csharp-shortcut-aes-v2");
        rekeyCall.Validate();
        Assert.Contains("ReKey", rekeyCall.Preview());

        byte[] msg = System.Text.Encoding.UTF8.GetBytes("sign me");
        var sigParams = new CryptographicParameters()
            .WithHashingAlgorithm(HashingAlgorithm.Sha256)
            .WithPaddingMethod(PaddingMethod.Pkcs1V1_5);
        client.Sign(keyId, msg).WithParameters(sigParams).Validate();
        client.SignatureVerify(keyId, msg, [1, 2, 3]).WithParameters(sigParams).Validate();
        client.Mac(keyId, msg).Validate();
        client.MacVerify(keyId, msg, [1, 2, 3]).Validate();
        client.Certify(keyId).WithName("cert-1").Validate();
        client.ReKeyKeyPair(keyId).Validate();

        // Cleanup via Retire (with and without known state)
        var reason = Structures.RevocationReason(RevocationReasonCode.CessationOfOperation);
        client.Retire(keyId, reason).WithState(State.Active).Send();
        client.Retire(regId, reason).Send();
    }
}
