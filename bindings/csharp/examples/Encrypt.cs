#nullable enable

using System;
using System.Text;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Encrypt
{
    internal static int Run() => Common.Run(client =>
    {
        Id? keyId = null;
        try
        {
            keyId = client.CreateAesKey(256)
                .WithName("kmipkit-csharp-encrypt")
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .Send().UniqueIdentifier;
            client.Activate(keyId!).Send();

            var gcm = new CryptographicParameters()
                .WithBlockCipherMode(BlockCipherMode.Gcm)
                .WithTagLength(16)
                .WithIvLength(96)
                .WithRandomIv(true);

            byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("confidential message");
            byte[] aad = System.Text.Encoding.UTF8.GetBytes("header-v1");

            EncryptResponse enc = client.Encrypt(keyId!, plaintext)
                .WithParameters(gcm)
                .WithAdditionalData(aad)
                .Send();
            Console.WriteLine($"encrypted ({enc.Data?.Length ?? 0} bytes)");

            DecryptCall<DecryptResponse> decCall = client.Decrypt(keyId!, enc.Data!)
                .WithParameters(gcm)
                .WithAdditionalData(aad);
            if (enc.IvCounterNonce is not null) decCall.WithIv(enc.IvCounterNonce);
            if (enc.AuthenticatedEncryptionTag is not null) decCall.WithTag(enc.AuthenticatedEncryptionTag);

            DecryptResponse dec = decCall.Send();
            Console.WriteLine("decrypted: " + System.Text.Encoding.UTF8.GetString(dec.Data ?? []));
        }
        finally
        {
            Common.Remove(client, keyId);
        }
    });
}
