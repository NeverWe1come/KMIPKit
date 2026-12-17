#nullable enable

using System;

using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// Envelope encryption: seal data here with a key of its own, used once, that a key of the KMS protects. The KMS sees
/// 32 bytes per message, never the data, and its key never leaves it. The context is not stored: data opens only with
/// the context it was sealed with. docs/envelope.md says when to use this, and how.
/// </summary>
internal static class EnvelopeExample
{
    internal static int Run() => Common.Run(client =>
    {
        Id? keyId = null;
        try
        {
            keyId = client.CreateAesKey(256)
                .WithName("kmipkit-csharp-envelope")
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .Send().UniqueIdentifier;
            client.Activate(keyId!).Send();
            string key = keyId!.Text!;

            byte[] iban = System.Text.Encoding.UTF8.GetBytes("ES91 2100 0418 4502 0005 1332");
            using var envelope = new Envelope(key);
            // One Encrypt of the KMS: it encrypts the data key, not the data.
            byte[] sealedData = envelope.Seal(client, iban, "table=users;column=iban"u8);
            // What the sealed data says of itself, without the KMS.
            SealedInfo info = Envelope.Info(sealedData);
            string named = info.Key == key ? "created here" : info.Key;
            Console.WriteLine($"{iban.Length} bytes sealed to {sealedData.Length}, under the KMS key {named}");

            // One Decrypt of the KMS. The array is the program's to erase.
            byte[] opened = envelope.Open(client, sealedData, "table=users;column=iban"u8);
            Console.WriteLine("opened: " + System.Text.Encoding.UTF8.GetString(opened));
            Array.Clear(opened);

            // With another context it does not open.
            try
            {
                envelope.Open(client, sealedData, "table=users;column=name"u8);
                throw new InvalidOperationException("sealed data opened with another context");
            }
            catch (KmipException moved) when (moved.Kind == ErrorKind.Integrity)
            {
                Console.WriteLine($"with another context: {moved.Kind}");
            }
        }
        finally
        {
            Common.Remove(client, keyId);
        }
    });
}
