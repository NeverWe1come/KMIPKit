#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class WrapExport
{
    internal static int Run() => Common.Run(client =>
    {
        Id? kek = null;
        Id? target = null;
        try
        {
            kek = client.CreateAesKey(256)
                .WithName("kmipkit-csharp-kek")
                .WithUsage(CryptographicUsageMask.WrapKey | CryptographicUsageMask.UnwrapKey)
                .Send().UniqueIdentifier;
            client.Activate(kek!).Send();

            target = client.CreateAesKey(256)
                .WithName("kmipkit-csharp-wrapped-key")
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .WithAttribute(Item.Bool(Tag.Extractable, true))
                .Send().UniqueIdentifier;

            Item wrapSpec = Item.Structure(
                Tag.KeyWrappingSpecification,
                Item.Enumeration(Tag.WrappingMethod, WrappingMethod.Encrypt),
                Item.Structure(
                    Tag.EncryptionKeyInformation,
                    client.UniqueIdentifier(Tag.UniqueIdentifier, kek!.Text!),
                    new CryptographicParameters()
                        .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap)
                        .ToItem()));

            GetResponse wrapped = client.Get(target!).WithWrappedWith(wrapSpec).Send();
            Console.WriteLine("exported wrapped object: " + wrapped.Object?.Tag);
        }
        finally
        {
            Common.Remove(client, target);
            Common.Remove(client, kek);
        }
    });
}
