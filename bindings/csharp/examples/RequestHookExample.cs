#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// One rule for every key the program makes, in one place: a function that sees each request before it leaves
/// (ClientOptions.RequestHook). This one refuses a Create that names any algorithm but AES, and puts every key it
/// makes in a group when the program did not name one. It looks at no other operation: a rule for all the keys of a
/// program would also look at Create Key Pair, Register, Import and the rest.
/// </summary>
internal static class RequestHookExample
{
    /// <summary>The group the rule puts new keys in.</summary>
    private const string Group = "kmipkit-example-by-policy";

    internal static int Run()
    {
        try
        {
            // Given where the client is made: every request of this client, and of every client of a pool made
            // with these options, passes through it.
            using var client = Client.Connect(Common.Options().WithRequestHook(Policy));
            Example(client);
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }

    /// <summary>A copy of <paramref name="item"/> with the group in every Attributes that has none.</summary>
    private static Item WithGroup(Item item)
    {
        if (item.Type != ItemType.Structure)
        {
            return item;
        }
        List<Item> children = item.Children.Select(WithGroup).ToList();
        if (item.Tag == Tag.Attributes && item.Child(Tag.ObjectGroup) is null)
        {
            children.Add(Item.Text(Tag.ObjectGroup, Group));
        }
        return Item.Structure(item.Tag, children);
    }

    /// <summary>
    /// The rule: given every request message (without the credentials of its header), says to send it as it is, to
    /// refuse it, or to send another message, the same with fields added. A batch is one message: every request in
    /// it is looked at. An item cannot change: the message to send is built anew.
    /// </summary>
    private static Verdict Policy(Item message)
    {
        var filled = new List<Item>();
        foreach (Item item in message.Children)
        {
            if (item.Child(Tag.Operation)?.EnumerationValue != Operation.Create)
            {
                filled.Add(item);
                continue;
            }
            if (item.Find(Tag.CryptographicAlgorithm) ?.EnumerationValue is { } algorithm
                && algorithm != CryptographicAlgorithm.Aes)
            {
                // Refused, not changed: the program asked for this algorithm.
                string named = Common.NameOf(Tag.CryptographicAlgorithm, algorithm);
                return Verdict.Refuse($"{named} keys are not allowed, only AES");
            }
            filled.Add(WithGroup(item));
        }
        return Verdict.Fill(Item.Structure(message.Tag, filled));
    }

    private static void Example(Client client)
    {
        // 1. A key the rule lets through, filled with the group. What would be sent shows it, without sending
        //    anything.
        CreateRequest request = new CreateRequest()
            .WithObjectType(ObjectType.SymmetricKey)
            .WithAttributes(new Attributes()
                .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
                .AddInteger(Tag.CryptographicLength, 256));
        if (client.PreviewRequest(request).Contains(Group, StringComparison.Ordinal))
        {
            Console.WriteLine($"the request carries the group {Group}, which the program did not write");
        }
        Id key = client.Create(request).UniqueIdentifier!;
        Console.WriteLine($"created {key}");
        try
        {
            // 2. A key the rule refuses: nothing reaches the server.
            try
            {
                Id? refused = client.CreateSymmetricKey(CryptographicAlgorithm.TripleDes, 192).Send().UniqueIdentifier;
                Console.Error.WriteLine("the rule let a Triple DES key through");
                Common.Remove(client, refused);
            }
            catch (KmipException error) when (error.Kind == ErrorKind.Refused)
            {
                Console.WriteLine($"refused: {error.Message}");
            }

            // 3. Without the rule, requests go as the program wrote them.
            client.SetRequestHook(null);
        }
        finally
        {
            Common.Remove(client, key);
        }
        Console.WriteLine($"destroyed {key}");
    }
}
