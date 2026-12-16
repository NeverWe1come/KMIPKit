#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Whether a KMS can make the keys of a policy, before the policy is published: asked by the program of its own KMS, and by
/// a central server of the KMSs each program registered. The KMS is sent a <i>Query</i> and nothing else, and no program
/// applies the policy.
/// <para>The folder is the first argument, and the variables are those of <c>CentralExample</c>.</para>
/// </summary>
internal static class PolicyCheckExample
{
    /// <summary>The policy its author thinks of publishing.</summary>
    private const string Next = """
        format: 1
        name: next
        recipes:
          next-dek:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
          next-legacy:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
          next-signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ML-DSA-65}

        """;

    /// <summary>A connection to <paramref name="host"/>, with the certificates of the environment.</summary>
    private static ServerConnection Connection(string host, ushort port) => new(host)
    {
        Port = port,
        CaFile = Common.Required("KMIP_CA"),
        CertificateFile = Common.Required("KMIP_CERT"),
        KeyFile = Common.Required("KMIP_KEY"),
    };

    private static void Show(string indent, KmsReport report)
    {
        foreach (RecipeCheck recipe in report.Recipes)
        {
            Console.WriteLine($"{indent}{Common.Escaped(recipe.Recipe)}: {recipe.Can}, {Common.Escaped(recipe.Why)}");
        }
    }

    internal static int Run(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("usage: PolicyCheckExample <the server's folder>");
            return 2;
        }
        // [alone]
        using (Client client = Client.Connect(Common.Options()))
        using (Policy policy = Policy.FromYaml(Next))
        {
            Show("", policy.Check(client));
        }
        // [/alone]

        ServerConnection kms = Connection(Common.Variable("KMIP_HOST") ?? "localhost", Common.Port());
        using CentralServer central = CentralServer.Start(new CentralOptions(
            args[0], Common.Required("CENTRAL_CERT"), Common.Required("CENTRAL_KEY"), Common.Required("KMIP_CA"))
        {
            Address = "127.0.0.1:0",
        });
        using var store = new Store(Source.Central(Connection("localhost", central.Port)));
        return Ask(central, store, kms);
    }

    private static int Ask(CentralServer central, Store store, ServerConnection kms)
    {
        // [ask]
        // The program says which of its KMSs may be checked: here two names
        // for one KMS.
        store.CheckWith("main", kms);
        store.CheckWith("backup", kms);
        IReadOnlyList<CheckAnswer> answers = [];
        bool isChecked = false;
        using (Guard guard = store.Guard(Mode.Enforce))
        {
            Console.Error.WriteLine($"the program applies its policies: {guard.Mode}");
            // The server asks every program, for 30 seconds at most. Just
            // started, the program may not listen yet: asked again, for 10
            // seconds.
            for (int tries = 0; tries < 100 && !isChecked; tries++)
            {
                if (tries > 0)
                {
                    Thread.Sleep(100);
                }
                answers = central.Check(Next, "*", TimeSpan.FromSeconds(30));
                isChecked = answers.Any(answer => answer.Outcome.State == CheckState.Checked);
            }
        }
        foreach (CheckAnswer answer in answers)
        {
            Console.WriteLine($"{Common.Escaped(answer.Cn)}: {answer.Outcome.State}");
            foreach (KmsCheck found in answer.Outcome.Connections)
            {
                if (found.Report is null)
                {
                    Console.WriteLine($"  {Common.Escaped(found.Name)}: not checked: {Common.Escaped(found.Error)}");
                }
                else
                {
                    Console.WriteLine($"  {Common.Escaped(found.Name)}: KMIP {found.Report.Version?.Label()}");
                    Show("    ", found.Report);
                }
            }
        }
        // [/ask]
        if (!isChecked)
        {
            Console.Error.WriteLine("error: the program does not listen to the server");
            return 1;
        }
        return 0;
    }
}
