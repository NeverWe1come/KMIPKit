#nullable enable

using System;
using System.Collections.Concurrent;
using System.Linq;

namespace KmipKit.Agility.Examples;

/// <summary>
/// Which policies each program is given: the central server's clients.yaml, by the Common Name of each program's
/// certificate. A policy given to the program reaches it (<em>Put</em>), and one no longer given is taken away
/// (<em>Notify</em>, then the program reads its set again).
/// <para>
/// The variables are those of <see cref="CentralExample"/>; the folder of the server is one of the example's own.
/// </para>
/// </summary>
internal static class PolicyTargetingExample
{
    /// <summary>A second policy, besides the sample.</summary>
    private const string Orders = """
        format: 1
        name: orders
        rules:
          - rule: no-rc4
            operations: [Create]
            field: Cryptographic Algorithm
            deny: [RC4]

        """;

    // [assign]
    /// <summary>
    /// The assignments: the programs whose Common Name starts with <c>pay-</c> are given <paramref name="pay"/>; every
    /// other program, <paramref name="others"/>. The first line that matches decides.
    /// </summary>
    private static void Assign(string folder, string pay, string others) => Common.Write(
        folder,
        $"""
        format: 1
        clients:
          - cn: pay-*
            policies: [{pay}]
          - cn: "*"
            policies: [{others}]

        """,
        "clients.yaml");
    // [/assign]

    private static void Given(Guard guard) =>
        Console.WriteLine($"given: [{string.Join(", ", guard.Policies().Select(policy => policy.Name))}]");

    private static void Told(Change change) =>
        Console.WriteLine($"the store: {change.Policy} {change.Kind}: {change.Message}");

    private static int Example(string folder)
    {
        Common.Write(folder, Common.Sample());
        Common.Write(folder, Orders, "orders.yaml");
        Assign(folder, "payments, orders", "payments");
        // [targeting]
        // The program: its certificate is that of KMIP_CERT, whose Common Name
        // does not start with pay-: it is given payments only.
        using var changes = new BlockingCollection<Change>();
        using CentralServer central = Common.Central(folder);
        using var store = new Store(Common.CentralSource(central));
        using Guard guard = store.Guard(Mode.Enforce);
        store.OnChange(changes.Add);
        Given(guard);
        Common.WaitListening(central);

        // Every program is given orders too: the server sends it.
        Assign(folder, "payments, orders", "payments, orders");
        Told(Common.Expect(changes, ChangeKind.Applied));
        Given(guard);

        // And then no longer: the server tells the program, which reads its
        // set again, and stops applying it.
        Assign(folder, "payments, orders", "payments");
        Told(Common.Expect(changes, ChangeKind.Withdrawn));
        Given(guard);
        // [/targeting]
        return 0;
    }

    internal static int Run() => Common.InFolder("targeting", Example);
}
