#nullable enable

using System;

namespace KmipKit;

/// <summary>
/// What a request hook (<see cref="ClientOptions.RequestHook"/>, <see cref="Client.SetRequestHook"/>, <see cref="AsyncPool.SetRequestHook"/>) says of a
/// request message: <see cref="Send"/> it as it is, <see cref="Refuse"/> it, or <see cref="Fill"/> it, sending
/// another in its place (docs/csharp/request-hook.md).
/// </summary>
public sealed class Verdict
{
    private static readonly Verdict AsItIs = new(null, null);

    private Verdict(string? reason, Item? message)
    {
        Reason = reason;
        Message = message;
    }

    /// <summary>Why the message is refused; null unless it is.</summary>
    public string? Reason { get; }

    /// <summary>The message to send instead; null unless there is one.</summary>
    public Item? Message { get; }

    /// <summary>Send the message as it is.</summary>
    public static Verdict Send() => AsItIs;

    /// <summary>
    /// Do not send it: the call throws a <see cref="KmipLibraryException"/> of the kind
    /// <see cref="ErrorKind.Refused"/>, whose message carries <paramref name="reason"/>.
    /// </summary>
    public static Verdict Refuse(string reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        return new Verdict(reason, null);
    }

    /// <summary>
    /// Send <paramref name="message"/> instead: the same message with fields added. Only its batch items are taken,
    /// and they may only add to what the program wrote; anything else makes the call throw
    /// <see cref="ErrorKind.Refused"/>.
    /// </summary>
    public static Verdict Fill(Item message)
    {
        ArgumentNullException.ThrowIfNull(message);
        return new Verdict(null, message);
    }
}
