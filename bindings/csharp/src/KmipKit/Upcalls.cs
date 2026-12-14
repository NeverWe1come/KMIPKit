#nullable enable

using System;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// Unmanaged-to-managed callback trampolines (<see cref="UnmanagedCallersOnlyAttribute"/>)
/// and handle table for traces, custom transports, async completions, server handlers,
/// probe progress, and native logs. No managed exception ever crosses back into C.
/// </summary>
internal static unsafe class Upcalls
{
    private static readonly ConcurrentDictionary<nint, object> Targets = new();
    private static long _nextId;
    private static readonly ThreadLocal<int> InsideDepth = new();
    private static readonly ThreadLocal<bool> OnPoolThreadFlag = new();

    internal static int RegisteredCount => Targets.Count;
    internal static bool IsInside => InsideDepth.Value > 0;
    internal static bool IsOnPoolThread => OnPoolThreadFlag.Value;

    internal static nint Register(object target)
    {
        nint id = (nint)Interlocked.Increment(ref _nextId);
        Targets[id] = target;
        return id;
    }

    internal static void Unregister(nint user)
    {
        if (user != 0)
        {
            Targets.TryRemove(user, out _);
        }
    }

    internal static object? Get(nint user) =>
        user != 0 && Targets.TryGetValue(user, out var obj) ? obj : null;

    internal static void Guarded(Action action, bool poolThread = false)
    {
        InsideDepth.Value++;
        bool prevPool = OnPoolThreadFlag.Value;
        if (poolThread)
        {
            OnPoolThreadFlag.Value = true;
        }
        try
        {
            action();
        }
        catch
        {
            // Never allow a managed exception to unwind into C.
        }
        finally
        {
            OnPoolThreadFlag.Value = prevPool;
            InsideDepth.Value--;
        }
    }

    // ---- Trace callback ----------------------------------------------------

    internal static nint TracePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnTrace;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTrace(nint user, nint eventPtr)
    {
        Guarded(() =>
        {
            if (Get(user) is not Action<Event> callback || eventPtr == 0)
            {
                return;
            }
            var e = *(KmipEvent*)eventPtr;
            var ev = new Event(
                (EventKind)e.Kind,
                NativeRead.Text(e.Text),
                NativeRead.Text(e.Message),
                e.ElapsedUs,
                NativeRead.Text(e.Host),
                e.Port,
                e.Attempt,
                e.Attempts,
                NativeRead.Text(e.Error),
                CNames.Translate(NativeRead.Text(e.Hint)));
            callback(ev);
        });
    }

    // ---- Custom transport callbacks ----------------------------------------

    internal static nint TransportExchangePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nuint, nint, void>)&OnTransportExchange;

    internal static nint TransportClosePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, void>)&OnTransportClose;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTransportExchange(nint user, nint requestPtr, nuint len, nint reply)
    {
        Guarded(() =>
        {
            if (Get(user) is not ITransport transport)
            {
                FailReply(reply, "transport is no longer registered");
                return;
            }
            int byteLen = checked((int)len);
            byte[] request = new byte[byteLen];
            if (byteLen > 0)
            {
                new ReadOnlySpan<byte>((void*)requestPtr, byteLen).CopyTo(request);
            }
            byte[]? answer;
            try
            {
                answer = transport.Exchange(request);
                if (answer is null)
                {
                    FailReply(reply, "ITransport.Exchange returned null");
                    return;
                }
            }
            catch (Exception ex)
            {
                FailReply(reply, string.IsNullOrEmpty(ex.Message) ? ex.ToString() : ex.Message);
                return;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(request);
            }
            using var arena = new MarshalArena();
            var raw = arena.WriteBytes(answer);
            Native.kmip_reply_set(reply, raw.Data, raw.Len);
        });
    }

    private static void FailReply(nint reply, string reason)
    {
        using var arena = new MarshalArena();
        Native.kmip_reply_fail(reply, arena.WriteMessage(reason));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTransportClose(nint user)
    {
        Guarded(() =>
        {
            if (user != 0 && Targets.TryRemove(user, out var target) && target is ITransport transport)
            {
                transport.Dispose();
            }
        });
    }

    // ---- Async completion callbacks ----------------------------------------

    internal delegate void CompletionHandler(uint status, nint response, nint error);
    internal delegate void BatchCompletionHandler(uint status, nint results, nint error);

    internal static nint CompletionPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, nint, nint, void>)&OnCompletion;

    internal static nint BatchCompletionPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, nint, nint, void>)&OnBatchCompletion;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnCompletion(nint user, uint status, nint response, nint error)
    {
        Guarded(() =>
        {
            if (user != 0 && Targets.TryRemove(user, out var target) && target is CompletionHandler handler)
            {
                handler(status, response, error);
            }
        }, poolThread: true);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnBatchCompletion(nint user, uint status, nint results, nint error)
    {
        Guarded(() =>
        {
            if (user != 0 && Targets.TryRemove(user, out var target) && target is BatchCompletionHandler handler)
            {
                handler(status, results, error);
            }
        }, poolThread: true);
    }

    // ---- Server-to-client handler callbacks --------------------------------

    internal const string UnexpectedHandlerFailure = "the client failed to handle the request";

    internal static nint OnPutPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nint, uint>)&OnPut;

    internal static nint OnNotifyPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nint, uint>)&OnNotify;

    internal static nint OnQueryPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, uint, nint, nint, uint>)&OnQuery;

    internal static nint OnMessagePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, void>)&OnMessage;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnPut(nint user, nint requestPtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.PutHandler is null)
            {
                result = ResultReason.OperationNotSupported;
                return;
            }
            try
            {
                state.Handler.PutHandler(PutRequest.FromNative(requestPtr));
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception)
            {
                SetRefusal(refusal, UnexpectedHandlerFailure);
                result = ResultReason.GeneralFailure;
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnNotify(nint user, nint requestPtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.NotifyHandler is null)
            {
                result = ResultReason.OperationNotSupported;
                return;
            }
            try
            {
                state.Handler.NotifyHandler(NotifyRequest.FromNative(requestPtr));
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception)
            {
                SetRefusal(refusal, UnexpectedHandlerFailure);
                result = ResultReason.GeneralFailure;
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnQuery(nint user, nint requestPtr, uint version, nint responsePtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.QueryHandler is null)
            {
                result = 0;
                return;
            }
            try
            {
                var req = QueryRequest.FromNative(requestPtr);
                var current = QueryResponse.Read(responsePtr);
                var updated = state.Handler.QueryHandler(req, KmipVersionExtensions.FromNumber(version), current);
                if (updated is not null && !ReferenceEquals(updated, current))
                {
                    // Memory owned by state.QueryArena lives until the next callback or serve() ends.
                    state.ResetQueryArena();
                    updated.Write(state.QueryArena, responsePtr);
                }
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception)
            {
                SetRefusal(refusal, UnexpectedHandlerFailure);
                result = ResultReason.GeneralFailure;
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnMessage(nint user, uint version)
    {
        Guarded(() =>
        {
            if (Get(user) is HandlerState state)
            {
                state.Handler.MessageHandler?.Invoke(KmipVersionExtensions.FromNumber(version));
            }
        });
    }

    private static void SetRefusal(nint refusal, string? message)
    {
        if (refusal == 0 || string.IsNullOrEmpty(message))
        {
            return;
        }
        using var arena = new MarshalArena();
        Native.kmip_refusal_set_message(refusal, arena.WriteMessage(message));
    }

    // ---- Probe progress callback -------------------------------------------

    internal static nint ProbeProgressPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, ulong, nint, void>)&OnProbeProgress;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnProbeProgress(nint user, ulong number, nint what)
    {
        Guarded(() =>
        {
            if (Get(user) is Action<ulong, string> progress)
            {
                progress(number, NativeRead.Text(what) ?? string.Empty);
            }
        });
    }

    // ---- Log callback ------------------------------------------------------

    internal static nint LogPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, nint, nint, void>)&OnLog;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnLog(nint context, uint level, nint target, nint text)
    {
        Guarded(() => Logs.Deliver(level, NativeRead.Text(target), NativeRead.Text(text)));
    }
}

internal sealed class HandlerState : IDisposable
{
    internal Handler Handler { get; }
    internal MarshalArena QueryArena { get; private set; } = new();

    internal HandlerState(Handler handler)
    {
        Handler = handler;
    }

    internal void ResetQueryArena()
    {
        QueryArena.Dispose();
        QueryArena = new MarshalArena();
    }

    public void Dispose()
    {
        QueryArena.Dispose();
    }
}
