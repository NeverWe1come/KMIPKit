#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;

namespace KmipKit;

/// <summary>
/// Thread-safe native handle lifecycle guard:
/// - Tracks active calls and the clients a pool has lent.
/// - Prevents freeing while any call is running or any client is lent.
/// - Detects and rejects re-entrant calls or Dispose() from inside a callback on the same thread.
/// </summary>
internal sealed class HandleLock
{
    private readonly object _sync = new();
    private readonly Action<nint> _free;
    private readonly string _what;
    private readonly bool _oneAtATime;
    private readonly HashSet<int> _threads = new();
    private nint _handle;
    private int _calls;
    private int _held;
    private bool _closing;
    private bool _freeing;

    internal HandleLock(nint handle, Action<nint> free, string what, bool oneAtATime = false)
    {
        _handle = handle;
        _free = free;
        _what = what;
        _oneAtATime = oneAtATime;
    }

    internal bool IsClosed
    {
        get
        {
            lock (_sync)
            {
                return _handle == 0 || _closing;
            }
        }
    }

    /// <summary>Whether this thread is in a call with the handle: it is then in a callback of that call.</summary>
    internal bool IsInCallHere
    {
        get
        {
            lock (_sync)
            {
                return _threads.Contains(Environment.CurrentManagedThreadId);
            }
        }
    }

    internal T Use<T>(Func<nint, T> action)
    {
        int me = Environment.CurrentManagedThreadId;
        nint handle;
        lock (_sync)
        {
            if (_threads.Contains(me))
            {
                throw new InvalidOperationException(
                    $"the {_what} is already in a call on this thread: a callback cannot re-enter it");
            }
            while (_oneAtATime && _calls > 0 && !_closing)
            {
                Monitor.Wait(_sync);
            }
            if (_closing || _handle == 0)
            {
                throw new ObjectDisposedException(_what, $"the {_what} is closed");
            }
            _calls++;
            _threads.Add(me);
            handle = _handle;
        }
        try
        {
            return action(handle);
        }
        finally
        {
            lock (_sync)
            {
                _calls--;
                _threads.Remove(me);
                Monitor.PulseAll(_sync);
            }
        }
    }

    internal void Use(Action<nint> action)
    {
        Use(h =>
        {
            action(h);
            return 0;
        });
    }

    internal void Hold()
    {
        lock (_sync)
        {
            _held++;
        }
    }

    internal void Release()
    {
        lock (_sync)
        {
            _held--;
            Monitor.PulseAll(_sync);
        }
    }

    /// <summary>
    /// Refuses new calls, waits for those under way and frees the handle. <paramref name="closeLent"/>
    /// closes what the handle has lent, which is waited for too.
    /// </summary>
    internal bool Close(Action? closeLent = null)
    {
        int me = Environment.CurrentManagedThreadId;
        nint handle;
        lock (_sync)
        {
            if (_threads.Contains(me))
            {
                throw new InvalidOperationException(
                    $"the {_what} cannot be closed from inside a callback it invoked");
            }
            _closing = true;
            Monitor.PulseAll(_sync);
        }
        if (closeLent is not null)
        {
            // First, so that a call that waits for one of them goes on; then, what such a call was lent.
            closeLent();
            lock (_sync)
            {
                while (_calls > 0)
                {
                    Monitor.Wait(_sync);
                }
            }
            closeLent();
        }
        lock (_sync)
        {
            while (_freeing)
            {
                Monitor.Wait(_sync);
            }
            if (_handle == 0)
            {
                return false;
            }
            while (_calls > 0 || _held > 0)
            {
                Monitor.Wait(_sync);
            }
            if (_handle == 0)
            {
                return false;
            }
            handle = _handle;
            _freeing = true;
        }
        try
        {
            _free(handle);
        }
        finally
        {
            lock (_sync)
            {
                _handle = 0;
                _freeing = false;
                Monitor.PulseAll(_sync);
            }
        }
        return true;
    }

    /// <summary>
    /// Called from the finalizer of <paramref name="owner"/>: takes ownership only if idle and
    /// uncontended. If not, the finalizer runs again at a later collection.
    /// </summary>
    internal nint TryTakeForFinalizer(object owner)
    {
        if (!Monitor.TryEnter(_sync, 0))
        {
            GC.ReRegisterForFinalize(owner);
            return 0;
        }
        try
        {
            if (_handle == 0)
            {
                return 0;
            }
            if (_freeing || _calls > 0 || _held > 0)
            {
                GC.ReRegisterForFinalize(owner);
                return 0;
            }
            nint h = _handle;
            _handle = 0;
            _closing = true;
            return h;
        }
        finally
        {
            Monitor.Exit(_sync);
        }
    }
}
