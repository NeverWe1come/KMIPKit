//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"runtime"
	"runtime/cgo"
)

// What the Options of an AsyncPool said can be changed while it is used,
// from any goroutine, the one of a trace included. The methods below send
// nothing and do not wait. They hold for the requests that take a connection
// after them, over a connection already open or a new one; a request already
// on a connection keeps what it had. ValidateRequest and PreviewRequest see
// them at once.

// change makes a change of the pool with f, which calls nothing, and returns
// any status, if the arena has an error.
func (p *AsyncPool) change(f func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status) error {
	return p.with(func(pool *C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		var failure *C.kmip_error
		status := f(pool, a, &failure)
		if a.err != nil {
			return a.err
		}
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// AddCredential is Client.AddCredential for the pool: the credential goes
// with every request from now on.
func (p *AsyncPool) AddCredential(credential *Item) error {
	return p.change(func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status {
		item := a.item(credential)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmip_async_pool_add_credential(pool, item, failure)
	})
}

// RemoveCredential is Client.RemoveCredential for the pool: a credential
// added with AddCredential or given in Options is sent no more. It returns
// whether there was one. To renew a ticket, add the new one first, so that
// no request goes without.
func (p *AsyncPool) RemoveCredential(credential *Item) (bool, error) {
	var removed C.bool
	err := p.change(func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status {
		item := a.item(credential)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmip_async_pool_remove_credential(pool, item, &removed, failure)
	})
	return bool(removed), err
}

// AddVendor is Client.AddVendor for the pool: one more product the server
// is.
func (p *AsyncPool) AddVendor(vendor Vendor) error {
	return p.change(func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status {
		v := a.vendor(vendor)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmip_async_pool_add_vendor(pool, &v, failure)
	})
}

// SetUnreadableAttributes changes what the pool does with attributes it
// cannot read.
func (p *AsyncPool) SetUnreadableAttributes(what UnreadableAttributes) error {
	return p.change(func(pool *C.kmip_async_pool, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmip_async_pool_set_unreadable_attributes(pool, C.uint32_t(what), failure)
	})
}

// SetSettings is Client.SetSettings for the pool, for every goroutine that
// shares it: what s says over what the pool had; a field of s that is 0
// leaves that setting as it was. A call (CallOptions) or a batch still comes
// before them.
func (p *AsyncPool) SetSettings(s Settings) error {
	return p.change(func(pool *C.kmip_async_pool, _ *arena, failure **C.kmip_error) C.kmip_status {
		settings := settingsToC(s)
		return C.kmip_async_pool_set_settings(pool, &settings, failure)
	})
}

// Settings are the settings of the pool as they are now: what it was told,
// and what its profile says where it was not told anything; 0 where neither
// says anything, which is the standard.
func (p *AsyncPool) Settings() (Settings, error) {
	settings := C.kmip_settings{size: C.sizeof_kmip_settings}
	err := p.change(func(pool *C.kmip_async_pool, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmip_async_pool_settings(pool, &settings, failure)
	})
	if err != nil {
		return Settings{}, err
	}
	return settingsFromC(&settings), nil
}

// SetTrace sets the function told what the requests of the pool do from now
// on; nil stops tracing. It is called on the thread of the pool, which every
// answer needs: it must not block. The requests sent before may still call
// the old function until they are answered; then it is let go.
func (p *AsyncPool) SetTrace(trace func(Event)) error {
	// Alone, not shared as the other changes: a request reads held.trace.
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held == nil {
		return errClosed("asynchronous pool")
	}
	var handle cgo.Handle
	if trace != nil {
		handle = cgo.NewHandle(trace)
	}
	var failure *C.kmip_error
	if status := C.kmipkit_go_async_set_trace(p.held.pool, C.uintptr_t(handle), &failure); status != C.KMIP_STATUS_OK {
		deleteHandle(handle)
		return newError(status, failure)
	}
	old := p.held.trace
	old.next = newAsyncTrace(handle)
	p.held.trace = old.next
	return nil
}

// asyncTrace is a trace given to an asynchronous pool; its handle is deleted
// when nothing refers to it any more.
//
// A request may call the trace the pool had when it was sent, and those
// given since, until its completion function is called. So each refers to
// the one that replaced it, and a Pending in flight to the first: a trace
// that was replaced goes with the last request that could call it, and no
// list of them grows.
type asyncTrace struct {
	next *asyncTrace
}

func newAsyncTrace(handle cgo.Handle) *asyncTrace {
	trace := &asyncTrace{}
	runtime.AddCleanup(trace, deleteHandle, handle)
	return trace
}
