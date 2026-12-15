//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"runtime/cgo"
	"unsafe"
)

// AsyncPoolOver is an asynchronous pool whose messages go through a
// transport of the caller instead of TLS: ClientOver for an AsyncPool.
// version is the version of KMIP to speak, or 0 to ask the server which.
//
// The pool has one connection: Exchange is called for one request at a time,
// in a goroutine of its own, so it may block. An exchange that is not
// answered in 120 seconds, or in the ExchangeTimeout of its call, fails with
// an error of kind StatusTimeout, and the transport is closed. Exchange may
// still be running then: Close should make it return. Close is called on the
// thread of the pool, or on the one that closes the pool, and must not wait.
//
// The pool cannot open the transport again and repeats nothing: once an
// exchange has failed and the transport is closed, every later request fails
// with an error of kind StatusConnection without sending anything. Make a
// new pool over a new transport then.
func AsyncPoolOver(transport Transport, version Version) (*AsyncPool, error) {
	if transport == nil {
		return nil, argumentError("no transport")
	}
	handle := cgo.NewHandle(transport)
	var pool *C.kmip_async_pool
	var failure *C.kmip_error
	if status := C.kmipkit_go_async_pool_over(C.uintptr_t(handle), C.uint32_t(version), &pool, &failure); status != C.KMIP_STATUS_OK {
		// The library has called close, which deleted the handle, as for
		// ClientOver.
		return nil, newError(status, failure)
	}
	return newAsyncPool(pool, optionHandles{}), nil
}

//export goAsyncExchange
func goAsyncExchange(user C.uintptr_t, request *C.uint8_t, length C.size_t, reply *C.kmip_async_reply) {
	transport := cgo.Handle(user).Value().(Transport)
	// The bytes live only until this returns.
	go answerExchange(transport, goBytes(unsafe.Pointer(request), length), reply)
}

// answerExchange makes one exchange and gives its answer exactly once,
// however Exchange ends: with an answer, an error, a panic, or the end of
// its goroutine (runtime.Goexit).
func answerExchange(transport Transport, message []byte, reply *C.kmip_async_reply) {
	// The whole request message, key material included: erased however
	// Exchange ends, once the answer, which may be in it, was copied. What
	// Exchange copied is its own.
	defer clear(message)
	var response []byte
	answered := false
	reason := "the transport ended its goroutine without an answer"
	defer func() {
		a := newArena()
		defer a.free()
		if !answered {
			C.kmip_async_reply_fail(reply, a.cMessage(reason))
			return
		}
		bytes := a.bytes(nonNil(response))
		C.kmip_async_reply_set(reply, bytes.data, bytes.len)
	}()
	defer func() {
		if failure := recover(); failure != nil {
			reason = fmt.Sprint("the transport panicked: ", failure)
		}
	}()
	got, err := transport.Exchange(message)
	if err != nil {
		reason = err.Error()
		return
	}
	response, answered = got, true
}
