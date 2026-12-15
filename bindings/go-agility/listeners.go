package agility

// #include "shim.h"
import "C"

import (
	"runtime/cgo"
	"sync"
	"unsafe"
)

// slot is the handle of the listener given to the library. It is apart from
// its guard or store so that their cleanup, which may not refer to them,
// deletes it too: one never closed leaks no handle.
type slot struct {
	mu     sync.Mutex
	handle cgo.Handle
}

// set replaces the handle (0: none) once the library has the new one: the
// old one is called no more.
func (s *slot) set(handle cgo.Handle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle != 0 {
		s.handle.Delete()
	}
	s.handle = handle
}

//export goAgilityFinding
func goAgilityFinding(user C.uintptr_t, found *C.kmip_agility_finding) {
	// Nothing may cross into the library: a panic of the listener ends here.
	defer func() { _ = recover() }()
	listener := cgo.Handle(user).Value().(func(Finding))
	// A field past the size the library gave is not there: an older
	// library's structure is smaller.
	size := uintptr(found.size)
	var finding Finding
	if fits(size, unsafe.Offsetof(found.policy), unsafe.Sizeof(found.policy)) {
		finding.Policy = C.GoString(found.policy)
	}
	if fits(size, unsafe.Offsetof(found.rule), unsafe.Sizeof(found.rule)) {
		finding.Rule = C.GoString(found.rule)
	}
	if fits(size, unsafe.Offsetof(found.kind), unsafe.Sizeof(found.kind)) {
		finding.Kind = FindingKind(found.kind)
	}
	if fits(size, unsafe.Offsetof(found.operation), unsafe.Sizeof(found.operation)) {
		finding.Operation = uint32(found.operation)
	}
	if fits(size, unsafe.Offsetof(found.message), unsafe.Sizeof(found.message)) {
		finding.Message = C.GoString(found.message)
	}
	if fits(size, unsafe.Offsetof(found.enforced), unsafe.Sizeof(found.enforced)) {
		finding.Enforced = bool(found.enforced)
	}
	listener(finding)
}

// fits is whether a field at offset, of length bytes, is within size.
func fits(size, offset, length uintptr) bool { return offset+length <= size }

//export goAgilityChange
func goAgilityChange(user C.uintptr_t, changed *C.kmip_agility_change) {
	defer func() { _ = recover() }()
	listener := cgo.Handle(user).Value().(func(Change))
	listener(changeOf(changed))
}

func changeOf(changed *C.kmip_agility_change) Change {
	size := uintptr(changed.size)
	var change Change
	if fits(size, unsafe.Offsetof(changed.policy), unsafe.Sizeof(changed.policy)) {
		change.Policy = C.GoString(changed.policy)
	}
	if fits(size, unsafe.Offsetof(changed.kind), unsafe.Sizeof(changed.kind)) {
		change.Kind = ChangeKind(changed.kind)
	}
	if fits(size, unsafe.Offsetof(changed.message), unsafe.Sizeof(changed.message)) {
		change.Message = C.GoString(changed.message)
	}
	return change
}
