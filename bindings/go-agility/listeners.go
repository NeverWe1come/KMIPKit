package agility

// #include "shim.h"
import "C"

import (
	"runtime/cgo"
	"sync"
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
	listener(Finding{
		Policy:    C.GoString(found.policy),
		Rule:      C.GoString(found.rule),
		Kind:      FindingKind(found.kind),
		Operation: uint32(found.operation),
		Message:   C.GoString(found.message),
		Enforced:  bool(found.enforced),
	})
}

//export goAgilityChange
func goAgilityChange(user C.uintptr_t, changed *C.kmip_agility_change) {
	defer func() { _ = recover() }()
	listener := cgo.Handle(user).Value().(func(Change))
	listener(changeOf(changed))
}

func changeOf(changed *C.kmip_agility_change) Change {
	return Change{
		Policy:  C.GoString(changed.policy),
		Kind:    ChangeKind(changed.kind),
		Message: C.GoString(changed.message),
	}
}
