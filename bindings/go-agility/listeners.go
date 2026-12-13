package agility

// #include "shim.h"
import "C"

import (
	"runtime/cgo"
)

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
