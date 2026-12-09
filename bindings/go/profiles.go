package kmipkit

/*
#include "kmipkit.h"
*/
import "C"

// Profile is a server profile: one product at one version, whose settings
// the library keeps (docs/profiles.md). It is chosen once, for a
// connection (Options.Profile); what the connection's options or a call
// say explicitly comes before it.
//
// A program that talks to several servers makes one client for each, with
// that server's profile, and sends the same calls to all of them: it never
// asks which server it is talking to.
type Profile struct {
	// Product is the product, as people call it: "Cosmian KMS" (any case),
	// or the name of its function in Rust, "cosmian_kms".
	Product string
	// Version is the version of the product: "5.30.0".
	Version string
}

// FindProfile is the profile of product at version, if the library has
// one. A product it has no profile for, or a version the profile was not
// prepared for, is an error of kind StatusInvalidArgument that names the
// products or the versions it knows, and suggests the nearest older version
// for the program to ask for explicitly: a newer server may have fixed what
// a profile works around, or broken something else, and the library does
// not guess.
func FindProfile(product, version string) (*Profile, error) {
	a := newArena()
	defer a.free()
	cProduct, cVersion := a.cText(product), a.cText(version)
	if a.err != nil {
		return nil, a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_profile_check(cProduct, cVersion, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return &Profile{Product: product, Version: version}, nil
}

// String is the product and its version: "Cosmian KMS 5.30.0".
func (p Profile) String() string { return p.Product + " " + p.Version }
