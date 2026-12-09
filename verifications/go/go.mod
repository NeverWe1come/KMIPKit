// kmipkit-verify-go: the verification battery of KMIPKit on the Go binding.
// A module of its own so that the binding's module keeps no dependency
// beyond the standard library; the binding is taken from this repository.
module github.com/NeverWe1come/KMIPKit/verifications/go

// The binding's minimum (runtime.AddCleanup).
go 1.24

require github.com/NeverWe1come/KMIPKit/bindings/go v0.0.0

replace github.com/NeverWe1come/KMIPKit/bindings/go => ../../bindings/go
