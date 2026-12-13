// Crypto-agility for KMIPKit in Go: a module of its own, so that a program
// that does not use it neither builds nor links it. The core's module is
// taken from this repository.
module github.com/NeverWe1come/KMIPKit/bindings/go-agility

// The core's minimum (runtime.AddCleanup).
go 1.24

require github.com/NeverWe1come/KMIPKit/bindings/go v0.0.0

replace github.com/NeverWe1come/KMIPKit/bindings/go => ../go
