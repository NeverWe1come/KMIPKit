# Stability of the Go interface

Part of the [Go guide](../go.md). What can be relied on today, what can
change, and how to live with that. The project's releases, versions and
promises that hold for every language are in
[governance](../evaluating/governance.md#releases-and-versions); this page
is what they mean for a Go program.

## Where it stands

| | Today |
|---|---|
| Version | None of the module: no tag, so `go get` resolves a pseudo-version (`v0.0.0-20261209063103-3cf9b467ce9d`). The native library says `0.1.0` (`kmipkit.LibraryVersion()`), the same as the Rust crates. |
| Releases | None. No tag of the module (`bindings/go/v0.1.0` would be its form, as it lives in a subdirectory), no prebuilt native library. pkg.go.dev shows the module only if someone asks it to index a pseudo-version. |
| Changelog | None. The history is the commit log. |
| Compatibility promise | None for the Go interface before a first release: it can change from one commit to the next. A `v0` module promises nothing in Go's own terms either. |
| The package and the native library | Two things from one commit. Nothing checks, when the program starts, that they are from the same one: a mismatch shows as a link error (a function that is not there) or as behaviour other than these pages say. |

So a version of the binding is a commit. The pseudo-version in `go.mod`
names the commit of the package; the native library is whatever was built
from the clone:

```bash
go list -m github.com/NeverWe1come/KMIPKit-Final/bindings/go   # the commit of the package
git -C KMIPKit-Final rev-parse HEAD                              # the commit the library was built from
```

Keep the two the same, and write the commit down where a reviewer reads it
(the project's README, the image's labels).

## What does not change

| What | Why it can be relied on |
|---|---|
| The number of each `Status` | A number is never changed or used again; a new kind gets the next one ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test of the library holds the list, and the Go constants take their values from the C header. |
| The constants of the specification | `Tag...`, every enumeration and every mask are generated from the tables of the specification, named as it names them ([codegen.md](../codegen.md)). A value never changes: it is the specification's number. |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The oldest Go | 1.24: `go.mod` says `go 1.24`, and CI runs every test on 1.24 and on the newest Go ([where it is tested](install.md#where-it-is-tested)). |
| No dependency | The package imports the standard library and nothing else; `go.mod` has no `require`. A dependency added would be a change of `go.mod` that a reviewer sees. |

## What can change

Everything else, before a first release: the names of types and functions,
the fields of a request or a response, what a function returns, the kinds
of error. The shape (a request struct per operation, a method per
operation, a response struct, one `*Error` with a kind) is what the
examples and the other four languages are built on; that is a reason to
expect it to stay, not a promise.

The generated structs follow the C header. A field added to an operation
there is one more field of its request and response structs. That breaks
nothing written with field names (`kmipkit.GetRequest{UniqueIdentifier:
id}`), which is how every example writes them; a struct literal without
field names (`kmipkit.GetRequest{id, 0, 0, 0, nil}`) stops compiling, and
`go vet` already warns about those for types of another package.

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes.

## Written to grow without breaking

| What may be added | What a program does about it |
|---|---|
| A value of an enumeration of KMIP, or a vendor's | Nothing: an enumeration is a `uint32` type, so a value the package has no constant for is sent and received as it is, and prints as its number. |
| A kind of error | `Status` is a number. A kind of a newer native library keeps its number and prints as `STATUS 13`. A `switch` over `failure.Kind` with a `default` handles it. |
| An event of the trace | An `EventKind` of its own number, with its `Text`. |
| A setting | A new field of `Options`, whose zero value is the library's default: code that does not set it is unchanged. |

```go
func advice(err error) string {
	var failure *kmipkit.Error
	if !errors.As(err, &failure) {
		return err.Error()
	}
	switch failure.Kind {
	case kmipkit.StatusConnection, kmipkit.StatusTimeout:
		return "the server may be down: try later"
	case kmipkit.StatusServer:
		return "the server refused: " + failure.ResultMessage
	default:
		return failure.Message
	}
}
```

## Go itself

| | |
|---|---|
| cgo | The package is cgo and will stay cgo: the client is the native library ([decision 0020](../decisions/0020-the-bindings.md)). A pure-Go KMIP client is not planned. |
| `runtime.AddCleanup`, `runtime/cgo.Handle` | What the package relies on beyond cgo itself; both are in Go 1.24. |
| Raising the minimum | Not decided: there is no policy, such as "the two newest Go releases" (the ones the Go project supports). Raising it changes the `go` line of `go.mod`, and with `GOTOOLCHAIN=local` an older Go then says so. |

## Moving from one commit to the next

There is no migration guide because there is nothing yet to migrate from.
Until there are releases and a changelog:

1. Stay at a commit, and write down which: the pseudo-version in `go.mod`
   does that for the package.
2. To move, read `git log <old>..<new> -- bindings/go crates/kmipkit-ffi crates/kmipkit`
   in the clone: the commit messages say what changed.
3. `go get github.com/NeverWe1come/KMIPKit-Final/bindings/go@<commit>` (or
   move the clone), and build the native library again from the same
   commit. The compiler finds what was renamed. What it cannot find is a
   change of behaviour, and those are the commits to read: a default, what
   is retried, what is validated.
4. Build the program with `go build -a` once, if the library is found
   through pkg-config ([why](install.md#the-build-cache-and-kmipkitpc)),
   and deploy it with the new native library, never one of them alone.
5. Run the program against your server before trusting it. The library is
   tested against one real server
   ([what was tested](../interop.md#servers-tested)); yours may be another.

A program that keeps the binding behind an interface of its own has one
place to change
([how](../evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).

## What does not exist

- A release, a tag of the module, a page on pkg.go.dev to count on, signed
  artifacts.
- A build of the native library to download, for any system: it is built
  from a clone ([installing today](install.md#installing-today)).
- A check, when the program starts, that the native library is the one the
  package was built for.
- A changelog, a deprecation policy, or a written promise of semantic
  versioning; no tool in CI (`apidiff`, `gorelease`) compares the Go
  interface between commits.
- A long-term-support branch or backports.
- A policy for raising the minimum Go.
- Tested cross-compiling, fully static binaries, musl, or Linux on arm64
  ([what cgo costs](install.md#what-cgo-costs)).
