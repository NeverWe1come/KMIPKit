# Stability of the Go interface

Part of the [Go guide](../go.md). What can be relied on today, what can
change, and how to live with that. The project's releases, versions and
promises that hold for every language are in [releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); this page
is what they mean for a Go program.

## Where it stands

| | Today |
|---|---|
| Version | `0.1.0`, the module's own: `ModuleVersion` in `bindings/go/version.go`. It is not tagged yet, so `go get` resolves a pseudo-version of the default branch (`v0.0.0-<date and time>-<commit>`: [install](install.md#installing-today)). The native library has its own version (`kmipkit.LibraryVersion()`, `0.1.0` today) and its ABI (`kmipkit.ABIVersion()`, `1`). |
| Releases | None made yet. The release workflow tags the module `bindings/go/vX.Y.Z` (the form Go requires of a module in a subdirectory) and makes a GitHub release whose notes say which `kmipkit_c` and which ABI it needs. Once tagged, `go get ...@v0.1.0` fetches it; no registry is involved. After the tag, the workflow asks proxy.golang.org for the new version, so that the proxy keeps it and pkg.go.dev learns of it ([releases](../releases.md#go)). |
| Changelog | [`bindings/go/CHANGELOG.md`](../../bindings/go/CHANGELOG.md); what exists is under *Unreleased*. |
| Compatibility promise | Semantic Versioning by compatibility. While the version is 0.x, a PATCH never breaks and a MINOR may, saying how in the changelog ([what a version number says](../releases.md#what-a-version-number-says)); a `v0` module promises nothing more in Go's own terms. Between two releases, the interface can change from one commit to the next. |
| The package and the native library | Compiled against the C headers, for their ABI (`kmipkit.ABI`, `1`). When the program starts, a library of another ABI stops it ([troubleshooting](troubleshooting.md#the-library-has-another-abi)). They work together when they have the same ABI and the library is the release of the headers or newer; an older library of the same ABI shows as a link error (a function that is not there). |

Until a first release, a version of the binding is a commit. The
pseudo-version in `go.mod` names the commit of the package; the native
library is whatever was built from the clone:

```bash
go list -m github.com/NeverWe1come/KMIPKit/bindings/go   # the commit of the package
git -C KMIPKit rev-parse HEAD                              # the commit the library was built from
```

Keep the two the same, the simple way to have a library the package fits,
and write the commit down where a reviewer reads it (the project's README,
the image's labels).

## What does not change

| What | Why it can be relied on |
|---|---|
| The number of each `Status` | A number is never changed or used again; a new kind gets the next one ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test of the library holds the list, and the Go constants take their values from the C header. |
| The constants of the specification | `Tag...`, every enumeration and every mask are generated from the tables of the specification, named as it names them ([codegen.md](../codegen.md)). A value never changes: it is the specification's number. |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The oldest Go | 1.24: `go.mod` says `go 1.24`, and CI runs every test on 1.24 and on the newest Go ([where it is tested](install.md#where-it-is-tested)). |
| No dependency | The package imports the standard library and nothing else; `go.mod` has no `require`. A dependency added would be a change of `go.mod` that a reviewer sees. |

## What can change

Everything else, in a MINOR release while the version is 0.x: the names of types and functions,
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
| A kind of error | `Status` is a number. A kind of a newer native library keeps its number and prints as `STATUS 14`. A `switch` over `failure.Kind` with a `default` handles it. |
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
Once there are releases, the changelog says what a MINOR changed or
removed. Until then:

1. Stay at a commit, and write down which: the pseudo-version in `go.mod`
   does that for the package.
2. To move, read `git log <old>..<new> -- bindings/go crates/kmipkit-ffi crates/kmipkit`
   in the clone: the commit messages say what changed.
3. `go get github.com/NeverWe1come/KMIPKit/bindings/go@<commit>` (or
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

- A release or a tag of the module (the release workflow exists; none has
  been made yet), a page on pkg.go.dev to count on, anything signed with a
  key of the project.
- A build of the native library to download, until the first release of
  `kmipkit_c`: it is built from a clone
  ([installing today](install.md#installing-today)).
- A check, when the program starts, that the native library is the very
  build the package was compiled against: the package checks the ABI, not
  the release.
- A deprecation policy before 1.0 (from 1.0 on, what is deprecated is said
  one MINOR before it is removed); no tool in CI (`apidiff`, `gorelease`)
  compares the Go interface between commits.
- A long-term-support branch or backports.
- A policy for raising the minimum Go.
- Tested cross-compiling, fully static binaries, musl, or Linux on arm64
  ([what cgo costs](install.md#what-cgo-costs)).
