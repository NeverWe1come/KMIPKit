# KMIPKit for Go

A client of the Key Management Interoperability Protocol (KMIP 2.0, 2.1 and
3.0) for Go 1.24 and later: every operation, over TLS or HTTPS, in TTLV,
JSON or XML, with batches, a pool of connections for goroutines, an
asynchronous pool, and what a server sends to the client. It is the C
library of KMIPKit called through cgo, with nothing outside Go's standard
library.

```go
func readmeExample(ctx context.Context) error {
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host: "kms.example.com", CAFile: "ca.pem", CertificateFile: "client.pem", KeyFile: "client.key",
	})
	if err != nil {
		return err
	}
	defer client.Close()
	created, err := client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256),
	})
	if err != nil {
		return err
	}
	_, err = client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: created.UniqueIdentifier})
	return err
}
```

The guide is [`docs/go.md`](../../docs/go.md); the examples, one program
per task, are in [`examples`](examples/README.md); `go doc` has the
reference of every type and function.

## Building

The package needs the C library `kmipkit_c` and its header, built from this
repository, and finds them with pkg-config (`kmipkit.pc`), or with the build
tag `kmipkit_manual` and `CGO_CFLAGS`/`CGO_LDFLAGS`
([`docs/go.md`](../../docs/go.md#building-and-linking)). A C compiler is
needed, as for any cgo package.

```bash
make -C crates/kmipkit-ffi install PREFIX=/usr/local   # the library and kmipkit.pc
go get github.com/NeverWe1come/KMIPKit-Final/bindings/go
```

## Developing

```bash
cd bindings/go
make                           # the library (cargo), .pkgconfig/kmipkit.pc, go build, go vet
make test                      # go test: needs cargo for the tests against the fake servers
make examples                  # the examples, in ./bin
export PKG_CONFIG_PATH=$PWD/.pkgconfig
go test -race ./... && gofmt -l . && go vet ./...
go vet -tags kmipkit_no_async ./...      # the package without the asynchronous pool
cargo xtask go --check                   # the generated files are up to date
```

`operations_gen.go`, `constants_gen.go` and `hints_gen.go` are generated
by `cargo xtask go`, from the same source as the C header and from the
headers: never edit them. The tests start the fake servers with the
workspace's `crates/kmipkit-test-server`, which they build with cargo.

## Versions

The module is released with tags `bindings/go/vX.Y.Z` (a module in a
subdirectory of the repository), following the library: `v0.1.0` is
KMIPKit 0.1.0. It is not published yet. Apache-2.0, by the KMIPKit
contributors ([`LICENSE`](LICENSE)).
