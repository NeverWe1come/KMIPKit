# Crypto-agility in Go

The module `github.com/NeverWe1come/KMIPKit/bindings/go-agility` (package
`agility`) brings [crypto-agility](../agility.md) to Go: policies kept
outside the program, applied to every request of a client, keys made by
recipe, and policies kept up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is a module of its own:
a program that does not use it neither builds nor links it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), through cgo, next to the core's
`kmipkit_c`, as the core's module runs on `kmipkit_c`: the two libraries
pass each other only the request message, in TTLV, and what the policies
say of it. It has what the C library has: policies, signatures, the guard,
keys by recipe, the store, and the central server with its commands.

## Building and running

From `bindings/go-agility` (Rust, Go 1.24 or later, a C compiler,
pkg-config):

```sh
make
make test
```

`make` builds both libraries with cargo and writes, next to the core's
`kmipkit.pc` ([installation](install.md)), a `kmipkit_agility.pc` in
`bindings/go/.pkgconfig` that names the headers of both libraries and the
agility library, and remembers where it is. A program's build finds it
through `PKG_CONFIG_PATH`; on Windows, the tag `kmipkit_manual` and
`CGO_CFLAGS` and `CGO_LDFLAGS` say where the headers and the DLL are, as
for the core. A module of the program takes both modules from a clone:

```text
require (
	github.com/NeverWe1come/KMIPKit/bindings/go v0.0.0
	github.com/NeverWe1come/KMIPKit/bindings/go-agility v0.0.0
)

replace github.com/NeverWe1come/KMIPKit/bindings/go => ../KMIPKit/bindings/go

replace github.com/NeverWe1come/KMIPKit/bindings/go-agility => ../KMIPKit/bindings/go-agility
```

## The pieces

| Name | What it is |
|---|---|
| `Policy` | A policy, read and checked: `PolicyFromYAML(text)`, `PolicyFromFile(path)`, `PolicyFromSignedYAML(text, keys)`; its `Name()`, `Version()`, `Serial()`, `Deprecated()` and `Recipes()`. |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`Sign(text)`), and a public key signed policies are checked with: `SigningKeyFromPEM`, `TrustedKeyFromPEM`, of any algorithm. |
| `Guard` | Policies applied to every request: `NewGuard(policy, mode)` or `store.Guard(mode)`; `Hook()` for the client, `Decide`, `CreateKey`, `KeyRequest`, `OnFinding`, `SetPolicy`, `SetMode`, `Mode`, `SetTag`, `Tag`, `Policies()`. Its methods may be called from any goroutine. |
| `Mode` | `ModeOff`, `ModeWarn` (only report), `ModeEnforce`. |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `TagApplicationSpecificInformation` (the default), `TagVendorAttribute`, `TagDescription`, `TagOff` ([the mark](../agility.md#which-policies-each-object-was-made-under)); `TagNamespace`, `TagVendor`, `TagAttribute` and `PublicSuffix` name it. |
| `Finding`, `FindingKind` | What a rule did or found: the policy, the rule, its kind (`FindingRefused`, `FindingWarned`, `FindingFilled`, `FindingUnavailable`, `FindingNotMarked`: the program wrote the attribute the mark goes in, and the object was sent unmarked; 0 or another number is a kind of a later library), the operation, a message, and whether it was applied. |
| `Created`, `KeyRequest` | The key `CreateKey` made; the request it sends (a core `CreateRequest` or `CreateKeyPairRequest`), to send another way. |
| `Source` (`SourceFolder`, `SourceKMIP`, `SourceCentral`), `Connection`, `NewStore`, `Store`, `StoreOptions`, `Unavailable` (`KeepLast`, `RefuseAll`), `Change`, `ChangeKind` (`ChangeApplied`, `ChangeInvalid`, `ChangeUnavailable`, `ChangeAvailable`, `ChangeDeprecated`, `ChangeWithdrawn`, `ChangeKept`), `Stored` | Policies kept outside the program, kept up to date. |
| `StartCentral`, `CentralServer`, `CentralOptions`, `Validate`, `Deprecate`, `Restore`, `CheckWithServer` | The central server, and its commands. |
| `KMSReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `LoadProfileFile`, `LoadProfileText` | Load a [server profile](../profiles/format.md) into the agility library, for `Connection.ProfileProduct`. Each library has its own: one loaded with the core's `kmipkit.LoadProfileFile` is not seen here, so a program that needs one in both loads it in both. |
| `Error`, `Status`, `ErrClosed` | What went wrong: its `Kind` (`StatusInvalidPolicy`, `StatusIO`, `StatusSignature`, `StatusUnavailable`, `StatusFailed`, `StatusRefused`, `StatusConfiguration`, `StatusInvalidArgument`, `StatusInvalidRequest`, `StatusInternal`), and for a policy that cannot be read, its `Line`, `Column` and `Key`; `ErrClosed`, an object used after `Close`. What the server or the connection says is the core's `*kmipkit.Error`. |

Each value that holds something of the library (`Policy`, `Guard`,
`Store`...) has a `Close`: call it when done, or the library frees it once
the value is no longer reachable, its listener too. `Close` must not run
while another call on the same value does, and a `Guard` must not be
closed while a client may still send through it; a closed guard refuses
every request. A guard of a store keeps the store alive, so that it keeps
following it.

What C cannot be given is an `*Error` of `StatusInvalidArgument`, before
anything is called: a text with a zero byte (C would cut it short there),
a nil argument, a negative cap of `CentralOptions`, a negative wait, a `Connection`
without `CertificateFile` and `KeyFile`. A verdict, or a kind of key
request, of a later library that this package does not know is a
refusal, never a request sent as written.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `kmipkit.StatusRefused`
([`examples/policy`](../../bindings/go-agility/examples/policy/main.go)):

<!-- go-example: bindings/go-agility/examples/policy/main.go#guard -->
```go
path := "docs/agility/samples/payments.yaml"
if len(os.Args) > 1 {
	path = os.Args[1]
}
policy, err := agility.PolicyFromFile(path)
common.Exit(err)
defer policy.Close()
guard, err := agility.NewGuard(policy, agility.ModeEnforce)
common.Exit(err)
defer guard.Close()
// The guard is the hook of the client: every request goes through it.
client, err := kmipkit.Connect(common.Options(guard.Hook()))
common.Exit(err)
defer client.Close()
common.Exit(example(ctx, client, guard))
```

<!-- go-example: bindings/go-agility/examples/policy/main.go#example -->
```go
func example(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) error {
	// 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
	//    encrypt and decrypt. The program names no algorithm.
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	fmt.Println("made", key.UniqueIdentifier, "as the recipe payments-dek says")
	defer common.Retire(ctx, client, key.UniqueIdentifier)

	// 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
	var made kmipkit.CreateResponse
	err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmDES, 64), &made)
	if refused := common.Refused(err); refused != "" {
		fmt.Println("refused, as the policy says:", refused)
		return nil
	}
	if err == nil {
		common.Retire(ctx, client, made.UniqueIdentifier.Text)
		return fmt.Errorf("the policy did not refuse a DES key")
	}
	return err
}
```

A recipe no policy in force has, or one of a deprecated policy, is an
`*agility.Error` of kind `StatusRefused`, before anything is sent. To send
the request another way (in a batch, through a pool), `KeyRequest` gives
it:

```go
func sendAnotherWay(ctx context.Context, client *kmipkit.Client, guard *agility.Guard) error {
	request, err := guard.KeyRequest("payments-dek", "orders", client.Version())
	if err != nil {
		return err
	}
	if request.Create != nil {
		return client.Send(ctx, request.Create, &kmipkit.CreateResponse{})
	}
	return client.Send(ctx, request.CreateKeyPair, &kmipkit.CreateKeyPairResponse{})
}
```

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program can see what would be:

```go
func report(guard *agility.Guard) error {
	if err := guard.OnFinding(func(finding agility.Finding) {
		applied := ""
		if !finding.Enforced {
			applied = " (only reported)"
		}
		fmt.Fprintf(os.Stderr, "%s/%s: %s%s\n", finding.Policy, finding.Rule, finding.Message, applied)
	}); err != nil {
		return err
	}
	return guard.SetMode(agility.ModeWarn)
}
```

It is called on the goroutine that sends the request, maybe several at
once: it must be quick, must not block, and must be safe to call from
several goroutines. A panic of it is ignored. `OnFinding(nil)` stops it:
once that returns, or once the guard is closed, it is called no more. It
may use its guard (a request of its own is decided, and its findings
told, on the same goroutine), but not change its own listener (an
`*Error` of `StatusInvalidArgument`) nor close its guard.

## Policies kept outside the program: the store

A `Store` reads its policies from a `Source`, puts them in force in the
guards it gives, and keeps them up to date:

| Source | What it reads |
|---|---|
| `SourceFolder(path)` | Every policy of a folder, each the file that says its `name:`. |
| `SourceKMIP(connection, names)` | The *Opaque Objects* of a KMS whose *Name* is each of `names`. |
| `SourceCentral(connection)` | What a central server gives the program, by the Common Name of its certificate, and each version it pushes. |

`NewStore(source, options)` takes the source, and `StoreOptions` says how:
`Every` (a goroutine of the store's own; without it, the program calls
`Refresh()`), `Floor`, `SignedBy`, `ReconnectShortest` and
`ReconnectLongest`, `RememberSerials`, `WhenUnavailable`. A `Connection` is
the store's own, apart from the program's clients: `Host`, `Port`,
`CAFile`, `CertificateFile` and `KeyFile` (both required: mutual TLS),
`Version`, `ProfileProduct` and `ProfileVersion`, `Timeout`.

A folder, changed while the program runs
([`examples/store`](../../bindings/go-agility/examples/store/main.go)):

<!-- go-example: bindings/go-agility/examples/store/main.go#store -->
```go
// 1. A store of the folder, and a guard that applies every policy in
//    it. Without Every, no goroutine of its own: the program calls
//    Refresh. The first guard reads every policy, and fails if one is
//    invalid.
source, err := agility.SourceFolder(folder)
if err != nil {
	return err
}
store, err := agility.NewStore(source, nil)
if err != nil {
	return err
}
defer store.Close()
if err := store.OnChange(told); err != nil {
	return err
}
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
client, err := kmipkit.Connect(common.Options(guard.Hook()))
if err != nil {
	return err
}
defer client.Close()
```

<!-- go-example: bindings/go-agility/examples/store/main.go#told -->
```go
// told is what the store tells: on the goroutine that read the policy.
func told(change agility.Change) {
	if change.Kind == agility.ChangeApplied {
		fmt.Println("the store put a new version of", change.Policy, "in force")
	} else {
		fmt.Printf("the store says of %s: %s\n", change.Policy, change.Message)
	}
}
```

The listener of `OnChange` is called on the goroutine that read the
policy: the store's, the program's (`Refresh`, the first `Guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same goroutine), but not change its
own listener (an `*Error` of `StatusInvalidArgument`) nor close the
store. Closing the store stops its goroutine; its guards keep the policies
they have.

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `StartCentral(options)` takes `CentralOptions`: the `Folder`,
`CertificateFile`, `KeyFile` and `CAFile`, and `Address`, `Every`,
`PingEvery`, `SignedBy`, `Clients`, `State`, `Handshakes`,
`HandshakesPerAddress`, `HandshakeTimeout` and `MaxConnections`; it fails
if the folder or `clients.yaml` cannot be published. The server has
`Address()`, `Port()`, `Refresh()` (the names of the policies with a new
version) and `Status()` (the JSON of its `status.json`). `Validate`,
`Deprecate` and `Restore` are its commands.

A central server and a program of the same process that listens to it
([`examples/central`](../../bindings/go-agility/examples/central/main.go)):

<!-- go-example: bindings/go-agility/examples/central/main.go#server -->
```go
// 1. The central server: its certificate, the authority the programs'
//    certificates are signed by, and its folder. Port 0 is any free port.
central, err := agility.StartCentral(&agility.CentralOptions{
	Folder:          folder,
	CertificateFile: common.Required("CENTRAL_CERT"),
	KeyFile:         common.Required("CENTRAL_KEY"),
	CAFile:          common.Required("KMIP_CA"),
	Address:         "127.0.0.1:0",
})
if err != nil {
	return err
}
defer central.Close()
// 2. The program: a store of the central server, which reads each
//    policy from it and listens to what it pushes, on a connection of
//    its own.
source, err := agility.SourceCentral(agility.Connection{
	Host:            "localhost",
	Port:            central.Port(),
	CAFile:          common.Required("KMIP_CA"),
	CertificateFile: common.Required("KMIP_CERT"),
	KeyFile:         common.Required("KMIP_KEY"),
})
if err != nil {
	return err
}
store, err := agility.NewStore(source, nil)
if err != nil {
	return err
}
defer store.Close()
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
client, err := kmipkit.Connect(common.Options(guard.Hook()))
if err != nil {
	return err
}
defer client.Close()
fmt.Println("the central server listens on", central.Address())
```

A new version, pushed:

<!-- go-example: bindings/go-agility/examples/central/main.go#push -->
```go
// 3. Whoever administers the policies writes a new version, which also
//    refuses ChaCha20, in the server's folder. The server reads it
//    within a second and pushes it; here it is asked to now.
path := filepath.Join(folder, "payments.yaml")
text, err := os.ReadFile(path)
if err != nil {
	return err
}
next := strings.Replace(string(text), "serial: 1", "serial: 2", 1)
next = strings.Replace(next, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)
temporary := filepath.Join(folder, ".payments.yaml.new")
if err := os.WriteFile(temporary, []byte(next), 0o600); err != nil {
	return err
}
if err := os.Rename(temporary, path); err != nil {
	return err
}
pushed, err := central.Refresh()
if err != nil {
	return err
}
fmt.Printf("the server pushed %d new version(s)\n", len(pushed))
// The program takes it as it arrives; a refresh makes sure it has.
if _, err := store.Refresh(); err != nil {
	return err
}
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.Check(connection)` | Checks the KMS of a `Connection`, on a connection of its own. Returns a `*KMSReport`, or an `*Error` of one of the core's statuses if the KMS cannot be asked. |
| `store.CheckWith(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.Check(policy, cn, atMost)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `atMost` (an hour at most; 0 does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `StatusInvalidPolicy` if the text `policy` is not valid. |
| `CheckWithServer(state, policy, cn, atMost)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `StatusFailed`, and why, if the policy is not valid or no server answers. |
| `KMSReport` | What the server says it is (`VendorIdentification`, `ServerName`, `ProductName`, `ServerVersion`, "" for what it does not say), the `Version` of KMIP, `Measured` (`MeasuredOn`: the `Product` and the `Version` whose verification it was compared with, or nil) and `Recipes`, in the policy's order. |
| `RecipeCheck`, `Capability` | `Recipe` (its name), `Can` (`CapabilityYes`, `CapabilityNo` or `CapabilityUnknown`; an answer of a later library is `CapabilityUnknown`) and `Why`. |
| `CheckAnswer` | `CN`, `Connection` (its number in the server's status, or 0), `Outcome` and `HasTrouble`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `CheckState`, `KMSCheck` | `State` (`CheckDone`, `CheckNoConnections`, `CheckInvalid`, `CheckUnsupported`, `CheckNotConnected`, `CheckNoAnswer`, `CheckFailed`; `CheckOther`, one of a later library), `Connections` (with `CheckDone`, a `KMSCheck` for each: its `Name`, and its `Report` or the `Failure` that says why there is none) and `Why` (with `CheckInvalid` and `CheckFailed`). |

The names, `Why` and the `Failure` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does with `%q`.
The `Failure` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `Can`
the server does not know is `CapabilityUnknown`, a state `CheckFailed`, and
a report it cannot read a `Failure` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`examples/policy_check`](../../bindings/go-agility/examples/policy_check/main.go)):

<!-- go-example: bindings/go-agility/examples/policy_check/main.go#alone -->
```go
policy, err := agility.PolicyFromYAML(next)
if err != nil {
	return err
}
defer policy.Close()
report, err := policy.Check(kms)
if err != nil {
	return err
}
show("", report)
```

and the server:

<!-- go-example: bindings/go-agility/examples/policy_check/main.go#ask -->
```go
// The program says which of its KMSs may be checked: here two names for
// one KMS.
for _, name := range []string{"main", "backup"} {
	if err := store.CheckWith(name, kms); err != nil {
		return err
	}
}
guard, err := store.Guard(agility.ModeEnforce)
if err != nil {
	return err
}
defer guard.Close()
// The server asks every program, for 30 seconds at most. Just started,
// the program may not listen yet: asked again, for 10 seconds.
for range 100 {
	answers, err := central.Check(next, "*", 30*time.Second)
	if err != nil {
		return err
	}
	if len(answers) == 0 || answers[0].Outcome.State == agility.CheckNotConnected {
		time.Sleep(100 * time.Millisecond)
		continue
	}
	for _, answer := range answers {
		fmt.Printf("%q: %s\n", answer.CN, answer.Outcome.State)
		for _, checked := range answer.Outcome.Connections {
			if checked.Report == nil {
				fmt.Printf("  %q: not checked: %q\n", checked.Name, checked.Failure)
				continue
			}
			fmt.Printf("  %q: KMIP %s\n", checked.Name, checked.Report.Version)
			show("    ", checked.Report)
		}
	}
	return nil
}
```

## Running the examples

From `bindings/go-agility`, after `make`, against any KMS named as for the
core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`, `KMIP_CERT`,
`KMIP_KEY`):

```sh
export PKG_CONFIG_PATH=$PWD/../go/.pkgconfig
go run ./examples/policy ../../docs/agility/samples/payments.yaml
```

`examples/central` and `examples/policy_check` also need `CENTRAL_CERT` and `CENTRAL_KEY`, the
central server's certificate for `localhost` and its key, signed by the
authority of `KMIP_CA`, and the server's folder as its argument.
