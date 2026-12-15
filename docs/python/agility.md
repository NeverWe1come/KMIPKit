# Crypto-agility in Python

The package `kmipkit-agility` (module `kmipkit_agility`) brings
[crypto-agility](../agility.md) to Python: policies kept outside the
program, applied to every request of a client, keys made by recipe, and
policies kept up to date from a folder, a KMS or a
[central server](../agility/central-server.md). It is apart from the core:
a program that does not use it does not load it.

It runs on the C library of crypto-agility, `kmipkit_agility_c`
([its guide](../c/agility.md)), through `ctypes`, next to the core's
`kmipkit_c`, as `kmipkit` runs on `kmipkit_c`: the two libraries pass each
other only the request message, in TTLV, and what the policies say of it.
It has what the C library has: policies, signatures, the guard, keys by
recipe, the store, and the central server with its commands.

## Building and running

From the root of the repository (Rust, Python 3.10 or later):

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
pip install -e bindings/python -e bindings/python-agility
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIPKIT_AGILITY_LIBRARY=$PWD/target/debug/libkmipkit_agility_c.so
```

`KMIPKIT_AGILITY_LIBRARY` names the file of `kmipkit_agility_c`, as
`KMIPKIT_LIBRARY` names the core's ([installation](install.md));
`kmipkit_agility.load_library(path)`, called first, does the same. Without
either, the library is looked for by its name where the system's loader
looks.

## The pieces

| Name | What it is |
|---|---|
| `Policy` | A policy, read and checked: `Policy.from_yaml(text)`, `from_file(path)`, `from_signed_yaml(text, keys)`; its `name`, `version`, `serial`, `deprecated` and `recipes`. |
| `SigningKey`, `TrustedKey` | A private key that signs policies (`sign(text)`), and a public key signed policies are checked with; both from PEM (`bytes`, or a `bytearray` the program wipes after), of any algorithm. |
| `Guard` | Policies applied to every request: `Guard(policy, mode)` or `store.guard(mode)`; `hook` for the client, `create_key`, `key_request`, `on_finding`, `set_policy`, `mode`, `tag`, `policies()`. Its methods may be called from any thread. |
| `Mode` | `OFF`, `WARN` (only report), `ENFORCE`. |
| `PolicyTag` | Where the guard writes, in each object it makes, which policies it was made under: `APPLICATION_SPECIFIC_INFORMATION` (the default), `VENDOR_ATTRIBUTE`, `DESCRIPTION`, `OFF` ([the mark](../agility.md#which-policies-each-object-was-made-under)). |
| `Finding` | What a rule did or found: the policy, the rule, its kind (a `FindingKind`: `REFUSED`, `WARNED`, `FILLED`, `UNAVAILABLE`, `NOT_MARKED`: the program wrote the attribute the mark goes in, and the object was sent unmarked; a plain number for a kind of a later library), the operation, a message, and whether it was applied. |
| `Created` | The key `create_key` made; `key_request` gives the request it sends (a core `CreateRequest` or `CreateKeyPairRequest`), to send another way. |
| `Source`, `Connection`, `Store`, `Change` (its `ChangeKind`), `Stored`, `Unavailable` | Policies kept outside the program, kept up to date. |
| `CentralServer`, `validate`, `deprecate`, `restore`, `check_with_server` | The central server, and its commands. |
| `KmsReport`, `CheckAnswer` | [Whether a KMS can make the keys](#whether-a-kms-can-make-the-keys) of a policy, and what each program of a central server answered. |
| `load_profile(path)`, `load_profile_text(text)` | Load a [server profile](../profiles/format.md) into the agility library, for `profile` of `Connection`. Each library has its own: one loaded with the core's `Profile.load` is not seen here, so a program that needs one in both loads it in both. |
| `AgilityError` | What went wrong: its `status` (`INVALID_POLICY`, `IO`, `SIGNATURE`, `UNAVAILABLE`, `FAILED`, `REFUSED`, `INVALID_ARGUMENT`, `INVALID_REQUEST`, `INTERNAL`...), and for a policy that cannot be read, its `line`, `column` and `key`. What the server or the connection says is the core's `KmipError`. |

Each object that holds something of the library (`Policy`, `Guard`,
`Store`...) is a context manager: close it when done (`close()` or the end
of a `with`), or it is freed once it is no longer reachable. `close()`
must not run while another call on the same object does, and a `Guard`
must not be closed while a client may still send through it; a closed
guard refuses every request. A guard of a store keeps the store alive, so
that it keeps following it; a store whose listener refers to it is freed
only by `close()`.

What C cannot be given is refused before anything is called, with a
`ValueError`: a text with a zero byte (C would cut it short there), a port
out of 0-65535, a negative cap of `CentralServer`, a negative wait, a `Connection` without
`certificate_file` and `key_file`. A verdict, or a kind of key request, of
a later library that this package does not know is a refusal
(`AgilityError` of status `INTERNAL` for the key request), never a request
sent as written.

## Making keys by recipe, and a refusal

The program asks for a key by the name of its recipe, and names no
algorithm: the policy says what it is. A request the policy forbids is
refused before it leaves, with the core's `Refused`
([`policy.py`](../../bindings/python-agility/examples/policy.py)):

<!-- python-example: bindings/python-agility/examples/policy.py#guard -->
```python
path = sys.argv[1] if len(sys.argv) > 1 else "docs/agility/samples/payments.yaml"
with (
    Policy.from_file(path) as policy,
    Guard(policy, Mode.ENFORCE) as guard,
    # The guard is the hook of the client: every request goes through it.
    Client(options(guard.hook)) as client,
):
    return example(client, guard)
```

<!-- python-example: bindings/python-agility/examples/policy.py#example -->
```python
def example(client: Client, guard: Guard) -> int:
    # 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    #    encrypt and decrypt. The program names no algorithm.
    key = guard.create_key(client, "payments-dek", unique_name("dek"))
    print(f"made {key.unique_identifier} as the recipe payments-dek says")
    try:
        # 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        made = client.send(symmetric_key(CryptographicAlgorithm.DES, 64)).unique_identifier
        print("the policy did not refuse a DES key", file=sys.stderr)
        retire(client, str(made))
        return 1
    except Refused as refused:
        print(f"refused, as the policy says: {refused.message}")
        return 0
    finally:
        retire(client, key.unique_identifier)
```

A recipe no policy in force has, or one of a deprecated policy, is an
`AgilityError` of status `REFUSED`, before anything is sent. To send the
request another way (in a batch, through a pool), `key_request` gives it:

```python
request = guard.key_request("payments-dek", "orders", client.version)
client.send(request)
```

## Reporting what the policy found

A listener sees every finding, in Enforce mode and in Warn mode, where
nothing is refused and the program can see what would be:

```python
def report(finding: Finding) -> None:
    applied = "" if finding.enforced else " (only reported)"
    print(f"{finding.policy}/{finding.rule}: {finding.message}{applied}", file=sys.stderr)


guard.on_finding(report)
guard.mode = Mode.WARN
```

It is called on the thread that sends the request, maybe several at once:
it must be quick, must not block, and must be safe to call from several
threads. What it raises is ignored. `on_finding(None)` stops it: once that
returns, or once the guard is closed, it is called no more. It may use its
guard (a request of its own is decided, and its findings told, on the same
thread), but not change its own listener (`AgilityError` of status
`INVALID_ARGUMENT`) nor close its guard.

## Policies kept outside the program: the store

A `Store` reads its policies from a `Source`, puts them in force in the
guards it gives, and keeps them up to date:

| Source | What it reads |
|---|---|
| `Source.folder(path)` | Every policy of a folder, each the file that says its `name:`. |
| `Source.kmip(connection, names)` | The *Opaque Objects* of a KMS whose *Name* is each of `names`. |
| `Source.central(connection)` | What a central server gives the program, by the Common Name of its certificate, and each version it pushes. |

`Store(source, ...)` takes how as keywords: `every` (a thread of the
store's own; without it, the program calls `refresh()`), `floor`,
`signed_by`, `reconnect=(shortest, longest)`, `remember_serials`,
`when_unavailable` (`Unavailable.KEEP_LAST` or `REFUSE`). A `Connection` is
the store's own, apart from the program's clients: `host`, and as keywords
`certificate_file` and `key_file` (required: mutual TLS), `port`, `ca_file`, `version`, `profile`,
`timeout`.

A folder, changed while the program runs
([`store.py`](../../bindings/python-agility/examples/store.py)):

<!-- python-example: bindings/python-agility/examples/store.py#store -->
```python
# 1. A store of the folder, and a guard that applies every policy in it.
#    Without every=..., no thread of its own: the program calls refresh.
#    The first guard reads every policy, and fails if one is invalid.
with Store(Source.folder(folder)) as store:
    store.on_change(told)
    with store.guard(Mode.ENFORCE) as guard, Client(options(guard.hook)) as client:
```

<!-- python-example: bindings/python-agility/examples/store.py#told -->
```python
def told(change: Change) -> None:
    """What the store tells: on the thread that read the policy."""
    if change.kind == ChangeKind.APPLIED:
        print(f"the store put a new version of {change.policy} in force")
    else:
        print(f"the store says of {change.policy}: {change.message}")
```

The listener of `on_change` is called on the thread that read the policy:
the store's, the program's (`refresh`, the first `guard`), or the
connection to a central server, maybe two at once. It may use its store
(a refresh tells its changes on the same thread), but not change its own
listener (`INVALID_ARGUMENT`) nor close the store. Closing the store stops
its thread; its guards keep the policies they have.

## A central server

The [central server](../agility/central-server.md) serves the policies of
its folder to the programs `clients.yaml` names, and pushes each new
version. `CentralServer(folder, certificate_file, key_file, ca_file, ...)`
takes as keywords `address`, `every`, `ping_every`, `signed_by`, `clients`,
`state`, `handshakes`, `handshake_timeout` and `max_connections`, and fails
if the folder or `clients.yaml` cannot be published. It has `address`,
`port`, `refresh()` (the names of the policies with a new version) and
`status()` (its `status.json`, as a `dict`). `validate`, `deprecate` and
`restore` are its commands.

A central server and a program of the same process that listens to it
([`central.py`](../../bindings/python-agility/examples/central.py)):

<!-- python-example: bindings/python-agility/examples/central.py#server -->
```python
# 1. The central server: its certificate, the authority the programs'
#    certificates are signed by, and its folder. Port 0 is any free port.
with (
    CentralServer(
        folder,
        required("CENTRAL_CERT"),
        required("CENTRAL_KEY"),
        required("KMIP_CA"),
        address="127.0.0.1:0",
    ) as central,
    # 2. The program: a store of the central server, which reads each
    #    policy from it and listens to what it pushes, on a connection of
    #    its own.
    Store(
        Source.central(
            Connection(
                "localhost",
                port=central.port,
                ca_file=required("KMIP_CA"),
                certificate_file=required("KMIP_CERT"),
                key_file=required("KMIP_KEY"),
            )
        )
    ) as store,
    store.guard(Mode.ENFORCE) as guard,
    Client(options(guard.hook)) as client,
):
    print(f"the central server listens on {central.address}")
```

A new version, pushed:

<!-- python-example: bindings/python-agility/examples/central.py#push -->
```python
# 3. Whoever administers the policies writes a new version, which
#    also refuses ChaCha20, in the server's folder. The server reads
#    it within a second and pushes it; here it is asked to now.
path = folder / "payments.yaml"
following = (
    path.read_text()
    .replace("serial: 1", "serial: 2")
    .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")
)
temporary = folder / ".payments.yaml.new"
temporary.write_text(following)
temporary.replace(path)
print(f"the server pushed {len(central.refresh())} new version(s)")
# The program takes it as it arrives; a refresh makes sure it has.
store.refresh()
```

## Whether a KMS can make the keys

Before a policy is published, a check says whether a KMS can make the keys
of its recipes: *yes*, *no* or *unknown*, and why
([what each means](../agility.md#can-the-kms-do-it)). Only a *Query* is
sent to the KMS, and the policy is not applied.

| Item | What it is |
|---|---|
| `policy.check(connection)` | Checks the KMS of a `Connection`, on a connection of its own. Returns a `KmsReport`. `AgilityError` with one of the core's statuses if the KMS cannot be asked. |
| `store.check_with(name, connection)` | Lets a central server check the KMS of `connection`, under `name`. The same name again replaces it. The store connects for each check. A program that registers none answers that it has none. |
| `central.check(policy, cn, wait)` | Asks every program that listens and whose Common Name matches `cn` (`*` for any text), and waits at most `wait`, a `timedelta` (an hour at most; zero does not wait). Returns a `CheckAnswer` for each, and for each program it knows that is not connected. `INVALID_POLICY` if the text `policy` is not valid. |
| `check_with_server(state, policy, cn, wait)` | Has the server that runs with the state folder `state` do it, as [the command `check`](../agility/central-server.md#asking-what-the-kmss-can-do) does. `FAILED`, and why, if the policy is not valid or no server answers. |
| `KmsReport` | What the server says it is (`vendor_identification`, `server_name`, `product_name`, `server_version`, None for what it does not say), the `version` of KMIP, `measured` (`MeasuredOn`: the `product` and the `version` whose verification it was compared with, or None) and `recipes`, in the policy's order. |
| `RecipeCheck`, `Capability` | `recipe` (its name), `can` (`YES`, `NO` or `UNKNOWN`; an answer of a later library is `UNKNOWN`) and `why`. |
| `CheckAnswer` | `cn`, `connection` (its number in the server's status, or None), `outcome` and `has_trouble`: it did not answer, or one of its KMSs could not be asked or answers *no* for a recipe. |
| `CheckOutcome`, `CheckState`, `KmsCheck` | `state` (`CHECKED`, `NO_CONNECTIONS`, `INVALID`, `UNSUPPORTED`, `NOT_CONNECTED`, `NO_ANSWER`, `FAILED`; `OTHER`, one of a later library), `connections` (with `CHECKED`, a `KmsCheck` for each: its `name`, and its `report` or the `error` that says why there is none) and `why` (with `INVALID` and `FAILED`). |

The names, `why` and the `error` of a KMS come from the programs and their
KMSs: take that text as untrusted. It may hold control characters: escape
them before it goes to a terminal or a log, as the example does with `!r`.
The `error` says only the kind of failure; the whole one is in the log of the
program that checked ([`KMIPKIT_LOG`](../diagnostics.md#the-librarys-logs)).
An answer of a program whose library is later than the server's: a `can`
the server does not know is `UNKNOWN`, a state `FAILED`, and a report it
cannot read an `error` of that KMS alone.

The example checks its own KMS, and then has a central server ask
([`policy_check.py`](../../bindings/python-agility/examples/policy_check.py)):

<!-- python-example: bindings/python-agility/examples/policy_check.py#alone -->
```python
with Policy.from_yaml(NEXT) as policy:
    show("", policy.check(kms))
```

and the server:

<!-- python-example: bindings/python-agility/examples/policy_check.py#ask -->
```python
# The program says which of its KMSs may be checked: here two names
# for one KMS.
for name in ("main", "backup"):
    store.check_with(name, kms)
with store.guard():
    # The server asks every program, for 30 seconds at most. Just
    # started, the program may not listen yet: asked again, for 10
    # seconds.
    for _ in range(100):
        answers = central.check(NEXT, "*", timedelta(seconds=30))
        if answers and answers[0].outcome.state is not CheckState.NOT_CONNECTED:
            break
        time.sleep(0.1)
    else:
        print("error: the program does not listen to the server", file=sys.stderr)
        return 1
for answer in answers:
    print(f"{answer.cn!r}: {answer.outcome.state.value}")
    for checked in answer.outcome.connections:
        if checked.report is None:
            print(f"  {checked.name!r}: not checked: {checked.error!r}")
        else:
            print(f"  {checked.name!r}: KMIP {checked.report.version}")
            show("    ", checked.report)
```

## Running the examples

From the root of the repository, after building as above, against any KMS
named as for the core's examples (`KMIP_HOST`, `KMIP_PORT`, `KMIP_CA`,
`KMIP_CERT`, `KMIP_KEY`):

```sh
python bindings/python-agility/examples/policy.py docs/agility/samples/payments.yaml
```

`central.py` and `policy_check.py` also need `CENTRAL_CERT` and
`CENTRAL_KEY`, the central server's certificate for `localhost` and its key,
signed by the authority of `KMIP_CA`. They make the server's folder
themselves.
