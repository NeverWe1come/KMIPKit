# Crypto-agility: policies outside the program

Crypto-agility is being able to change the cryptography a program uses
(retire an algorithm, lengthen keys, move to post-quantum ones) without
changing the program. KMIPKit does it with a package of its own,
`kmipkit-agility`, and policies kept outside the program
([decision 0036](decisions/0036-crypto-agility-a-package-of-its-own.md)).

The package is optional. A program that does not use it gets no new
dependency, and KMIPKit sends exactly what it sends without it.

## What a policy says

A policy is a YAML file ([its format](agility/policy-format.md)) with two
sections:

- **Recipes say how each kind of key is made.** The program asks for a
  "payments-dek", and the key is made as the recipe says: AES, 256 bits, to
  encrypt and decrypt. The program names no algorithm, so moving to another
  one is editing the policy, not the program.
- **Rules say what is refused**, on any field of any operation, by the
  names of the specification: no DES key is made, symmetric keys are 256
  bits, encryption is GCM, SHA-1 is reported, every key has a name, keys
  named `payments-*` go in the group `payments`.

```yaml
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: no-des
    operations: [Create, Register]
    field: Cryptographic Algorithm
    deny: [DES, 3DES]
    reason: broken algorithms are not used for new keys
```

## How it is applied

A **guard** holds a policy and a mode, and gives the client a
[request hook](request-hook.md): every request the client sends, single or
in a batch, from the synchronous or the asynchronous client, from every
client of a pool, goes through the policy before it leaves.

| Mode | What happens |
|---|---|
| Enforce | What the policy refuses is not sent: the call fails with the error *Refused*, whose message names the policy, the rule and why. Fields the policy fills in are added. |
| Warn | Everything is sent as the program wrote it, and what the policy would have refused or filled in is reported, every rule of it: to try a policy before enforcing it. |
| Off | Nothing: for a program that turns the layer on and off from its own configuration. |

The default mode is Off ([decision 0036](decisions/0036-crypto-agility-a-package-of-its-own.md)),
but making a guard asks for one all the same, so that a program says what
it is for.
What the policy does is logged under the target `kmipkit::agility`, which
starts with `kmipkit` like [the library's own lines](configuration.md#the-librarys-logs),
and given to a function of the program's, if it gives one. A rule that
warns is reported in Warn and Enforce modes; Off reports nothing.

A new policy can be put in force while the program runs; the requests sent
from then on follow it, and a request already on its way finishes under the
one it started with.

### Which policies each object was made under

The guard writes in each object made under its policies which ones they
were, in which version and serial, and, for a key made by recipe, which
recipe: an attribute of the object, so that it stays with it on the
server. By default it is *Application Specific Information*, the attribute
KMIP has for what an application attaches to an object, with its own
namespace, `kmipkit-agility`, and a short JSON text written the same way
every time:

```json
{"policies":[{"name":"base","version":"4f0c9a1e22b7d310","serial":3},{"name":"payments","version":"26cb2313bcb69d98","serial":7}],"recipe":"payments-dek"}
```

The version is the first 16 digits of the SHA-256 of the policy's file:
the central server names a version `<name>-<those digits>` in its history.
A *Locate* with that namespace and that text finds every object made under
the same versions the same way: a key made by recipe says the recipe too,
so its text is not that of an object made through the hook.

- **What it names.** The policies of the set, not the program's local
  floor. A policy signed again with the same text is not a new version for
  a store that already has it (the rules are the same), so its guards keep
  marking the version they took, while a program that starts afterwards
  marks the new file's digits: the server's history keeps both.

- **When.** In Enforce mode, in every request that makes an object
  (*Create*, *Create Key Pair*, in its common attributes, *Register*,
  *Derive Key*, *Re-key*, *Re-key Key Pair*, *Import*) and has attributes;
  in Warn mode, never, because the policies were not applied. A key made
  by recipe is marked in any mode: it was made as the recipe says. Never
  in a *Locate*, which it would narrow.
- **Never over the program's.** A request that has a mark of this
  namespace already, in any of its lists of attributes, keeps it. A
  *Description* is a mark only if it is exactly the JSON object above. Rules do not see the mark: a rule on
  *Application Specific Information* applies to the program's only.
- **Not marked when the program wrote the attribute.** A request that
  makes an object with an *Application Specific Information* of the
  program's own (another namespace), or, with the mark in a *Vendor
  Attribute*, a vendor attribute of its own, is sent unmarked: a request
  hook may add fields, never a second one of a field the program wrote,
  and KMIPKit refuses a hook that does. It is neither refused nor
  changed, and the guard reports a finding of kind `NotMarked` that says
  why.
- **Elsewhere, or off.** For a server that refuses the attribute, the mark
  can go in a *Vendor Attribute* (`kmipkit`, `agility-policy`), in the
  *Description* (only if the request has none), or nowhere. The creation
  fails with the server's error otherwise: nothing is retried without it.

| Server | The default |
|---|---|
| Cosmian KMS 5.30.0 | Works: written by *Create*, *Create Key Pair* (on both keys) and *Register*, read back, found by *Locate*, and given by *Re-key* to the new key (2026-12-13). The examples of the five languages (a policy, a store, a central server, a check of what the KMS can do) run against it every night ([`agility-examples.sh`](../verifications/cosmian/agility-examples.sh)). But it refuses **two** instances in one request (`duplicate field`), which KMIP allows: a program whose policy adds one with `fill` gets its *Create* refused once the guard adds the mark. For such a program, `PolicyTag::VendorAttribute` or `PolicyTag::Description`. (A program that writes its own gets no mark: see above.) |
| Utimaco ESKM 8.54.9 | Written by *Create* and found by *Locate* in the [verification battery](interop/utimaco-eskm-8.54.9.md); not yet tried with the guard. |

## Where policies are kept: the store

A program does not have to read its policies itself. A **store** reads them
from a **source**, keeps them up to date, and puts each new version in force
in the guards it gives. A store holds a **set**: every policy its source
gives the program, all applied at once
([decision 0037](decisions/0037-the-central-server-who-gets-what.md)):

- **Rules**: a request must pass the rules of every policy of the set. No
  policy can loosen another; each refusal and warning names its policy.
- **Recipes**: those of every policy. Two policies with a recipe of the
  same name do not go together, nor a recipe that a rule of another policy
  refuses: the version that brings it is not put in force.
- **Fields filled in**: by the policies in the order of their names, and
  the first that fills a field wins. Name them to order them (`00-base`,
  `50-payments`).
- **Deprecated**: a version that says `deprecated: true` takes the policy
  out of the set: its rules no longer apply and its recipes are gone. The
  store keeps its name and serial, so an older version cannot bring it
  back if it is signed. A later version without the mark restores it. A
  deprecated policy given to a guard by hand is not applied either.
- **Taken away**: a policy a central server no longer gives the program is
  no longer applied. With signatures, only a signed deprecation takes one
  away: the store keeps it and reports it, and, if it remembers its
  serials, a restart does not drop it either. From a folder, a file
  removed, a folder emptied, or a file that cannot be read takes nothing
  away: it is reported, and the version in force stays. To take a policy
  away, deprecate it.

Where a store reads its set:

| Source | A policy is | Its fingerprint |
|---|---|---|
| A folder: every policy in it | the file of it that says `name:` the policy's name, whatever the file is called (`*.yaml` or `*.yml`) | the SHA-256 of the file |
| A KMIP server, the KMS itself: the policies the program names | the *Opaque Object* whose *Name* is the policy's name, its value the policy's text | its *Unique Identifier* and its *Digest*; its *Last Change Date* if it has no *Digest*; the SHA-256 of its value if it has neither |
| [The central server](agility/central-server.md): every policy it gives the program, as its [`clients.yaml`](agility/clients-format.md) says | as on a KMIP server | as on a KMIP server |

A policy is named by the `name:` inside it. In a folder the file may be
called anything; two files that say the same name are an error, and
neither is read. On a KMIP server the object named `payments` holds
`name: payments`, or it is invalid; the program names at least one
policy, or a KMS's every *Opaque Object* would be read.

- **Refreshing.** Given an interval, the store refreshes on a thread of its
  own; without one, the program calls *refresh* when it wants. Each refresh
  compares fingerprints, and only a new version is checked and put in
  force. A file is read whole to compute its fingerprint. On a KMIP server,
  a refresh is one *Locate* (of an *Opaque Object* by name) and one *Get
  Attributes* per policy, and a *Get* when the fingerprint changed (or
  every time, on a server that keeps neither *Digest* nor *Last Change
  Date*; a *Digest* without its value counts as none). A new fingerprint
  with the same text, as when the server changed an attribute, is not a
  new version; with signatures, only if its signature is good too.
- **A new version is checked whole** before it is put in force. An invalid
  one is reported once, and the previous one stays.
- **A local floor**, a policy of the program's own, is put under every
  policy of the store: its rules come first and always apply, so no policy
  from outside can lower it, and a policy whose recipes break it is
  invalid. Its rules are reported as `floor/<rule>`.
- **Signed policies**, optional: a store given one or more public keys
  accepts only policies signed with a matching private key (of any
  kind OpenSSL verifies with: Ed25519, ML-DSA, ECDSA, RSA...), wherever they come from. A version not signed, changed
  after it was signed, or not later than the one in force (its `serial`),
  is invalid: reported, and the previous one stays. The signature is the
  policy's last line ([its format](agility/policy-format.md#signed-policies)).
  Trusting two keys at once lets the signing key be changed.
- **When the policies cannot be had** (the folder or the server cannot be
  read, the folder holds none, or two objects have one name; from a
  folder, also a policy whose file is gone or cannot be read, or that two
  files say), the store keeps the last valid ones in force, by default, or
  refuses every request until they are back. Either way it is reported, when it starts and when it ends: never "no
  policy" silently.
- **What it does is reported** in the log, under the same target, and given
  to a function of the program's: a version applied, a version invalid, a
  policy deprecated, withdrawn or kept, and the policies unavailable and
  available again. A function that panics is
  logged, and the store goes on.
- **To replace a policy kept in a folder**, write the new version to
  another file in the same folder, then rename it over the old one: a
  refresh that read a file being written could find half a policy, and
  half a policy can be a valid one with fewer rules.
- **To replace a policy kept on a KMIP server**, remove the old object, then
  add the new one with the same name: names are unique on a server that
  follows KMIP. A refresh in between finds no policy: it keeps the version
  in force, or refuses until the next refresh if told to. On a server that
  lets two objects have one name, the store reads neither, and reports it.
- **A guard is asked for once, then cloned.** Each request for one makes a
  guard of its own, kept up to date while the program holds it. The first
  reads the whole set, and fails if a policy of it cannot be had or put in
  force: a program does not start with part of its policies.
- **The store's own client must not go through the store's guards**: with
  "refuse", its own requests would be refused, and the policy would never
  come back.
- **Dropping the store** stops its refreshes; its guards keep what they
  have, and one refusing for want of a policy goes on refusing.

The first time a guard asks for a policy, the store reads it then, and the
guard is not made if the policy cannot be had or is invalid.

## The central server

A small server that holds the policies of many programs and **pushes each
new version** to them, over standard KMIP: the program's store hands it its
turn (*Set Endpoint Role*), the server sends the policy (*Put*), and the
store answers whether it put it in force, or why not. The server keeps who
each program is (its certificate), whether it is connected, and what it
answered. It reads the policies from a folder of its own, checks each new
version before publishing it, and accepts none over the network.

- A program uses it as a source, `central`, instead of `kmip`: it reads the
  policies as from any KMIP server, and listens on a connection of its own.
  A lost connection is opened again after a wait that grows.
- It runs as a program, `kmipkit-agility-server`, or inside a Rust program.
- **It concentrates power**: whoever controls it controls the cryptography
  of every program that listens. Sign the policies, with a key it does not
  hold, and give each program a floor.

[How to run it, and what it does](agility/central-server.md).

## Can the KMS do it

Whoever writes a policy may not know whether each KMS can make the keys
its recipes ask for. A check says so before the policy is published: for
each recipe, *yes*, *no* or *unknown*, and why
([decision 0038](decisions/0038-the-central-server-asks-what-a-kms-can-do.md)).

- A program checks its own KMS with one call.
- A central server asks its programs, each of the KMSs it registered, with
  the command `kmipkit-agility-server check`
  ([how](agility/central-server.md#asking-what-the-kmss-can-do)).

| Answer | When |
|---|---|
| *no* | The server's *Query* does not list the operation or the kind of object; or the connection's version of KMIP does not have the algorithm; or the server refused such a key when [its product was verified](interop/README.md) |
| *yes* | Such a key was made when the product was verified, over the same version of KMIP |
| *unknown* | Anything else. KMIP has no way to ask a server which algorithms it has |

**It is only information.** The KMS is sent a *Query* and nothing else: no
trial key is made. The policy is not applied, and a policy published later
is applied whatever the check said: its author answers for it.

What it does not see:

- The kind of key, its algorithm and its length are compared, and nothing
  else: not the recipe's other attributes, nor the policy's rules.
- The version verified may not be the server's. The report says both.
- A *yes* may need the server's [profile](profiles.md): some keys were made
  only with it (🔧 in the tables of [its page](interop/README.md)). On
  Cosmian KMS over JSON, a connection without the profile may be refused a
  key the check says *yes* to.
- An elliptic curve pair is *unknown*, unless the algorithm says the curve
  (Ed25519): a recipe cannot name a curve.
- Of the servers verified, only Cosmian KMS says what it is in a *Query*.
  Utimaco's ESKM and the PQCToday server do not, so what their *Query* does
  not settle is *unknown*.

How, in [Rust](rust/agility.md#whether-a-kms-can-make-the-keys),
[C](c/agility.md#whether-a-kms-can-make-the-keys),
[Java](java/agility.md#whether-a-kms-can-make-the-keys),
[Python](python/agility.md#whether-a-kms-can-make-the-keys) and
[Go](go/agility.md#whether-a-kms-can-make-the-keys). A program that
registers no KMS answers that it has none to check.

## In each language

| Language | Status | Page |
|---|---|---|
| Rust | Policies, recipes, rules, the guard, the store, signed policies, the central server and whether a KMS can make the keys: crate `kmipkit-agility` | [Crypto-agility in Rust](rust/agility.md) |
| C | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys: library `kmipkit_agility_c`, next to the core's | [Crypto-agility in C](c/agility.md) |
| Java | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys: package `io.github.kmipkit:kmipkit-agility`, on the C library | [Crypto-agility in Java](java/agility.md) |
| Python | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys: package `kmipkit-agility` (module `kmipkit_agility`), on the C library | [Crypto-agility in Python](python/agility.md) |
| Go | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys: module `github.com/NeverWe1come/KMIPKit/bindings/go-agility`, on the C library | [Crypto-agility in Go](go/agility.md) |

The engine is written once, in Rust; the other languages will reach it
through a C ABI of its own, as they reach the library.

## What comes next

These are the next parts of [decision 0036](decisions/0036-crypto-agility-a-package-of-its-own.md),
each in a pull request of its own:

- **Keys by name, rotation and inventory**, and **migration**: re-encrypting data under new keys without the plaintext
  leaving the server where the server allows it.

## What it is not

A policy in the client is a guard rail for the program, not a security
boundary: a program can leave it out or turn it off, and only the server can
enforce anything. Rules see the request, not the object it uses: an
*Encrypt* names a key, not its algorithm, so a rule on the algorithm does
not see it there ([the scope](agility/policy-format.md#the-scope)).
