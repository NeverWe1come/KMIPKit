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

## In each language

| Language | Status | Page |
|---|---|---|
| Rust | Policies, recipes, rules and the guard: crate `kmipkit-agility` | [Crypto-agility in Rust](rust/agility.md) |
| C | Being built: the C ABI of the package comes next | |
| Java | Being built, on the C ABI | |
| Python | Being built, on the C ABI | |
| Go | Being built, on the C ABI | |

The engine is written once, in Rust; the other languages will reach it
through a C ABI of its own, as they reach the library.

## What comes next

These are the next parts of [decision 0036](decisions/0036-crypto-agility-a-package-of-its-own.md),
each in a pull request of its own:

- **A store of policies, refreshed in the background**: from a folder or
  from a KMIP server, comparing fingerprints and fetching only what changed;
  a local floor no policy can lower, and what to do when none can be had.
- **A small central server** that pushes a new policy to every client over
  KMIP (*Set Endpoint Role*, *Put*), and hears whether each applied it.
- **The packages of C, Java, Python and Go.**
- **Capabilities**, **keys by name, rotation and inventory**, and
  **migration**: re-encrypting data under new keys without the plaintext
  leaving the server where the server allows it.

## What it is not

A policy in the client is a guard rail for the program, not a security
boundary: a program can leave it out or turn it off, and only the server can
enforce anything. Rules see the request, not the object it uses: an
*Encrypt* names a key, not its algorithm, so a rule on the algorithm does
not see it there ([the scope](agility/policy-format.md#the-scope)).
