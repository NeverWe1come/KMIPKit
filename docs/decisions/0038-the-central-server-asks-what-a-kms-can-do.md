# 0038. The central server asks its programs what their KMS can do

Date: 2026-12-15. Status: accepted (points 1 to 4, by the owner on
2026-12-13); points 5 to 9 are proposals, pending the owner's OK.

Completes the "capabilities" of phase 1 of
[0036](0036-crypto-agility-a-package-of-its-own.md).

## Context

Whoever writes a policy does not know whether the KMS of each program can
do what its recipes ask. The central server does not talk to those KMSs:
only the programs do, and one program may use several, of different
vendors.

## Decision

1. **The central server asks, the program checks.** By a command, the
   author of a policy has the server ask the programs whether their KMSs
   can make the keys of its recipes. Each KMS is checked and reported apart.
2. **It is only information.** A policy that reaches a program is applied
   whatever the check said, and the program neither weakens nor skips it.
   The author of the policy is responsible for it.
3. **Nothing is written on the KMS.** The program sends it a *Query*, and
   compares the answer with the tables the verification measured. No trial
   key is made.
4. **Who is asked**: the programs whose Common Name matches a pattern, as
   in `clients.yaml`. The server waits a bounded time; who did not answer is
   reported as such. Each program says which KMS connections may be checked:
   `store.check_with(name, connect)`. With none, it answers that it has none.
5. **Three answers per recipe**: *yes*, *no* and *unknown*, each with why.
   *No* is what the server's *Query* leaves out (*Create*, *Create Key
   Pair*, the object type), what the connection's version of KMIP does not
   have (ML-DSA-65 before 3.0: the library does not send it), or what the
   verification measured as refused on that product. *Yes* needs a measurement of that product and KMIP version.
   Anything else is *unknown*: the standard has no way to ask a server which
   algorithms it has. What is compared is the kind of key, its algorithm
   and its length; its other attributes are not. The version measured is always said, since the
   server's may be another.
6. **The question is a *Query* with a *Message Extension***, the place KMIP
   gives to what a vendor adds (vendor `kmipkit_agility`: KMIP allows no hyphen there). It carries the
   text of the policy, and the answer comes in a *Message Extension* too. It
   is not a *Put*: a store that did not understand it would apply the policy.
   A program that does not know the extension answers the *Query* alone, and
   is reported as not knowing how to check. The extension is not critical,
   and holds one Text String of JSON, so that no tag is made up.
7. **The check does not hold the connection.** The program checks on a
   thread of its own and answers "not yet"; the server asks again. New
   versions of policies are sent meanwhile.
8. **The command goes through the state folder**, as the server takes no
   orders over the network: the command leaves the question there, the
   server that runs takes it, and leaves the answers.
9. **The policy checked need not be published, nor signed**: the point is to
   know before. It is read, never applied.

## Consequences

- A server of policies that was taken learns what the KMSs of its programs
  are and can do, but not why one could not be asked, beyond the kind of
  failure. A program that does not want that registers none.
- A program that still listens but has no line in `clients.yaml` is not
  asked, and is reported so: the question carries a policy.
- The tables are generated from the published results of the verification,
  so a new product is known once it is measured.
- A product whose *Query* does not say what it is (Utimaco's ESKM gives its
  vendor alone, and the PQCToday server is not recognised) is *unknown* in
  all but what its *Query* leaves out, though it was measured.
- A KMS that cannot be reached fails the command: its question has no
  answer. A program with no connection to check chose it, and does not.
- *Rules* are not checked: they refuse requests in the program, and need
  nothing of the KMS. What a rule of `fill` adds may be refused by a KMS,
  and the check does not see it.
