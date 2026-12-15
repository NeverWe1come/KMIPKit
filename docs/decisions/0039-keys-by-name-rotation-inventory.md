# 0039. Keys by name, rotation and an inventory, as the policy says

Date: 2026-12-15. Status: proposed, pending the owner's OK.

Phase 2 of [0036](0036-crypto-agility-a-package-of-its-own.md).

## Context

A program that keeps the identifier of a key cannot have it changed without
being changed itself. KMIP gives what is needed: a *Name* is unique in a
server, and *Re-key* moves it to the new key. What we measured:

- On Cosmian KMS 5.30.0, *Re-key* moves the *Name* and the old key still
  decrypts, but is deactivated at once. A new *Cryptographic Length* is
  refused. *Rotate Automatic* does nothing by default, and *Rotate Name* with
  *Rotate Latest* cannot be used.
- There too, an *Offset* leaves no overlap: the old key is deactivated at
  once, and the new one is *Pre-Active* until the offset passes. Utimaco's
  ESKM and the PQCToday server accept an *Offset*; what they do with the old
  key was not looked at.
- *Create* and *Create Key Pair* leave a key *Pre-Active*: the program
  activates it. The new key of a *Re-key* is *Active* if the old one was.
- The mark of `kmipkit-agility` is copied to the new key by *Re-key*, so it
  names the policies of the old one.

## Decision

1. **`key(client, name)` gives the key in use**: the one with that *Name*
   that is *Active*. None, or more than one, is an error that says so: the
   library never chooses between two. Nothing is cached: a program that asks
   again sees a rotation. The private and the public key of a pair are found
   each by its own name.
2. **`rotate(client, recipe, name, options)` gives a key new material with
   *Re-key*** (*Re-key Key Pair* for a pair, named by its private key).
   Standard, and the server moves the name in one step. If the key in use is
   not what the recipe says now (another type, algorithm or length), or the
   server does not say what it is, it refuses before sending anything:
   *Re-key* does not change that. It is a migration, phase 3. The new key is
   left *Active*: if the server left it *Pre-Active* and no *Offset* was
   asked for, the library activates it.
3. **The old key is left as the server leaves it.** The library neither
   destroys nor revokes it: data may still need it. The answer says the
   identifiers of both and the state of each, read after. Once *Re-key* is
   done, `rotate` does not fail: what goes wrong then is in the answer, with
   the identifier of the new key.
4. **An overlap is the *Offset* of *Re-key***, if the program asks for one.
   KMIP moves the *Name* at once all the same, so until the offset passes
   the name leads to a key that is not *Active*, and `key` says there is
   none: the program goes on with the identifier of the old key. Whether the
   server keeps the old one *Active* is the server's; the answer says the
   state found, and says it as a problem when no key is *Active*.
5. **A recipe may say `rotate_every`** (`90 days`). The program asks
   `rotate_if_due(client, recipe, name, options)`, which rotates the key in
   use if it is older than that, or does nothing. The age counts from the
   later of its *Initial Date* and its *Activation Date*: *Re-key* without
   an *Offset* copies the *Activation Date* of the old key (KMIP 2.1
   §6.1.46), so that date alone would leave a key due for ever. Without an
   *Initial Date* it is an error: nothing is rotated on a guess. The library
   starts no thread for it: two programs with the same key would both rotate
   it. Whoever wants the server to do it writes the *Rotate Interval*
   attributes in the recipe, as today.
6. **The mark is written again on the new key** (*Modify Attribute*, or *Add
   Attribute* if it has none), with the policies in force now. If the server
   refuses, the rotation stands and a finding says so.
7. **`inventory(client)` reads, and changes nothing.** It lists the keys the
   client can see, in pages, with their attributes, and says of each: made
   under the policies in force, under others (another version, or another
   set), or under none (the mark); whether the rules would allow it to be
   made today, and which refuses it; and whether it is due to rotate, when
   the recipe is known. A key whose attributes cannot be read is listed with
   the error, and what a server does not say is unknown, never right.
8. **The guard judges every request**, these included: a policy that refuses
   *Re-key* refuses `rotate`.

## Consequences

- A program that rotates must keep the identifier of the key with each
  piece of data it encrypts, as *Encrypt* returns it: after a rotation, the
  name leads to the new key. The documentation shows it.
- Between reading the key and *Re-key*, another program may rotate it too:
  KMIP has no conditional request. The result is one rotation more, not a
  key lost. The documentation says to rotate from one place.
- With a server that deactivates the old key at once, an *Offset* is a time
  with no key that encrypts. The documentation says which server does.
