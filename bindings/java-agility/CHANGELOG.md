# Changelog: `kmipkit-agility` for Java

All notable changes to the Java package of crypto-agility,
`io.github.kmipkit:kmipkit-agility` (`bindings/java-agility`), are written
here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The example `PolicyRolloutExample`: a stricter policy tried in warn mode, then
  enforced, then replaced while the program runs. The example
  `PolicySignedExample`: a store that takes only signed policies, and no older
  version. The examples `PolicyAsyncExample` (one guard for an asynchronous
  pool), `PolicyTagExample` (which policies a key was made under),
  `PolicyFromKmipExample` (a policy kept on the KMS, and replaced),
  `PolicyTargetingExample` (which policies each program is given) and
  `PolicyDeprecateExample` (a policy deprecated, and restored).
- When the library `kmipkit_agility_c` is loaded, the jar checks its
  binary interface (`KMIP_AGILITY_ABI_VERSION`): one of another is refused, and
  the error has both numbers.
- What Maven Central asks for: the sources and the Javadoc jars, the licence
  in each jar, and a pom without this repository's build settings.
- Migration, re-encryption and two signatures (decision 0040):
  `Guard.migrate`, `Guard.reencrypt`, `Guard.signDual` and
  `Guard.verifyDual`, with `ReencryptOptions`, `VerifyOptions`, `Encrypted`,
  `SignWith`, `KeySignature`, `SignatureCheck` and `Guard.MIGRATING_SUFFIX`;
  the statuses `UNFINISHED`, `PLAINTEXT_NEEDED`, `WRONG_DATA` and
  `NOT_VERIFIED`, with `AgilityException.unfinished()` (`Unfinished`) and
  `AgilityException.checks()`; and the problems `NOT_AS_RECIPE`, `NOT_LINKED`
  and `OTHER_NAMES`. Null data is an error; empty data is signed. The example
  `PolicyMigrateExample`.
- Keys by name, their rotation and the inventory: `Guard.key`,
  `Guard.rotate`, `Guard.rotateIfDue` and `Guard.inventory`, with their
  answers (`Rotated`, `RotationProblem`, `Inventory`, `InventoryKey`,
  `MarkedPolicy`, `RulesToday`) and the statuses `NOT_FOUND`, `SEVERAL`,
  `NOT_AS_RECIPE`, `NOT_KNOWN` and `EXPIRED` of `AgilityException`. The
  example `PolicyRotateExample`.
- Whether a KMS can make the keys of a policy's recipes, before it is
  published: `Policy.check`, with the program's client, `Store.checkWith`,
  `CentralServer.check` and `Admin.checkWithServer`, with their answers (`KmsReport`, `RecipeCheck`,
  `Capability`, `MeasuredOn`, `CheckAnswer`, `CheckOutcome`, `KmsCheck`). The
  example `PolicyCheckExample`.
- The package, on the C library `kmipkit_agility_c`: policies (`Policy`),
  signing and trusted keys, the guard (`Guard`: the request hook of a
  client, keys by recipe, findings, the mark), the store (`Store`, `Source`,
  `Connection`, `Change`), the central server (`CentralServer`) and its
  commands (`Admin`). The examples `PolicyExample`, `StoreExample` and
  `CentralExample`.
- `Profiles.load` and `Profiles.loadText`: a server profile loaded into the
  agility library, for `Connection`. `Finding.Kind.NOT_MARKED`: an object
  sent unmarked because the program wrote the attribute the mark goes in.
  `OTHER` in `Finding.Kind`, `Change.Kind`, `Mode` and `PolicyTag` for a
  value of a later library. `AgilityException.INVALID_REQUEST` (5) and
  `INTERNAL` (101).
- Refused before C is called: a text with a zero byte, a port out of
  0-65535, a negative duration or cap (a duration under a millisecond is
  one, not the default), a `Connection` without `identityFiles` (mutual
  TLS). The package needs a 64-bit system, as the core's.
- A verdict, or a kind of key request, this package does not know is a
  refusal (`INTERNAL` for the key request), never sent as written. The
  message filled in is wiped once read. `onFinding` and `onChange` change
  the listener one call at a time. `Guard.policies` takes the policies in
  force at once (`kmip_agility_guard_policies`). A finding or change is
  read only as far as the library's structure goes (`size`). A listener
  may use its own guard or store.

### Fixed

- With this version of the native library, a file added to the folder of a
  store whose policy cannot be known is reported, as an invalid change with an
  empty policy; a rule with `object_types` applies to *Re-key* and *Certify*;
  and a store of a central server says when the server is lost. All its fixes:
  [its changelog](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility/CHANGELOG.md).
- The documentation of a listener says that it cannot change any listener,
  its own or another's, as the C library now refuses.
- The fixes of `kmipkit-agility` for stores, the central server, rotations,
  migrations, signatures and re-encryption, from an independent review
  ([its changelog](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility/CHANGELOG.md)).
  A rotation may now say that the new key is not what the recipe says, and is
  refused if the server does not say the public key of a pair.
- A call with an object of the library that another thread closed just as it
  began could fail halfway with `IllegalStateException`: it now goes on to its
  end. The garbage collector cannot close an object under a call either.
- `Policy.check` of a closed policy sent the *Query* before it failed, and the
  policy closed meanwhile made it fail: nothing is sent, and it ends.
- `Guard.createKey` throws an `AgilityException` (`INTERNAL`) if the server
  answers with a placeholder or an index instead of an identifier: it returned
  a `Created` with null.
- `Policy.toString()` writes a serial over 2^63 - 1 as the unsigned number it is.
- `Store.Builder.build()` takes the source, as it says, also if a setting is refused.
- **Security**: closing a `Guard`, a `Store` or another object of the library
  while a call with it ran in another thread freed the memory that call used.
  Now it takes no new call, and is freed when that one ends.
- A `Guard` or a `Store` closed by its own listener was freed under the call
  that told it: it is refused with `IllegalStateException`.
- A message of several requests with one this package does not know is refused
  before it is sent.
- Without the native library, each call throws an `UnsatisfiedLinkError` of its
  own, with its own stack trace.
- A guard that refuses because its policies cannot be had went on sending
  once another version was put in force in its store. It refuses until the
  store can read them all again.
- What a policy says of a key is read whole: a rule on one key of a pair
  does not take the name of the other; a rotation and a migration look at
  the public key too, and a rotation says if an old key kept its name; the
  name of how it is signed is known from the hash and the padding; and what
  the server does not say of a key matters only to the rules that may be
  about it.
- A policy with a rule without a name, or with a `fill` of nothing or of what
  the server sets, is refused, and so is `clients.yaml` with a policy twice in
  a line. A signed text is not looked at if it is over the limit of size.
- The central server publishes nothing if it cannot start, and refuses whole a
  batch that asks to be undone (*Feature Not Supported*).
- `Guard.onFinding` and `Store.onChange`: a listener that tried to
  change itself while another thread was changing it waited for ever, and
  that thread too. It is refused, as it is otherwise.
- A version of a policy refused for another policy of the set (both have a
  recipe of one name, or a rule of one refuses a recipe of the other) is
  tried again when the set changes. It stayed out until a restart, or a
  newer version, even once the other policy had changed, and so a recipe
  could not move to a policy read before the one that had it.
- A request of a later library whose fields have a type this package does not
  know is an error: it was sent without them. One without *Maximum Items* is
  sent without it, not with 0.
- **Security**: a list of keys another thread changes while it is read could
  have the library read past its end, or use a key that was closed. It is read
  once.
- A `Guard` or a `Store` nobody closed was never freed if its listener referred
  to it.
- The objects of the library no longer have a public `pointer()`, which gave the
  address of memory that could have been freed.
- A key made, or the key of an `Encrypted`, that the server names with a *Name*
  or a *Reference* (KMIP 3.0) is an error: its text was taken for an identifier.
- A text with half of a surrogate pair is refused: it was passed with another
  character in its place.
- The encoded cryptographic parameters and the signatures given to a task are
  not left in memory in copies of the library's own.
