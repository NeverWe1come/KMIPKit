# Changelog: `kmipkit-agility` for Go

All notable changes to the Go module of crypto-agility,
`github.com/garaguv/KMIPKit/bindings/go-agility`, are written here.
The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
by compatibility. While the version is 0.x, a MINOR version may break.

A change to the module adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The example `policy_rollout`: a stricter policy tried in warn mode, then
  enforced, then replaced while the program runs. The example
  `policy_signed`: a store that takes only signed policies, and no older
  version. The examples `policy_async` (one guard for an asynchronous pool),
  `policy_tag` (which policies a key was made under), `policy_from_kmip` (a
  policy kept on the KMS, and replaced), `policy_targeting` (which policies
  each program is given) and `policy_deprecate` (a policy deprecated, and
  restored).
- When the program starts, the module checks that `kmipkit_agility_c` has its
  binary interface (`KMIP_AGILITY_ABI_VERSION`): with another, the program
  stops and says both numbers.
- `ModuleVersion`, the version of the module; its `go.mod` asks for the
  core's module at the version it was released with.
- Migration, re-encryption and two signatures (decision 0040):
  `Guard.Migrate`, `Guard.Reencrypt`, `Guard.SignDual` and
  `Guard.VerifyDual`, with `ReencryptOptions`, `VerifyOptions`, `Encrypted`
  (`EncryptedOf`), `SignWith`, `KeySignature`, `SignatureCheck`,
  `SignatureState` and `MigratingSuffix`; the statuses `StatusUnfinished`,
  `StatusPlaintextNeeded`, `StatusWrongData` and `StatusNotVerified`, with
  `Error.Unfinished` and `Error.Checks`; and the problems
  `ProblemNotAsRecipe`, `ProblemNotLinked` and `ProblemOtherNames`. Nil data
  is signed as empty; in an `Encrypted` it is an error. The example
  `policy_migrate`.
- Keys by name, their rotation and the inventory: `Guard.Key`,
  `Guard.Rotate`, `Guard.RotateIfDue` and `Guard.Inventory`, with their
  options (`RotateOptions`, `InventoryOptions`), their answers (`Rotated`,
  `RotatedKey`, `RotationProblem`, `RotationProblemKind`, `Inventory`,
  `InventoryKey`, `MadeUnder`, `MarkedPolicy`, `Rules`, `RulesToday`) and
  the statuses `StatusNotFound`, `StatusSeveral`, `StatusNotAsRecipe`,
  `StatusNotKnown` and `StatusExpired`. The example `policy_rotate`.
- Whether a KMS can make the keys of a policy's recipes, before it is
  published: `Policy.Check`, with the program's client, `Store.CheckWith`,
  `CentralServer.Check` and `CheckWithServer`, with their answers (`KMSReport`, `RecipeCheck`,
  `Capability`, `MeasuredOn`, `CheckAnswer`, `CheckOutcome`, `CheckState`,
  `KMSCheck`). The example `policy_check`.
- The module, on the C library `kmipkit_agility_c`: policies (`Policy`),
  signing and trusted keys, the guard (`Guard`: the request hook of a
  client, keys by recipe, findings, the mark), the store (`Store`,
  `Source`, `Connection`, `Change`), the central server (`CentralServer`)
  and its commands (`Validate`, `Deprecate`, `Restore`). The examples
  `policy`, `store` and `central`.
- `LoadProfileFile` and `LoadProfileText`: a server profile loaded into the
  agility library, for `Connection`. `FindingNotMarked`: an object sent
  unmarked because the program wrote the attribute the mark goes in.
  `StatusInvalidRequest` (5) and `StatusInternal` (101).
- Refused before C is called, with `StatusInvalidArgument`: a text with a
  zero byte, a nil argument, a negative cap of `CentralOptions`, a
  `Connection` without `CertificateFile` and `KeyFile` (mutual TLS).
- A verdict, or a kind of key request, this package does not know is a
  refusal (`StatusInternal` for the key request), never sent as written.
  The message filled in is wiped once read. `Guard.Policies` takes the
  policies in force at once (`kmip_agility_guard_policies`). A finding or
  change is read only as far as the library's structure goes (`size`).
  A listener may use its own guard or store.

### Fixed

- With this version of the native library, a file added to the folder of a
  store whose policy cannot be known is reported, as an invalid change with an
  empty policy; a rule with `object_types` applies to *Re-key* and *Certify*;
  and a store of a central server says when the server is lost. All its fixes:
  [its changelog](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility/CHANGELOG.md).
- The message a guard filled, which may carry a key, is wiped once it is
  written.
- The documentation of a listener says that it cannot change any listener,
  its own or another's, as the C library now refuses.
- The fixes of `kmipkit-agility` for stores, the central server, rotations,
  migrations, signatures and re-encryption, from an independent review
  ([its changelog](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility/CHANGELOG.md)).
  A rotation may now say that the new key is not what the recipe says, and is
  refused if the server does not say the public key of a pair.
- A copy of a `Policy`, a `Guard`, a `Store`, a key... (which `go vet`
  reports) used, or freed again, what the original had freed. It is now the
  same object as the original.
- A second `Close` at the same time waits for the first, so that a port is
  free when `CentralServer.Close` returns.
- The hook of `Guard.Hook` wipes the message it is given, and the
  cryptographic parameters of a migration are wiped once they are passed.
- `EncryptedOf` copies the data: wiping the answer of *Encrypt* erased it.
- `Guard.CreateKey` and `EncryptedOf` refuse an identifier that is empty, a
  reference or a name, as they do a placeholder.
- `Policy.Check` of a closed policy sent the *Query* before it failed, and the
  policy closed meanwhile made it fail: nothing is sent, and it ends.
- `Guard.CreateKey` is an `*Error` (`StatusInternal`) if the server answers with a
  placeholder or an index instead of an identifier: it returned
  an empty one.
- `NewStore` takes the source, as it says, also if an option is refused.
- Of several requests a newer library asks to send in one message, one whose
  answer this package cannot read is refused before anything is sent.
- `Close` waits for the calls in progress on the same value, on any
  goroutine: it freed what they were using. From inside its own listener, a
  guard or a store is not closed (`StatusInvalidArgument`).
- `Guard.Reencrypt` wipes the answers of a batch too, for a server that
  gives the plaintext it was asked to keep.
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
- `Guard.OnFinding` and `Store.OnChange`: a listener that tried to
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
