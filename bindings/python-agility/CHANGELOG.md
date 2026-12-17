# Changelog: `kmipkit-agility` for Python

All notable changes to the Python package of crypto-agility,
`kmipkit-agility` (`bindings/python-agility`), are written here. The format
is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
by compatibility. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The example `policy_rollout.py`: a stricter policy tried in warn mode, then
  enforced, then replaced while the program runs. The example `policy_signed.py`: a store
  that takes only signed policies, and no older version. The examples
  `policy_async.py` (one guard for an asynchronous pool), `policy_tag.py`
  (which policies a key was made under), `policy_from_kmip.py` (a policy kept
  on the KMS, and replaced), `policy_targeting.py` (which policies each
  program is given) and `policy_deprecate.py` (a policy deprecated, and
  restored).
- When the library `kmipkit_agility_c` is loaded, the package checks its
  binary interface (`KMIP_AGILITY_ABI_VERSION`): one of another is refused, and
  the error has both numbers.
- Wheels for Linux (x86-64, arm64), macOS (arm64, x86-64) and Windows
  (x86-64) that carry the C library `kmipkit_agility_c` in
  `kmipkit_agility/_lib/`, where it is looked for after
  `KMIPKIT_AGILITY_LIBRARY` and before the system's loader.
- Migration, re-encryption and two signatures (decision 0040):
  `Guard.migrate`, `Guard.reencrypt`, `Guard.sign_dual` and
  `Guard.verify_dual`, with `Encrypted`, `SignWith`, `KeySignature`,
  `SignatureCheck`, `SignatureState` and `MIGRATING_SUFFIX`; the statuses
  `UNFINISHED`, `PLAINTEXT_NEEDED`, `WRONG_DATA` and `NOT_VERIFIED`, with
  `AgilityError.unfinished` (`Unfinished`) and `AgilityError.checks`; and the
  problems `NOT_AS_RECIPE`, `NOT_LINKED` and `OTHER_NAMES`. A signature or
  encrypted data that is None is an error. The example `policy_migrate.py`.
- Keys by name, their rotation and the inventory: `Guard.key`,
  `Guard.rotate`, `Guard.rotate_if_due` and `Guard.inventory`, with their
  answers (`Rotated`, `RotationProblem`, `RotationProblemKind`, `Inventory`,
  `InventoryKey`, `MadeUnder`, `MarkedPolicy`, `Rules`, `RulesToday`) and the
  statuses `NOT_FOUND`, `SEVERAL`, `NOT_AS_RECIPE`, `NOT_KNOWN` and
  `EXPIRED` of `AgilityError`. The example `policy_rotate.py`.
- Whether a KMS can make the keys of a policy's recipes, before it is
  published: `Policy.check`, with the program's client, `Store.check_with`,
  `CentralServer.check` and `check_with_server`, with their answers (`KmsReport`, `RecipeCheck`,
  `Capability`, `MeasuredOn`, `CheckAnswer`, `CheckOutcome`, `CheckState`,
  `KmsCheck`). The example `policy_check.py`.
- The package, on the C library `kmipkit_agility_c`: policies (`Policy`),
  signing and trusted keys, the guard (`Guard`: the request hook of a
  client, keys by recipe, findings, the mark), the store (`Store`, `Source`,
  `Connection`, `Change`), the central server (`CentralServer`) and its
  commands (`validate`, `deprecate`, `restore`). The examples `policy.py`,
  `store.py` and `central.py`.
- `load_profile` and `load_profile_text`: a server profile loaded into the
  agility library, for `Connection`. `FindingKind.NOT_MARKED`: an object
  sent unmarked because the program wrote the attribute the mark goes in.
  `INVALID_REQUEST` (5) and `INTERNAL` (101).
- Refused before C is called, with `ValueError`: a text with a zero byte,
  a port out of 0-65535, a negative cap of `CentralServer`, a `Connection`
  without `certificate_file` and `key_file` (mutual TLS).
- A verdict, or a kind of key request, this package does not know is a
  refusal (`INTERNAL` for the key request), never sent as written. A kind
  of finding or change, a mode or a tag it does not know is its number.
  `SigningKey` and `TrustedKey` take a `bytearray` or `memoryview` too, and
  wipe the copy given to C. `Guard.create_key` gives the text of a KMIP 3.0
  identifier. `Guard.policies` takes the policies in force at once
  (`kmip_agility_guard_policies`). A finding or change is read only as far
  as the library's structure goes (`size`). A listener may use its own
  guard or store.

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
- `Policy.check` of a closed policy sent the *Query* before it failed, and the
  policy closed meanwhile made it fail: nothing is sent, and it ends.
- `Guard.create_key` raises `AgilityError` (`INTERNAL`) if the server answers with a
  placeholder or an index instead of an identifier: it returned
  an empty one.
- `Store(source)` takes the source, as it says, also if an option is refused.
- Of several requests a newer library asks to send in one message, one whose
  answer this package cannot read is refused before anything is sent.
- `close()` waits for the calls in progress on the same object, on any
  thread: it freed what they were using. From inside its own listener, a
  guard or a store is not closed (`INVALID_ARGUMENT`), and a store let go
  there calls nothing that was freed.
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
- `Guard.on_finding` and `Store.on_change`: a listener that tried to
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
- **Security**: a closed guard or store is freed once, whoever closes it at the same
  time, and the listener it had is let go only then. A listener replaced while
  it ran, and interrupted by Ctrl+C, could be called after it was freed.
- **Security**: an object of another class (a `Source` for a `Policy`, a `Policy` for a
  key) is a `TypeError`: the library read it as what it was not. `Policy(...)` and
  `Source(...)` are not called directly, and nothing of the library can be copied
  nor pickled.
- **Security**: `through_the_client`, `one_is_enough`, `accept_denied` and
  `without_private_key` are `True` or `False`: the text `"false"` turned them on.
- **Security**: a mode, a tag, a version, an offset or a cap out of range is a
  `ValueError`: `guard.mode = 2**32` turned the guard off.
- **Security**: the keys of `signed_by` and `keys`, and the names of `Source.kmip`, are read
  once: a list that changed meanwhile could leave out the signatures.
- A path whose `__fspath__` closes the object it is given to does not wait for ever.
- A store let go by its own listener does not keep that listener for ever, and a
  closed guard does not keep its store.
- The *Cryptographic Parameters* of a re-encryption and of two signatures are
  erased from the copies made for the library.
- `Encrypted.of` refuses an answer whose identifier is not a text, or is empty.
- A failure whose text cannot be had does not hide the key a rotation had made.
