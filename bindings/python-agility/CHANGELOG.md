# Changelog: `kmipkit-agility` for Python

All notable changes to the Python package of crypto-agility,
`kmipkit-agility` (`bindings/python-agility`), are written here. The format
is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
by compatibility. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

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

- `Guard.on_finding` and `Store.on_change`: a listener that tried to
  change itself while another thread was changing it waited for ever, and
  that thread too. It is refused, as it is otherwise.
- A version of a policy refused for another policy of the set (both have a
  recipe of one name, or a rule of one refuses a recipe of the other) is
  tried again when the set changes. It stayed out until a restart, or a
  newer version, even once the other policy had changed, and so a recipe
  could not move to a policy read before the one that had it.
