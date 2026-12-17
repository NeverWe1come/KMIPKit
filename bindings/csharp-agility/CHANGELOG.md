# Changelog: `KmipKit.Agility` for C#

All notable changes to the C# package of crypto-agility, `KmipKit.Agility`
(`bindings/csharp-agility`), are written here. The format is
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
- When the library `kmipkit_agility_c` is loaded, the package checks its
  binary interface (`KMIP_AGILITY_ABI_VERSION`): one of another is refused, and
  the error has both numbers.
- The package, on the C library `kmipkit_agility_c`, with what those of the
  other languages have: policies, signed or not (`Policy`, `SigningKey`,
  `TrustedKey`); the guard (`Guard`: the request hook of a client or a pool,
  keys by recipe, findings, the mark); keys by name, their rotation and the
  inventory; migration, re-encryption and two signatures; the store (`Store`,
  `Source`, `ServerConnection`); the central server (`CentralServer`) and its
  commands (`Admin`); and whether a KMS can make the keys of a policy
  (`Policy.Check`, with the program's client, `Store.CheckWith`,
  `CentralServer.Check`, `Admin.CheckWithServer`). Six examples.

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
- `Policy.Check` of a closed policy sent the *Query* before it failed, and the
  policy closed meanwhile made it fail: nothing is sent, and it ends.
- `Guard.CreateKey` throws an `AgilityException` (`Internal`) if the server answers with a
  placeholder or an index instead of an identifier: it returned
  a `Created` with null.
- The memory for a list of a huge number of elements is measured without
  overflow.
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
- A request of a later library whose fields have a type this package does not
  know is an error: it was sent without them. One without *Maximum Items* is
  sent without it, not with 0.
- **Security**: a list of keys another thread changes while it is read could be
  read past its end, or give a store no key to ask signatures of. Its length is
  read once.
- A `Guard` or a `Store` nobody disposed was never freed if its listener referred
  to it. What is lost is freed on the thread pool: the finalizers waited for a
  listener that was running.
- **Security**: a library named by `KMIPKIT_AGILITY_LIBRARY` that cannot be
  loaded is an error: the system's was loaded in its place. The `target` folders
  above the program are no longer searched.
- A key made, or the key of an `Encrypted`, that the server names with a *Name*
  or a *Reference* (KMIP 3.0) is an error: its text was taken for an identifier.
- The encoded cryptographic parameters and the data of a step are not left in
  memory in copies of the library's own.
