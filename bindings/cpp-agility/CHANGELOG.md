# Changelog: `kmipkit-agility` for C++

All notable changes to the C++ package of crypto-agility,
`kmipkit-agility-cpp` (`bindings/cpp-agility`), are written here. The format
is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The example `policy_rollout.cpp`: a stricter policy tried in warn mode, then
  enforced, then replaced while the program runs. The example
  `policy_signed.cpp`: a store that takes only signed policies, and no older
  version. The examples `policy_async.cpp` (one guard for an asynchronous
  pool), `policy_tag.cpp` (which policies a key was made under),
  `policy_from_kmip.cpp` (a policy kept on the KMS, and replaced),
  `policy_targeting.cpp` (which policies each program is given) and
  `policy_deprecate.cpp` (a policy deprecated, and restored).
- Whatever calls the library `kmipkit_agility_c` first checks its
  binary interface (`KMIP_AGILITY_ABI_VERSION`): one of another is refused, and
  the error has both numbers.
- The installed package, its `find_package` and its `pkg-config`, ask for
  `kmipkit-cpp` of the version it was released with, or a newer compatible
  one.
- The package, on the C library `kmipkit_agility_c` and the core's binding
  `kmipkit::cpp`, for C++20: policies (`Policy`), signing and trusted keys,
  the guard (`Guard`: the request hook of a client, keys by recipe, findings,
  the mark), the store (`Store`, `Source`, `Connection`, `Change`), the
  central server (`CentralServer`) and its commands (`validate`, `deprecate`,
  `restore`), and the server profiles of the agility library (`load_profile`,
  `load_profile_text`). Its errors are `AgilityError`.
- Keys by name, their rotation and the inventory: `Guard::key`, `rotate`,
  `rotate_if_due` and `inventory`.
- Migration, re-encryption and two signatures (decision 0040):
  `Guard::migrate`, `reencrypt`, `sign_dual` and `verify_dual`.
- Whether a KMS can make the keys of a policy's recipes, before it is
  published: `Policy::check`, with the program's client, `Store::check_with`,
  `CentralServer::check` and `check_with_server`.
- A CMake package and a pkg-config file, `kmipkit-agility-cpp`, and the
  examples `policy`, `store`, `central`, `policy_check`, `policy_rotate` and
  `policy_migrate`.

### Fixed

- With this version of the native library, a file added to the folder of a
  store whose policy cannot be known is reported, as an invalid change with an
  empty policy; a rule with `object_types` applies to *Re-key* and *Certify*;
  and a store of a central server says when the server is lost. All its fixes:
  [its changelog](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility/CHANGELOG.md).
- The fixes of `kmipkit-agility` for stores, the central server, rotations,
  migrations, signatures and re-encryption, from an independent review
  ([its changelog](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility/CHANGELOG.md)).
  A rotation may now say that the new key is not what the recipe says, and is
  refused if the server does not say the public key of a pair.
- A moved-from policy floor or signing key is refused: it was taken as none, so
  the store had no floor and a policy was written without a signature.
- A rotation, a migration, `Policy::check` and `Store::guard` end well if one of
  the functions they call destroys or moves the client, the policy or the store:
  they used freed memory.
- Listeners. None can be put once the guard or the store is closed; every
  `close()` waits for the calls in progress, also the second; two that close
  each other's guard do not wait for each other for ever, nor does a replaced
  one that closes its guard when destroyed.
- An identifier of a key that is not a text (a *Name*, a *Reference*) is
  refused, as a missing one is: it was used as if the server had given it.
- The encoded parameters of a request, which may hold a key, are wiped.
- The installed CMake package and `kmipkit-agility-cpp.pc` hold no path of the
  machine that built them. CMake 3.21 is needed, not 3.20.
- Examples: `store` removes only a folder it made, `policy_migrate` leaves no
  half of a pair, `policy_check` waits for seconds, not minutes, and text of
  another program is escaped.
- `Guard::create_key` throws `AgilityError` (`Internal`) if the server answers with a
  placeholder or an index instead of an identifier: it returned
  an empty one.
- Of several requests a newer library asks to send in one message, one whose
  answer this package cannot read is refused before anything is sent.
- A guard or a store closed, or destroyed, by its own listener no longer calls
  it: the findings left of the same request, and the changes of a store its
  guards keep, still did. A `Store` assigned to itself stays open.
- `Guard::reencrypt` wipes the last copy of the plaintext too, with
  `through_the_client`.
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
