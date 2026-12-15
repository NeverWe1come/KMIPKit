# Changelog: `kmipkit-agility` for C++

All notable changes to the C++ package of crypto-agility,
`kmipkit-agility-cpp` (`bindings/cpp-agility`), are written here. The format
is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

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
