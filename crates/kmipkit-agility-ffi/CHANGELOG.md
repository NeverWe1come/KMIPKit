# Changelog: `kmipkit-agility-ffi`

All notable changes to the C library of crypto-agility, `kmipkit_agility_c`
(`crates/kmipkit-agility-ffi`), are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the library adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- `kmip_agility_policy_clone`: a copy of a policy, to keep one that is lent
  (`kmip_agility_stored_policy`) longer than its list.
- Once `kmip_agility_guard_on_finding` or `kmip_agility_store_on_change`
  returns, or the guard or store is freed, the old listener is called no
  more, on any thread (the connection to a central server included): its
  `user` may be freed.
- The central server (`kmip_agility_central_*`): started from
  `kmip_agility_central_options`, its address, a refresh that pushes, its
  status as the JSON of `status.json`; and the commands
  `kmip_agility_validate`, `kmip_agility_deprecate` and
  `kmip_agility_restore`. The example `central.c`.
- The store (`kmip_agility_store_*`): policies from a folder, a KMIP
  server (`kmip_agility_source_kmip`) or a central server
  (`kmip_agility_source_central`), each on a connection of the store's own
  (`kmip_agility_connection`); its options, guards, refreshes, changes and
  the policies it holds. The example `store.c`.
- The library and its header `kmipkit_agility.h`, next to the core's
  `kmipkit_c`: policies (`kmip_agility_policy_*`), signing and trusted
  keys, the guard (`kmip_agility_guard_*`) with its findings and its mark,
  the request hook `kmip_agility_hook`, keys by recipe
  (`kmip_agility_create_key`, `kmip_agility_guard_key_request`), and
  `kmip_agility_guard_decide` for a binding's own hook. The example
  `policy.c`; the guide `docs/c/agility.md`.
