# Changelog: `kmipkit-agility` for Python

All notable changes to the Python package of crypto-agility,
`kmipkit-agility` (`bindings/python-agility`), are written here. The format
is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
by compatibility. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The package, on the C library `kmipkit_agility_c`: policies (`Policy`),
  signing and trusted keys, the guard (`Guard`: the request hook of a
  client, keys by recipe, findings, the mark), the store (`Store`, `Source`,
  `Connection`, `Change`), the central server (`CentralServer`) and its
  commands (`validate`, `deprecate`, `restore`). The examples `policy.py`,
  `store.py` and `central.py`.
