# Changelog: `kmipkit-agility` for Go

All notable changes to the Go module of crypto-agility,
`github.com/NeverWe1come/KMIPKit/bindings/go-agility`, are written here.
The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
by compatibility. While the version is 0.x, a MINOR version may break.

A change to the module adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The module, on the C library `kmipkit_agility_c`: policies (`Policy`),
  signing and trusted keys, the guard (`Guard`: the request hook of a
  client, keys by recipe, findings, the mark), the store (`Store`,
  `Source`, `Connection`, `Change`), the central server (`CentralServer`)
  and its commands (`Validate`, `Deprecate`, `Restore`). The examples
  `policy`, `store` and `central`.
