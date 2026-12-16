# Changelog: `KmipKit.Agility` for C#

All notable changes to the C# package of crypto-agility, `KmipKit.Agility`
(`bindings/csharp-agility`), are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the package adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The package, on the C library `kmipkit_agility_c`, with what those of the
  other languages have: policies, signed or not (`Policy`, `SigningKey`,
  `TrustedKey`); the guard (`Guard`: the request hook of a client or a pool,
  keys by recipe, findings, the mark); keys by name, their rotation and the
  inventory; migration, re-encryption and two signatures; the store (`Store`,
  `Source`, `ServerConnection`); the central server (`CentralServer`) and its
  commands (`Admin`); and whether a KMS can make the keys of a policy
  (`Policy.Check`, with the program's client, `Store.CheckWith`,
  `CentralServer.Check`, `Admin.CheckWithServer`). Six examples.
