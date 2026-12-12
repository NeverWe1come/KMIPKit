# Changelog: `kmipkit-agility`

All notable changes to the crate `kmipkit-agility` (`crates/kmipkit-agility`)
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the crate adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The crate: policies kept outside the program, in a YAML format of its
  own (`docs/agility/policy-format.md`, `format: 1`), read strictly and
  checked whole, with **recipes** (how each kind of key is made: `Policy`,
  `Recipe`, `Makes`) and **rules** on any field of any operation, by the
  names of the specification (`allow`, `deny`, `warn`, `require`, `fill`;
  scoped by `operations`, `object_types`, `names` and `when`). Rules look
  at the request only, and fill fields in only in requests that make an
  object. A recipe its own rules refuse, as the request that makes it,
  makes the policy invalid.
- `Guard`: a policy applied to every request of a client through its
  request hook, in `Mode::Enforce`, `Mode::Warn` or `Mode::Off` (the
  default); what it
  does is logged (`LOG_TARGET`) and given to `Guard::on_finding` as a
  `Finding`. `Guard::set_policy` and `Guard::set_mode` change them while the
  program runs.
- `Guard::create_key`, and `Guard::create_key_async` with the feature
  `tokio`: a key, or a key pair, made as a recipe says; the public key of a
  pair is named with `PUBLIC_SUFFIX` after the name given.
