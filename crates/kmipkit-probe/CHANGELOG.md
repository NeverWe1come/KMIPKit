# Changelog: `kmipkit-probe`

All notable changes to the crate `kmipkit-probe` (`crates/kmipkit-probe`)
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the crate adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The command `kmipkit-probe`: measures the eleven settings of a server
  profile against a KMIP server, over TLS and HTTPS, in TTLV, JSON and XML,
  and writes the profile (`format: 1`) and a report of every request
  ([guide](../../docs/probe.md),
  [decision 0033](../../docs/decisions/0033-the-profile-probe.md)).
- No trace: it makes objects only for `unreadable_attributes` and, with
  `--vendor cosmian`, `extension_names`; destroys them after success, an
  error, a panic, Ctrl-C and SIGTERM; and checks with the server that they
  cannot be used. `--read-only` makes none. `--cleanup` finishes a run that
  was killed, from its ledger or its identifier.
- `--transcript` and `--replay`: a run recorded, without credentials or key
  material, and played back without the server.
- The library: `run`, `cleanup`, `Options`, `Probe`, `Cleanup`, `Finding`,
  `Outcome`, `LedgerFile`.
- `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` turn the library's logs on, as in a
  program over the C library: off by default, to the standard error or to a
  file ([guide](../../docs/probe.md#running-it)).
