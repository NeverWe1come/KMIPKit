# Changelog: `kmipkit-probe`

All notable changes to the crate `kmipkit-probe` (`crates/kmipkit-probe`)
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the crate adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Changed

- A second object with the name of one of the run's is not destroyed: it may
  be of another run with the same `--run`. It is reported, and the run fails.
- The command refuses an option that is missing its value (`--product
  --read-only` took the second for the value of the first), an empty variable
  of a switch, a variable `KMIPKIT_PROBE_...` of no option and one that is not
  UTF-8. A value that begins with `--` is given as `--option=VALUE`.
- `cleanup` and `cleanup_run` refuse options with `read_only` or `replay`, and
  a run played back writes no ledger.
- A stop asked during the cleanup ends the run as stopped, without a profile.
- A run that differs from the transcript it plays back fails
  (`Probe::exit`), without a profile.
- A ledger says where each object was made, and the identifiers that are of
  others; an earlier version does not read it. On Unix it is locked while its
  run, or a cleanup, works with it.

### Fixed

- The cleanup destroys only what one check proves to be the probe's: an
  object of a ledger, or found by its name, needs exactly its name and its
  type, both readable; an identifier once refused is not taken for its name;
  and an object is destroyed at the port (TLS or HTTPS) it was made at.
- *Revoke* and a second *Destroy* follow only a refusal for the state of the
  object, or a new proof that it is the probe's.
- What is not known counts as left: a *Locate* that is not answered or counts
  more objects than it gives, a creating answer that is neither success nor
  failure or has no identifier, a ledger that changed during its cleanup.
- Nothing is measured if an object has the identifier the probe asks for as
  one that nobody has.
- A ledger cut in the middle of a character is read.
- **Security**: a transcript has no secret that came as a *Reference* or a
  *Name Reference*, in a repeated member of JSON or in a comment of XML; and
  the report and the ledger do not have the query of `--https-path`.
- Long messages of a server are cut when they arrive.
- The settings needed on different channels are tried together, and are a
  conflict where they do not work so; a channel in JSON or XML is looked for
  in every version; and without TTLV the profile has the forms without which
  the server answers nothing.
- Of two requests in one message, the first that fails is said.
- The name, the version and the vendor of different products are not put
  together, and `identifies` is written only if one answer has them all.
- The report compares with the profile of the version measured when the
  product has several; and `2026-02-31` is not a date.
- **Security**: the error of a malformed answer, which the transcript keeps, no
  longer quotes a value that may be secret.
- A date or a product's version that a profile cannot have (`2026-13-45`,
  `1.0.100000`), and `--timeout 0`, are refused before measuring.
- Two runs that end at once in one directory do not mix their files.
- The library erases its copies of the passwords of the command line.
- **Security**: a transcript has no *Ticket Value*, *OTP Seed*, hashed
  password, *Derivation Data*, *Random* or *Seed* that came as a text.
- `--cleanup` uses the tables of `--vendor`.
- A run told to stop asks for nothing more while it identifies the server or
  measures the items of the vendor, and does not say that they failed.
- `--replay` with `--transcript` is refused. The transcript was not written.
- An object that *Locate* gives twice is one.
- The profile of the library to compare with is found by `--product` and
  `--product-version` too.

## [0.2.0] - 2026-12-12

### Added

- The probe also looks at what no setting changes, and says what departs
  from KMIP: `Probe::observations`, with `Observation` and `Verdict`. Each *Query
  Function*, the operations the server lists against those it has, its
  versions, several operations in one message, the attributes it writes
  otherwise. It creates and changes nothing, and does not change how a run
  ends.
- `Options::product_vendor` (`--product-vendor` in the command): who makes the product, for a
  server that does not say it.

### Changed

- The probe measures nothing of a server that does not say its name, its
  version (`major.minor.patch`) or its vendor until they are given: the run
  fails at once and says which option gives each. Before, it took the
  vendor's name for the product's, and a missing version ended the run with
  code 2 after measuring.
- `Identity::name` no longer falls back on the *Vendor Identification*.

### Fixed

- A profile whose product, version or vendor were given by hand no longer
  says `version_from: server_version`: it has no `identifies`.

## [0.1.0] - 2026-12-11

### Added

- The feature `vendored-openssl`: the program with OpenSSL compiled in, as
  the released programs of macOS and Windows will be.
- The command `kmipkit-probe`: measures the eleven settings of a server
  profile against a KMIP server, over TLS and HTTPS, in TTLV, JSON and XML,
  and writes the profile (`format: 1`) and a report of every request
  ([guide](../../docs/probe.md),
  [decision 0033](../../docs/decisions/0033-the-profile-probe.md)).
- One rule to stop a run (`Options::stop`; Ctrl-C and SIGTERM for the
  command): at any moment and as many times as wanted, it stops the
  measuring, and the cleanup runs to its end. `Probe::stopped` says it.
- No trace: it makes objects only for `unreadable_attributes` and, with
  `--vendor cosmian`, `extension_names`; destroys them after success, an
  error, a panic, Ctrl-C and SIGTERM; and checks with the server that they
  cannot be used. `--read-only` makes none. `--cleanup` finishes a run that
  was killed, from its ledger or its identifier.
- Nobody else's objects are touched. Before anything else is done with the
  identifier a creating answer gave, the server is asked for the name and
  the type of that object; one that a *Locate* showed, or that another
  answer gave, is not taken for the run's. What *Locate* finds by name, and
  what a ledger says is the run's, is destroyed only if the server says that
  the object has that name, no other, and the type that was made (or, for a
  certificate without a name, the subject the probe gave it). A name whose
  object cannot be found or proved is reported as one that may be left
  (`Probe::lost`, `Cleanup::lost`), with exit code 1.
- No object is made whose name could not be written in the ledger first. The
  ledger also has the channel, the version and the settings that worked, so
  that a cleanup reaches a server that does not read the standard forms. A
  ledger of another server is refused, and on Unix one that is a symbolic
  link, that another user owns, or that others can write.
- No file of an earlier run is written over: the profile and the report
  take a number if theirs is there, and a ledger or a transcript that is
  there is refused. A ledger and a transcript are their owner's alone.
- `--transcript` and `--replay`: a run recorded, without credentials or key
  material, and played back without the server. An answer that cannot be
  read, which might have a key, is left out.
- The library: `run`, `cleanup`, `cleanup_run`, `Options`, `Probe`, `Cleanup`, `Finding`,
  `Outcome`, `LedgerFile`, `Lost`; and `command::run`, the whole command from
  its arguments, which the commands of the other languages run too. The
  program is behind the default feature `command`: without it the crate is
  the library alone, which catches no signal.
- `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` turn the library's logs on, as in a
  program over the C library: off by default, to the standard error or to a
  file ([guide](../../docs/probe.md#running-it)).

[Unreleased]: https://github.com/garaguv/KMIPKit/compare/probe-v0.2.0...HEAD
[0.2.0]: https://github.com/garaguv/KMIPKit/releases/tag/probe-v0.2.0
[0.1.0]: https://github.com/garaguv/KMIPKit/releases/tag/probe-v0.1.0
