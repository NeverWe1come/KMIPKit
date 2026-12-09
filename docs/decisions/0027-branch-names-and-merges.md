# 0027. Branch names: seven prefixes, the merges each allows, enforced by a check

**Status:** Accepted · 2026-12-09. Amends
[0026](0026-branches-and-contributions.md): the names of branches, where
each may be merged, and what a `release/` branch of any name releases.
The rest of 0026 stands.

## Context

[0026](0026-branches-and-contributions.md) gave a package and a version to
three kinds of branch (`release/<package>-X.Y.Z`,
`hotfix/<package>-X.Y.Z`, `fix/<package>-X.Y.Z`) and left every other
name free. On the day it was applied, the owner found three things it did
not cover:

- **A fix rarely knows the version it will ship in.** Tying `fix/` to a
  package and a version asked a contributor to guess it, and a fix that
  touches two packages had no name.
- **A release can be of several packages.** A new KMIP version reaches the
  crate, the C library and the three bindings at once; a release branch
  per package would be five branches for one stabilisation.
- **Free names say nothing to a reviewer**, and nothing stopped a feature
  from being merged into a branch that is stabilising a release.

GitHub has a ruleset rule for branch names (`branch_name_pattern`), but
refuses it on the free plan of a personal account: HTTP 422, tried on
2026-12-09 on this repository.

## Decision

- **A pull request comes only from a branch whose name starts with one
  of seven prefixes:**

  | Name | For |
  |---|---|
  | `release/<name>` | Stabilising a release. `release/<package>-X.Y.Z` (package `rust`, `c`, `java`, `python` or `go`) releases only that package, at that version, as in 0026. Any other name (`release/kmip-3.1`, `release/2027-03`) is a release of several packages. |
  | `hotfix/<package>-X.Y.Z` | Fixing a published version. Strict: Z above 0, and a tag of that package for X.Y.W, W below Z, exists (`rust-v`, `c-v`, `java-v`, `python-v`, `bindings/go/v`). |
  | `fix/<name>` | Any fix. The name is free; it is no longer tied to a package or a version. |
  | `feature/<name>` | New functionality. |
  | `chore/<name>` | CI, dependencies, maintenance, tooling. |
  | `doc/<name>` | Documentation (singular, as the owner chose). |
  | `dependabot/<name>` | Dependabot's own branches; GitHub does not let the prefix change. |

- **Where each may go:**

  | Into | From |
  |---|---|
  | `main` | All seven. |
  | `release/**` | `fix/`, `chore/`, `doc/`, `dependabot/`. |
  | `hotfix/**` | `fix/`, `dependabot/`. |
  | Any other branch | Anything: not checked; those are working branches. |

  **A release branch is a freeze.** It takes only what the release needs
  to ship well: fixes, documentation, the release's own preparation (the
  version, the changelog, CI) and security updates. A feature that comes
  late goes into `main` and ships in the next version. A hotfix takes the
  fix and Dependabot's security updates, nothing else.
- **A `release/` branch of any other name releases like `main`**: every
  package whose version is bumped on it and has no tag yet, each above its
  last release, with no check of the name against a version, but with the
  changelog section of each package's version required, as on `main`. A
  name that starts like a package's release and is not one
  (`release/rust-0.2`, `release/rust-v0.2.0`, `release/rust`) is refused
  as a mistake, not taken for a release of every package.
- **Enforced by a check, since GitHub will not restrict names.** The
  rules are written once, in `crates/xtask/src/branches.rs`, with a test
  for each, and run as `cargo xtask branches check --head <h> --base <b>`:
  by the job `branch names` of `.github/workflows/branches.yml` on every
  pull request, and by anyone in a clone. The check is required by the
  ruleset of `release/` and `hotfix/` branches, and by a new, light
  ruleset on `main` that requires only it, with the administrators
  allowed around it always, so the maintainer keeps pushing to `main`
  directly as 0026 allows.
- **A pull request that cannot be merged is closed when it is opened.**
  `.github/workflows/branches-close.yml`, on `pull_request_target`
  (opened, reopened), comments with the rules and closes a pull request
  whose source name its target does not take. It checks nothing out and
  runs no code of the pull request; it holds the table as data, which a
  test of xtask compares with the Rust table.

## Consequences

- A contributor's branch name is checked, from a fork as from the
  repository: `patch-1` (the name GitHub's web editor proposes), `feat/x`
  or a fork's `main` is refused, and the pull request opened again from a
  branch with an allowed name.
- Anyone with write access can still create and push a branch of any
  name; it cannot be merged into `main`, a `release/` or a `hotfix/`
  branch by a pull request. With the ruleset on `main`, anyone with write
  access other than an administrator can change `main` only by pull
  request (a push cannot carry a required check). Today the maintainer is
  the only one with write access.
- The administrators can go around the check, on `main` and on the
  release branches; GitHub records each time.
- The closing workflow is the repository's only use of
  `pull_request_target`, with a suppression of zizmor's
  `dangerous-triggers` that says why. It acts only when a pull request is
  opened or reopened: one moved to another base afterwards is left open,
  and the check, which runs again then, fails it.
- `cargo xtask release branch` no longer knows `fix/<package>-X.Y.Z`: any
  `fix/` name prints `none`. It prints `coordinated` for a release of
  several packages.
- The job `branch names` builds xtask on every pull request: from
  nothing, 11 seconds with two parallel jobs on the maintainer's machine
  (2026-12-09), plus installing Rust on the runner. Cheap enough not to
  keep a second implementation in shell.
- If the repository moves to an organization or a paid plan, a
  `branch_name_pattern` rule can refuse the names on push as well; the
  check stays, for the pairs.
