# Branches, pull requests and releases

Which branch to work on, how a change reaches `main`, and how a release is
stabilised or a released version fixed. The reasons are in
[decision 0026](decisions/0026-branches-and-contributions.md); what a
release is and how it is made, in [releases](releases.md).

## In short

| Branch | What for | Cut from | Goes into | Who pushes |
|---|---|---|---|---|
| `main` | Everything, first. Releases are normally made from it. | | | The maintainer directly, for now; everyone else by pull request |
| Any other name: `feat/…`, `docs/…`, a fork's branch | A change | `main` | `main`, by pull request, squashed | Its author |
| `release/<package>-X.Y.Z` | Stabilising a release while `main` takes other work | `main` | Fixes come into it by pull request; after the release it is merged back into `main` | The maintainer; others by pull request |
| `hotfix/<package>-X.Y.Z` | An urgent fix of a released version (a PATCH) | The tag of that version | After the release, back into `main`, or the fix goes to `main` apart | The maintainer; others by pull request |
| `fix/<package>-X.Y.Z` | A fix aimed at the release X.Y.Z | `main`, or the `release/` or `hotfix/` branch it is for | That branch, by pull request | Its author |

`<package>` is one of `rust`, `c`, `java`, `python`, `go`, and X.Y.Z the
version that package will have: `release/rust-0.2.0`, `hotfix/c-0.1.1`,
`fix/python-0.1.1`. The tags these lead to are the packages' own
([releases](releases.md#five-packages-five-versions)): `rust-v0.2.0`,
`c-v0.1.1`, `python-v0.1.1`, `bindings/go/v0.1.1`.

Most changes need only the first two rows. Most releases too: a release
is still one commit to `main` ([making a release](releases.md#making-a-release)).
The three named branches are for when `main` holds something that must not
be released yet.

## A change: a branch and a pull request

```sh
git switch main && git pull
git switch -c feat/locate-by-digest
# ... the change, with its tests, its documentation in every language, its changelog lines
git commit -s                              # -s: the sign-off, below
git push -u origin feat/locate-by-digest   # or to your fork
gh pr create --base main                   # or on GitHub's page
```

- **The name** of a topic branch is free. `feat/`, `docs/`, `ci/`,
  `refactor/` say what it is; `fix/` followed by anything but
  `<package>-X.Y.Z` is a topic branch too.
- **One subject per pull request.** What it must contain is the checklist
  of its template: tests, the documentation of every language it touches,
  a line in the changelog of each package it changes, no protocol number
  typed by hand ([CONTRIBUTING](../CONTRIBUTING.md#hard-rules)).
- **The sign-off.** Every commit ends with
  `Signed-off-by: Your Name <your@address>`, the address of the commit's
  author: `git commit -s` writes it. It says you may send the change under
  the project's licence: the [Developer Certificate of
  Origin](https://developercertificate.org)
  ([CONTRIBUTING](../CONTRIBUTING.md#the-sign-off)). The job
  `sign-off (DCO)` of CI checks every commit of the pull request; a
  commit without it is fixed with
  `git rebase --signoff origin/main` and a push with `--force-with-lease`.
- **CI runs on it**, from a fork as from the repository: every workflow
  of [testing](testing.md#continuous-integration), with a read-only token
  and no secret. The first pull request of someone who has never
  contributed waits until the maintainer lets its workflows run.
- **Review.** GitHub asks the [code owners](../.github/CODEOWNERS) of what
  it changes. The maintainer reviews, asks for changes as comments, and
  merges when the checks pass.
- **Merge: squashed.** The pull request becomes one commit on `main`. Its
  first line is the pull request's title (for a pull request of one
  commit, that commit's), as [CONTRIBUTING](../CONTRIBUTING.md#commit-messages)
  describes; its body, the messages of the commits, sign-offs included,
  which the one who merges may shorten to the why. Rebase on `main` when
  asked (`git rebase origin/main`, then `git push --force-with-lease`).
  The branch is deleted after the merge.

## Stabilising a release: a `release/` branch

When a package's next release (say Rust 0.2.0) needs time to settle while
`main` takes changes that must not be in it:

```mermaid
flowchart LR
  m1["main"] --> m2["main: other work"] --> m3["main: merge of release/rust-0.2.0"]
  m1 -->|cut| r1["release/rust-0.2.0: fixes"]
  f1["fix/rust-0.2.0"] -->|pull request| r1
  r1 --> r2["release/rust-0.2.0: version 0.2.0, changelog<br/>tag rust-v0.2.0"]
  r2 -->|merge back| m3
```

1. **Cut it from `main`**, where the package is still at its last
   release (0.1.x):

   ```sh
   git switch main && git pull
   git switch -c release/rust-0.2.0
   git push -u origin release/rust-0.2.0
   ```

2. **Fixes come into it by pull request**, from branches named
   `fix/rust-0.2.0` (or any name), cut from it:
   `gh pr create --base release/rust-0.2.0`. Only fixes: what is new goes
   to `main`.
3. **The release is its last commit**, as on `main`: the version bumped
   to 0.2.0 in [the package's file](releases.md#five-packages-five-versions)
   and the lines of *Unreleased* moved under `## [0.2.0] - <date>` in its
   changelog, nothing else. When CI, Java, Python, Go and Dependencies
   have passed on it, the release workflow makes the tag `rust-v0.2.0` and
   the GitHub release, then publishes to the registry after the
   maintainer's approval ([releases](releases.md#making-a-release)).
   Until that commit, a push to the branch releases nothing.
4. **Merge it back into `main`**, with a merge commit (not squashed), so
   that the released commit is in `main`'s history and the fixes reach
   `main`: a pull request from `release/rust-0.2.0` to `main`, or
   `git merge --no-ff` by the maintainer. If `main` has moved, the
   changelog conflicts: keep both the `## [0.2.0]` section and `main`'s
   *Unreleased*. `main` then has the package at 0.2.0, and the release
   workflow, finding the tag made, does nothing more.
5. **The branch stays**: it cannot be deleted. With the tag, it is the
   record of what was stabilised.

A release branch releases **its package and no other**: a change of
another package's version on it is ignored by the release workflow.

## Fixing a released version: a `hotfix/` branch

When a released version needs a fix now, and `main` holds changes that
must not go out with it. The branch starts from **the tag of the release
it fixes**, so that it holds exactly that release:

```sh
git fetch --tags
git switch -c hotfix/c-0.1.1 c-v0.1.0
git push -u origin hotfix/c-0.1.1
```

Then as for a release branch: the fix, by pull request from a
`fix/c-0.1.1` branch (or committed by the maintainer); the bump to 0.1.1
and its changelog section, last; the release workflow releases `c-v0.1.1`.
X.Y.Z is a PATCH: its last number is above 0.

After the release:

| `main`'s version of the package | What happens to the fix |
|---|---|
| Still in the same MINOR line (0.1.x): `main` has not released 0.2.0 | Merge the branch back into `main`, with a merge commit, as for a release branch. |
| Already past it (0.2.0 released) | Do not merge the branch back. The fix reaches `main` by a pull request of its own, if `main` still has the bug: cherry-pick it (`git cherry-pick -x <commit>`) onto a branch from `main`. |

### A fix of an older MINOR

There is no maintenance branch per line: the tags are enough. To fix 0.1
when 0.2 is out, cut `hotfix/rust-0.1.3` from `rust-v0.1.2`, the last
release of 0.1. The release workflow accepts on a hotfix branch a version
below the package's last release, if it is above the last release of its
own MAJOR.MINOR (0.1.3 above 0.1.2), and does not mark that release as the
repository's latest. The next fix of 0.1 starts from `rust-v0.1.3`.

While the packages are 0.x, only the latest release of each gets fixes
([what is supported](releases.md#what-is-supported)): fixing an older
MINOR is the maintainer's choice, for a security fix for example.

### A fix that two packages need

The Python wheels carry the C library
([which packages a change releases](releases.md#which-packages-a-change-releases)).
A fix of the core that Python users need is two releases, so two branches:
`hotfix/c-0.1.1` from `c-v0.1.0`, released first; then
`hotfix/python-0.1.1` cut from the released commit of `hotfix/c-0.1.1`
(the tag `c-v0.1.1`), so that the wheels carry `kmipkit_c` 0.1.1, and
released with Python's own bump. If the Python release being fixed was
not made from the same commit as the C one, check first that the Python
binding there is the released one
(`git diff python-v0.1.0 c-v0.1.1 -- bindings/python` shows nothing but
what the fix needs). Each branch releases its own package; the Python
release's notes name the C release.

## Aimed at a release: a `fix/` branch

A working branch for a fix that is to be in the release X.Y.Z: cut from
the branch it will go into (`main`, `release/rust-0.2.0` or
`hotfix/c-0.1.1`), merged into it by pull request, deleted after. Its
author may rebase and force-push it. The name tells the reviewer where it
is going; CI checks that the package has not already passed that version.

## What checks the names

`cargo xtask release branch <name>` checks a branch's name against the
versions and changelogs of the tree, and prints what it found:

```sh
cargo xtask release branch "$(git branch --show-current)"
```

| Name | Passes when | Prints |
|---|---|---|
| `release/<package>-X.Y.Z`, `hotfix/<package>-X.Y.Z` | The package is not past X.Y.Z; once at X.Y.Z (the release), its changelog has `## [X.Y.Z]`. A hotfix's Z is above 0. | `release rust 0.2.0` |
| `fix/<package>-X.Y.Z` | The package is not past X.Y.Z. | `fix c 0.1.1` |
| A `release/` or `hotfix/` name of another form | Never: `release/rust`, `release/rust-v0.2.0`, `hotfix/c-0.2.0` (not a PATCH) | |
| Anything else | Always | `topic` |

CI runs it in the job `fmt, clippy, doc, repository rules`: on a push,
for the branch; on a pull request, for the branch it goes into and the
one it comes from (unless from a fork), against the tree the merge would
make. The release workflow runs it before it releases from a `release/` or
`hotfix/` branch.

## What runs where

| Branch | CI, Java, Python, Go, Dependencies, Fuzz, CodeQL, zizmor | Release workflow |
|---|---|---|
| `main` | On every push | Releases every package whose version is new |
| `release/*`, `hotfix/*` | On every push | Releases the branch's package, once at the branch's version |
| A pull request, into any branch | On every push to it (with no secret, from a fork too) | Never |
| Anything else (`fix/*`, topic branches) | Only through their pull request, or by hand (`gh workflow run ci.yml --ref <branch>`) | Never (a dry run by hand: [releases](releases.md#making-a-release)) |

Also on a schedule, on `main`: each workflow weekly, Dependencies and
Fuzz every night, for what changes without a commit (a new compiler, a new
advisory).

## What GitHub enforces

Rules set in the repository's settings, not in a file of it: the
maintainer applies them with GitHub's API.

| What | Rules | Who may go around them |
|---|---|---|
| `main` | **None for now**: the maintainer commits to it directly ([decision 0026](decisions/0026-branches-and-contributions.md)). Planned: changes by pull request with one approval and the code owners' review, the checks below, no force push, no deletion. | |
| `release/**`, `hotfix/**` | Never force-pushed, never deleted. | No one |
| `release/**`, `hotfix/**` | Changed by pull request: one approval, the code owners' review, approval after the last push, conversations resolved, the checks below passed with the branch up to date. | The administrators (the maintainer), who may push directly |
| `fix/**` and topic branches | None | |
| Tags `rust-v*`, `c-v*`, `java-v*`, `python-v*`, `bindings/go/v*` | Never moved, never deleted. | No one |
| The same tags | Not restricted on creation: in a repository of a personal account GitHub does not let GitHub Actions go around a ruleset, so a rule on who creates them would stop the release workflow too. Anyone with write access could create one; the release workflow and the maintainer are the only ones who should. | |

**The checks** a pull request needs (and that the planned rules of `main`
will need): `CI passed`, `Java passed`, `Python passed`, `Go passed` (each
the last job of its workflow, which passes only when every other job of
the workflow did), `cargo-deny` (Dependencies) and `audit the workflows`
(zizmor). They are the workflows a release waits for, and the audit of
the workflows themselves.

**Repository settings**: squash and merge commits allowed, rebase merges
not; branches deleted after their pull request is merged (not the
protected ones); no wiki, the documentation is in the repository; no
discussions, questions are issues; Dependabot alerts and security updates,
and version updates once a week ([`.github/dependabot.yml`](../.github/dependabot.yml));
secret scanning, with push protection; private vulnerability reporting
([SECURITY.md](../SECURITY.md)); actions must be pinned to a commit; the
workflows of a first-time contributor wait for the maintainer's approval;
the token of a workflow is read-only unless the workflow asks for more.
The registries' environments (`crates-io`, `pypi`, `maven-central`)
accept `main`, `release/*` and `hotfix/*`, and each waits for the
maintainer's approval ([registries](releases.md#environments-and-secrets)).
