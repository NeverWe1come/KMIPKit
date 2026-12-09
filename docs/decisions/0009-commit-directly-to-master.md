# 0009. Commit directly to `master`

**Status:** Superseded by [0026](0026-branches-and-contributions.md) · 2026-12-07

## Decision

During the initial build-out, changes are committed directly to `master`
without pull requests. The default branch keeps its name, `master`.

Every commit must build and pass all checks listed in `CONTRIBUTING.md`.

## Consequences

- Fast iteration while the project has a single maintainer.
- This should be revisited when external contributors join; a superseding
  record will then introduce pull requests and review rules.
