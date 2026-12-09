# 0025. Publishing to the registries: after the release, with an approval, the files of the release

**Status:** Accepted · 2026-12-09. Supersedes the point "No registry yet"
of [0021](0021-versions-and-releases.md).

## Context

[0021](0021-versions-and-releases.md) made the release workflow tag each
package and make its GitHub release, and left the registries out: the
accounts did not exist, and the workflow had only a marked place for each.

A user of Rust, Python or Java looks for a library in the registry of the
language, not in the releases of a repository; until a package is there,
it is built from a clone. Publishing to a registry is also the step that
cannot be undone: a version on crates.io, PyPI or Maven Central stays
there, and nothing can replace its files.

The project has one maintainer, and every release goes through the same
workflow, started by a commit to `master` or by hand.

## Decision

- **Each package goes to the registry of its language, and only there.**
  The crate `kmipkit` to crates.io; the Python package `kmipkit` (its sdist
  and its wheels) to PyPI; the jar `io.github.kmipkit:kmipkit` to Maven
  Central, through the Central Portal. The Go module has no registry:
  proxy.golang.org reads it from its tag, and the workflow asks the proxy
  for each new version so that pkg.go.dev knows of it. The C library is
  published only as its GitHub release.
- **After the GitHub release of that package, and only then.** The job
  that makes the releases says which packages have theirs; a registry job
  runs for its package only if it is among them. A dry run publishes
  nothing. A failed release keeps its package out of every registry.
- **One job per registry, each on its own.** A registry that fails, or is
  not approved, stops none of the others. A job that finds its version in
  its registry does nothing, so a run started again cannot publish twice.
  A job that failed is started again from the same run, which still has
  the files.
- **The files of the release, not others.** PyPI gets the files of the
  release as they are. cargo cannot upload a `.crate` made elsewhere and
  Maven rebuilds what it deploys; both builds are reproducible, so the
  job builds again from the tagged commit and checks the result against
  the release's files before it publishes (the crate: the same archive,
  or at least the same files in it; the jars: byte for byte), and says
  the SHA-256 of what it published in its summary.
- **Each registry job runs in a GitHub environment that needs the
  maintainer's approval** and accepts only `master` (`crates-io`, `pypi`,
  `maven-central`). Its secrets are given only to that job, after the
  approval. The maintainer sets them in GitHub's interface, never in a
  file, a commit or a message.
- **Trusted publishing wherever the registry offers it.** PyPI: always, by
  a pending publisher registered before the first release; no token
  exists. crates.io: trusted publishing needs the crate to exist, so the
  first publish uses a token, the secret `CARGO_REGISTRY_TOKEN` of the
  environment; the job uses the token while the secret is set and trusted
  publishing when it is not, and says which. After the first release the
  maintainer configures trusted publishing on crates.io for this
  repository, `release.yml` and `crates-io`, and deletes the secret and
  the token. This keeps one switch, the presence of the secret, rather
  than a second setting that could disagree with it. Maven Central has no
  trusted publishing: a Central Portal user token and the project's GPG
  key are secrets of `maven-central`.
- **Maven Central with the Central Portal's own plugin**
  (`central-publishing-maven-plugin`), in a profile `release` of the pom,
  with `maven-gpg-plugin`'s Bouncy Castle signer (the key and passphrase
  from the environment, no `gpg` on the runner). It uploads, waits until
  Central has validated the bundle, and lets Central publish it
  (`autoPublish`). The old OSSRH service is not used.
- **The Maven group id is `io.github.kmipkit` for now.** It is the
  namespace a GitHub organisation, `KMIPKit`, proves without a domain;
  the Java package has the same name. When the project has a domain, both
  move to it in a MAJOR release of the Java binding, announced in its
  changelog, and a relocation pom is published under the old coordinates.

## Consequences

- A release reaches the registries within the run that makes it, after
  one approval per registry; the maintainer can still stop it there.
- What each registry serves can be traced to a release, a commit and a
  run: the summary of the job, the release's `SHA256SUMS` and attestations,
  PyPI's attestations, Maven's signatures.
- Before the first release, the maintainer sets up each registry once
  ([releases](../releases.md#registries)): the crates.io token, PyPI's
  pending publisher, the GitHub organisation `KMIPKit` and the Central
  namespace, the Central token and the GPG key, and the environments
  `pypi` and `maven-central`.
- The jars on Maven Central are signed with a key of the project (RSA
  4096, valid until 2031-12-08), whose public half is in the repository
  and whose fingerprint the documentation gives; it signs nothing else.
- A re-run after a fix of the workflow itself is not possible from the
  same run (a re-run uses the workflow of its commit); the fix and a new
  version go together, or the package is published by hand.
- Moving the Maven coordinates later costs Java users a change of their
  build and their imports, once.
