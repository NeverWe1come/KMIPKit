# 0030. The documentation website: mdBook, from the Markdown of the repository

**Status:** Accepted · 2026-12-10

## Context

The documentation is some 190 Markdown files: `docs/` (the guides of five
languages, the pages common to all, the decisions, the pages for
evaluators), the READMEs of each package, of its examples and of the
verifications, `CONTRIBUTING.md` and the changelogs. GitHub renders them,
and the repository checks what they say (their examples are compiled,
their outputs are run). What GitHub does not give is a way to read them as
a whole: no search across them, no sidebar, nothing between `docs/README.md`
and the file a reader is in. An external audit (DX-03) asked for a site,
and the owner approved it after the first release.

What the files are, which decides the tool:

- **Their links leave `docs/`.** About 2 800 relative links in `docs/`
  alone; hundreds go to
  READMEs and changelogs elsewhere in the repository, and to source files,
  workflows and directories (`../../deny.toml`,
  `../.github/workflows/ci.yml`). Many link to a `README.md`, and to an
  anchor of a heading.
- **They are written for GitHub:** CommonMark with GitHub's tables, lists
  nested by two spaces, a list straight after a paragraph, code blocks
  inside list items, six ```` ```mermaid ```` diagrams.
- **They stay the only source.** GitHub must go on rendering them as it
  does; no page may exist for the site only, and a link must mean the same
  on both.

The candidates:

- **MkDocs with Material.** The best looking, with good search and
  diagrams built in. But its Markdown is Python-Markdown, which is not
  CommonMark: a list nested by two spaces is flattened, a list after a
  paragraph without a blank line is text. Some dozens of lists of these
  files would render differently from GitHub, or the files would have to
  be written for it. MkDocs itself has had no release since 1.6.1 (2024);
  Material is in maintenance. Material loads Mermaid from unpkg.com at
  run time at a floating version (`mermaid@11`). Its anchors are not
  GitHub's unless configured (`-` before a duplicate's number is `_`).
  About thirty Python packages to pin with their SHA-256.
- **mdBook.** Maintained by the Rust project, one program installed with
  `cargo install --locked`. Its Markdown is pulldown-cmark, CommonMark with
  GitHub's extensions, so the files render as on GitHub; its anchors are
  GitHub's (lower case, punctuation dropped, `-1` for a duplicate). Search
  is built in, and loaded only when used. It needs every page in a
  `SUMMARY.md`; it does not check links; it names a README's page
  `index.html` but leaves links to `README.html`; diagrams need a
  preprocessor or a script.
- **Zensical**, Material's successor, is at 0.1 and uses Python-Markdown too.

## Decision

- **mdBook 0.5.4**, because it renders these files as GitHub does, and is
  one tool of the language the project is written in.
- **The site is the repository.** `cargo xtask site` copies every Markdown
  file of the repository (not the templates of `.github/`) to
  `target/site/src` at the same path, so the root of the site is the root
  of the repository (`README.md` is the home page) and every relative link
  resolves as on GitHub. Nothing is rewritten in the Markdown.
- **The sidebar is [`docs/website/SUMMARY.md`](../website/SUMMARY.md)**,
  written by hand, its links relative to itself as on GitHub; the xtask
  makes them relative to the root for mdBook. A Markdown file missing
  from it fails the build, so no page is left out of the site.
- **Links are checked on the built pages**, by the xtask, the same way for
  every link: one to a page and its anchor must exist; one to a `README` or
  a directory is pointed at its `index.html`; one to a file of the
  repository that is not a page goes to that file on GitHub, on `main`;
  any other fails. mdBook's anchors being GitHub's, the check stands for
  the links on GitHub too. No link checker is added: none checks what
  this one checks without a tree of dependencies (`mdbook-linkcheck2`
  brings an HTTP client and an asynchronous runtime).
- **Mermaid is pinned by version and SHA-256** in the xtask (11.17.2,
  `dist/mermaid.min.js` of the npm package, from jsDelivr), downloaded once
  into `target/site-cache`, served with the site, and drawn by a short script
  in `docs/website/`. Not `mdbook-mermaid`: it bundles an older
  Mermaid (11.6.0) and would be a second program to install.
- **Published by GitHub Actions to GitHub Pages**, from `main` only:
  [`docs.yml`](../../.github/workflows/docs.yml) builds and checks on every
  change, and on `main` a second job, the only one with `pages: write` and
  `id-token: write`, publishes the build in the environment
  `github-pages`. Every action by commit.
- **The API references stay where each language keeps them**: docs.rs,
  pkg.go.dev, the Javadoc jar on Maven Central; the site links them. C and
  Python have none apart from their guides, which are on the site.

## Consequences

- One command builds and checks the site, locally as in CI. It needs
  mdBook at the exact version, and `curl` once for Mermaid.
- A new Markdown file needs a line in `SUMMARY.md`; a broken link or
  anchor anywhere in the repository's Markdown fails `docs.yml`, where
  before nothing checked links.
- mdBook and Mermaid are raised by hand (Dependabot sees neither); the
  actions by Dependabot.
- The site has mdBook's look, plainer than Material's.
- `id-token: write` is given to one more job, the publishing one, which
  runs only on `main` ([security](../evaluating/security.md#what-ci-checks)).
- If mdBook stops serving, what is specific to it is `book.toml`, the
  format of `SUMMARY.md` and a short script: the pages are plain
  Markdown and the link check is the project's own.
