# 0035. The documentation: by language, then by level, with a page for each operation

**Status:** Accepted · 2026-12-11. Adds to
[0030](0030-the-documentation-website.md)

## Context

The documentation said a lot, and it was hard to find what one needed. The
guide of a language put the profiles and the probe, which few programs need,
next to connecting and encrypting, which all do. Every operation was named in
a table, but many had no code: about 40 in C, 33 in Python and 34 in Go.

The person who reads most is the programmer. They work in one language and
look for one thing: how to do this operation, here.

## Decision

1. **By language first.** The menu has an introduction for everybody, a guide
   for each language, what is the same in every language, and the rest. The
   other order, by level and then by language, was considered: it makes the
   reader choose the language again in each section.
2. **Each language has the same four groups**: *Introduction*, *Basic*,
   *Operations* and *Advanced*. The profiles, the probe, batches, pools and
   answering a server are in *Advanced*: nobody needs them to start.
   *Advanced* is for what a program can do with the library, not for how
   the library is made (2026-12-11): what is safe, what is stable and the
   internals of each language are a fifth group, *Guarantees and
   internals*, and the pages common to every language about security and
   design are under *Others*, in *Security* and *How it is made*. The
   servers the library has been run against have a part of the menu of
   their own, *Tested KMS servers*, with a page for each.
3. **Each operation has a page in each language**, with a basic and an
   advanced example, its fields and what can go wrong. This is true of what
   the client sends and of what the server sends.
4. **What is the same in five pages is written once.** The text of an
   operation is in `docs/operations.yaml`, its fields come from the sources,
   and `cargo xtask operation-pages` writes both into the pages. Only the
   examples are written by hand, and the tests of each language compile them.
5. **The files stay where they were.** The order is in the menu and in the
   entry pages, so no link from outside breaks.
6. **The others who read** (who evaluates it, who runs a server, who
   contributes) have their entry at the top of the documentation's index.

## Consequences

- There are 69 pages for each language, 345 in all. A new operation is not
  finished until it has its five pages: CI fails without them.
- A change in the text of an operation is made in one place.
- The examples are compiled, not run. The calls they show are the ones the
  verifications run against real servers, but a page can still describe a
  result wrongly, and only a reader will see it.
