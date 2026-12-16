---
name: release-review
description: Before a release of KMIPKit is published, a second review of the code by another model (Antigravity, gemini-4-neon-xhigh), read-only, of the diff since the package's previous tag. Use when a release is being prepared, or when asked for /release-review.
---

# Review before a release

Publishing cannot be undone, so before it the code goes to a model other
than the one that wrote it. This prepares and runs that review, and checks
what it finds before anything is fixed.

## Arguments

The packages being released, as their tag prefixes: `rust`, `c`, `java`,
`csharp`, `cpp`, `python`, `bindings/go`, `probe`, and those
of crypto-agility, `<language>-agility` (docs/releases.md). None given: every
package with lines under *Unreleased* in its `CHANGELOG.md`.

## Steps

1. **The range.** For each package, its previous tag:
   `git tag --list '<prefix>-v*' --sort=-v:refname | head -1` (for Go,
   `bindings/go/v*`, and `bindings/go-agility/v*`). The review covers `<tag>..HEAD`. Several packages:
   the oldest of their tags, so the whole change is seen once. A package
   with no tag yet (C#, C++ and crypto-agility until their first release) is reviewed whole:
   `git diff "$(git hash-object -t tree /dev/null)" HEAD -- bindings/<package>`.

2. **The model is still there.** `agy models` must
   list `gemini-4-neon-xhigh`. If it does not, stop and ask which model to
   use: do not pick another one silently.

3. **The prompt**, written to `~/.cache/kmipkit-plans/review-prompt.md`:
   - what KMIPKit is (a KMIP client in Rust with a C ABI and Java, C#,
     C++, Python and Go bindings) and that KMIP 2.0, 2.1 and 3.0 are what it speaks;
   - the range, and `git diff --stat <range>` so it knows the size;
   - what to look for: correctness bugs, memory and thread safety at the C
     ABI and in the bindings, secrets that could leak (keys, passwords in
     errors or logs), departures from the KMIP specification (the specs are
     in `../KMIP-Docs`), and anything one language does that the others do
     not;
   - that it must not change any file, and must give for each finding the
     file, the line and a concrete way it fails.

4. **The run**, read-only, from the root of the repository:

   ```bash
   git diff <range> -- crates bindings > target/review.diff
   agy --model gemini-4-neon-xhigh --mode plan --sandbox --print-timeout 0 \
       -p="$(cat ~/.cache/kmipkit-plans/review-prompt.md)" > ~/.cache/kmipkit-plans/review.md
   ```

   The prompt is attached to `-p` (`-p=...`): `agy` takes the next word as
   the prompt otherwise. Without a terminal it cannot ask leave to run a
   command, so it cannot run `git diff` itself: the diff is written to
   `target/review.diff` first and the prompt says to read it and run
   nothing. If the account's quota is used up, `agy2` is the second
   account, with the same model; if both are, say so and wait for Víctor.

   It can take a long time: run it in the background and wait for it.
   Afterwards `git status` must show nothing it changed.

5. **Verify every finding** against the code before believing it: many are
   wrong. Keep the ones that hold, with the evidence, and say which were
   discarded and why.

6. **Report** to Víctor, in Spanish: what was reviewed (range, size), the
   findings that hold, most severe first, and a proposal for each. Fix
   nothing before he says so; the release waits for him.
