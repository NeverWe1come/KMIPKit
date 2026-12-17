# Changelog: `kmipkit-agility-ffi`

All notable changes to the C library of crypto-agility, `kmipkit_agility_c`
(`crates/kmipkit-agility-ffi`), are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the library adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- The example `policy_rollout.c`: a stricter policy tried in warn mode, then
  enforced, then replaced while the program runs. The example
  `policy_signed.c`: a store that takes only signed policies, and no older
  version. The examples `policy_async.c` (one guard for an asynchronous
  pool), `policy_tag.c` (which policies a key was made under),
  `policy_from_kmip.c` (a policy kept on the KMS, and replaced),
  `policy_targeting.c` (which policies each program is given) and
  `policy_deprecate.c` (a policy deprecated, and restored).
- The version of the binary interface, as the core's: `KMIP_AGILITY_ABI_VERSION`
  in the header, 1, and `kmip_agility_abi_version()` in the library. A released
  shared library is named for it, `libkmipkit_agility_c.so.1` (macOS:
  `libkmipkit_agility_c.1.dylib`), with a link without the number.
- Archives of each release for Linux (x86-64, arm64), macOS (arm64, x86-64)
  and Windows (x86-64), with the header, the shared and the static library and
  `kmipkit_agility.pc`, which asks for `kmipkit` of the version it was
  released with or a newer one; `make dist` makes the same tree. The feature
  `vendored-openssl` builds OpenSSL into the library, as that of
  `kmipkit-ffi`.
- Migration, re-encryption and two signatures (decision 0040), with the
  program's client: `kmip_agility_migrate`, `kmip_agility_reencrypt`,
  `kmip_agility_sign_dual` and `kmip_agility_verify_dual`, with the
  structures `kmip_agility_encrypted`, `kmip_agility_sign_with` and
  `kmip_agility_signature`, and `KMIP_AGILITY_OPTION_*` for what is not done
  by default. New statuses, 131 to 134: `KMIP_AGILITY_STATUS_UNFINISHED`,
  whose keys `kmip_agility_error_named`, `_replaced` and `_waiting` give,
  `_PLAINTEXT_NEEDED`, `_WRONG_DATA` and `_NOT_VERIFIED`, with
  `kmip_agility_error_check` and `_check_why`. New problems:
  `KMIP_AGILITY_PROBLEM_NOT_AS_RECIPE`, `_NOT_LINKED` and `_OTHER_NAMES`. The
  data, its signature and what was encrypted are required: null is an error,
  and empty is not. The example `policy_migrate.c`.
- Keys by name, rotation and the inventory (decision 0039), with the
  program's client: `kmip_agility_key`, `kmip_agility_rotate`,
  `kmip_agility_rotate_if_due` and `kmip_agility_inventory`, written in the
  header over `kmip_agility_run`. A rotation gives a `kmip_agility_step` with
  the identifiers of the new key, its problems (`KMIP_AGILITY_PROBLEM_*`)
  and the whole answer as JSON; the inventory is JSON. New statuses, 125 to
  130: `KMIP_AGILITY_STATUS_NOT_FOUND`, `_SEVERAL`, `_NOT_AS_RECIPE`,
  `_NOT_KNOWN`, `_EXPIRED` and `_SENDING`. `kmip_agility_guard_start`,
  `kmip_agility_steps_next` and `kmip_agility_steps_answer` run the procedure
  a request at a time, or several in one message, for a binding or an
  asynchronous client. The example `policy_rotate.c`.
- Whether a KMS can make the keys of a policy's recipes, before it is
  published (decision 0038): `kmip_agility_policy_check` checks the server of a
  `kmip_client` with one *Query*, and `kmip_agility_policy_report` is for who
  sends it itself; `kmip_agility_central_check` asks the programs
  that listen about the KMSs they registered with
  `kmip_agility_store_check_with`, and `kmip_agility_check_with_server` asks
  a server that runs, through its state folder. The answers are JSON, its
  format in the header. The example `policy_check.c`.
- `kmip_agility_policy_clone`: a copy of a policy, to keep one that is lent
  (`kmip_agility_stored_policy`) longer than its list. Like every function,
  it lets no panic through.
- `kmip_agility_guard_policies`: the policies in force taken at once, in a
  `kmip_agility_stored` (no fingerprint), where `_policy_count` and
  `_policy` may see them change between two calls.
- `kmip_agility_profile_load_file` and `kmip_agility_profile_load_text`: a
  server profile loaded into this library, which does not see those loaded
  into the core's.
- `KMIP_AGILITY_FINDING_NOT_MARKED` (5): an object sent unmarked because the
  program wrote the attribute the mark goes in. 0 is a kind of a later
  library.
- The logs, turned on by `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE`.
- Once `kmip_agility_guard_on_finding` or `kmip_agility_store_on_change`
  returns, or the guard or store is freed, the old listener is called no
  more, on any thread (the connection to a central server included): its
  `user` may be freed.
- The central server (`kmip_agility_central_*`): started from
  `kmip_agility_central_options`, its address, a refresh that pushes, its
  status as the JSON of `status.json`; and the commands
  `kmip_agility_validate`, `kmip_agility_deprecate` and
  `kmip_agility_restore`. The example `central.c`.
- The store (`kmip_agility_store_*`): policies from a folder, a KMIP
  server (`kmip_agility_source_kmip`) or a central server
  (`kmip_agility_source_central`), each on a connection of the store's own
  (`kmip_agility_connection`); its options, guards, refreshes, changes and
  the policies it holds. The example `store.c`.
- The library and its header `kmipkit_agility.h`, next to the core's
  `kmipkit_c`: policies (`kmip_agility_policy_*`), signing and trusted
  keys, the guard (`kmip_agility_guard_*`) with its findings and its mark,
  the request hook `kmip_agility_hook`, keys by recipe
  (`kmip_agility_create_key`, `kmip_agility_guard_key_request`), and
  `kmip_agility_guard_decide` for a binding's own hook. The example
  `policy.c`; the guide `docs/c/agility.md`.

### Fixed

- `kmip_agility_run` refuses a step with a field or an item its header does not
  know in every operation: in *Locate*, *Get Attributes*, *Activate*, *Re-key*,
  *Re-key Key Pair* and the three of one attribute it was left out, and the
  request of a later library would have asked for something else.
- The fixes of `kmipkit-agility` for stores, the central server, rotations,
  migrations, signatures and re-encryption, from an independent review
  ([its changelog](https://github.com/garaguv/KMIPKit/blob/main/crates/kmipkit-agility/CHANGELOG.md)).
  A rotation may now say that the new key is not what the recipe says, and is
  refused if the server does not say the public key of a pair.
- A guard that refuses because its policies cannot be had
  (`when_unavailable`) went on sending once another version was put in force
  in its store. It refuses until the store can read them all again.
- What a policy says of a key is read whole: a rule on one key of a pair
  does not take the name of the other; a rotation and a migration look at
  the public key too, and a rotation says if an old key kept its name; the
  name of how it is signed is known from the hash and the padding; and what
  the server does not say of a key matters only to the rules that may be
  about it.
- A policy with a rule without a name, or with a `fill` of nothing or of what
  the server sets, is refused, and so is `clients.yaml` with a policy twice in
  a line. A signed text is not looked at if it is over the limit of size.
- The central server publishes nothing if it cannot start, and refuses whole a
  batch that asks to be undone (*Feature Not Supported*).
- A version of a policy refused for another policy of the set (both have a
  recipe of one name, or a rule of one refuses a recipe of the other) is
  tried again when the set changes. It stayed out until a restart, or a
  newer version, even once the other policy had changed, and so a recipe
  could not move to a policy read before the one that had it.
- A verdict the library does not know is a refusal, in
  `kmip_agility_guard_decide` and in the hook `kmip_agility_hook`, which
  sends a message only on `KMIP_AGILITY_VERDICT_SEND` or `_FILL`.
- `kmip_agility_connection` requires `certificate_file` and `key_file`
  (mutual TLS).
- `kmip_agility_guard_decide` and `kmip_agility_guard_key_request` empty
  `out` first, so that a reused structure is never freed twice; the
  `_free` functions read `size` before they borrow the structure.
- `kmip_agility_decision_free` wipes the message to send, which may hold a
  key.
- `kmip_agility_guard_decide` reads a message larger than 16 MiB.
- Every function catches a panic and makes the caller's stack ready on
  Windows (JDK-8394484), as the core's do.
- A listener that calls its own guard or store no longer waits forever:
  a request or a refresh of its own works, and changing its own listener
  fails with `KMIP_STATUS_INVALID_ARGUMENT`.
- `kmip_agility_create_key` returns `KMIP_STATUS_INTERNAL`, not OK with a
  null identifier, when it cannot copy the identifiers.
- The header refuses a request of a later library whose fields have a type it
  does not know, which it sent without them, and sends no *Maximum Items* if
  `maximum_items` is 0.
- `kmip_agility_step.next` says its own size, not that of the caller's step,
  which may be larger; an empty `kmip_bytes` points to something real; and
  `check_whys` was undefined behaviour for Rust.
- An identifier of the server with a zero byte, which C text cannot hold, is
  `KMIP_STATUS_INVALID_RESPONSE`. It was given with U+FFFD, as another one.
- `timeout_ms` of `kmip_agility_connection` bounds the whole request, as the
  header says: it was each read and write, and the request 120 seconds.
- `kmip_agility_policy_report` returns `KMIP_STATUS_INVALID_RESPONSE`, as the
  header says, for what is not TTLV or not a *Response Payload*.
- `kmip_agility_steps_next` drops the answers given also when `out` has no
  size. Given again, as the header says, they were one too many.
- No listener can change a listener, its own or another's
  (`KMIP_STATUS_INVALID_ARGUMENT`): two that changed each other's waited for
  ever. The header says that two must not free each other's guard or store.
- `kmip_agility_policy_check` with a null `policy` or `json` sets
  `agility_error`.
- `kmip_agility_connection.profile_version` without `profile_product` is
  `KMIP_STATUS_INVALID_ARGUMENT`. It was ignored.
- A zero byte in a text of a server, as an identifier, is U+FFFD in C. It was
  left out, so that the identifier could be that of another object.
- `kmip_agility_create_key` returns `KMIP_STATUS_INTERNAL` for a kind of
  request this header does not know. It took it for a key pair.
