# Changelog: `kmipkit-agility`

All notable changes to the crate `kmipkit-agility` (`crates/kmipkit-agility`)
are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) by
compatibility. While the version is 0.x, a MINOR version may break.

A change to the crate adds a line under **Unreleased** in the same commit.

## [Unreleased]

### Added

- Sample policies from the first to a company's baseline, in
  `docs/agility/samples`, each tested against what its comments say
  (`tests/samples.rs`). The example `policy_signed` also shows an older
  signed version refused.
- Migration, re-encryption and two signatures (decision 0040).
  `Guard::migrate` replaces a key that is not what its recipe says any more,
  with another algorithm, length or usage mask: a new key, named with
  `MIGRATING_SUFFIX`, linked to the old one, activated and read again before
  it gets the name; calling it again goes on with it. It gives a `Rotated`,
  with the new kinds `NotAsRecipe`, `NotLinked` and `OtherNames`, and never
  destroys, revokes or deactivates a key. It reads who has the name after
  each request that moves it, and gives it back to the old key if the new one
  did not get it. `Guard::reencrypt` (`Encrypted`,
  `ReencryptOptions`) encrypts data of an old key under the one in use, in
  the server or, only if the program allows it, through the program, and
  gives nothing it did not check: also that the IV of GCM, CCM and CTR came,
  and that the tag depends on the additional data. `Guard::sign_dual` and
  `Guard::verify_dual` (`SignWith`, `KeySignature`, `VerifyOptions`,
  `SignatureCheck`) work with two signatures of two algorithms; a pair with
  either key *Compromised* never counts. The rules are applied to how it was
  signed with the real key and with what the parameters mean (the hash of
  *SHA-1 with RSA Encryption*); what a rule looks at and nobody says is
  `Unknown`, but for the hash of Ed25519, Ed448, ML-DSA and SLH-DSA, which have
  none apart. `sign_dual` and `reencrypt` ask the same before they use the key.
  New `KeyError`s: `Unfinished`, with
  the identifiers of the keys (`Unfinished`), `PlaintextNeeded`, `WrongData`
  and `NotVerified`, with the check of each signature.
  With the feature `tokio`, each has its `_async`; for another language's
  client, `Asked` has the four, `Next::SendTogether` and
  `SendAnswer::Together` two requests of one message, and `Step` the
  `fields` and `ephemeral`. Example `policy_migrate`.
- Whether a KMS can make the keys of a policy's recipes, before it is
  published (decision 0038): *yes*, *no* or *unknown*, and why, from its
  *Query* and from what the verification measured on its product; nothing
  is made on it, and the policy is not applied. `Policy::check`
  (`KmsReport`, `RecipeCheck`, `Capability`, `MeasuredOn`) checks one, and
  `Policy::check_answer` from the answer to a *Query* of
  `Policy::CHECK_ASKS`, for an asynchronous client;
  `CentralServer::check` (`CheckAnswer`, `CheckOutcome`, `KmsCheck`) asks
  the programs that listen about the KMSs they registered with
  `Store::check_with`; and `kmipkit-agility-server check`, or
  `check_with_server`, asks a server that runs, through its state folder.
  `KmsReport::to_json` and `CheckAnswer::to_json` give what the C library
  gives. Example `policy_check`.
- `Guard::steps` (`Asked`, `Steps`, `Step`, `SendAnswer`, `Next`, `Done`,
  `StepsError`): a key by name, a rotation or an inventory a request at a
  time, for the client of another language. It is how the C library does
  them; a program in Rust calls `Guard::rotate` and the others.
- Keys by name, rotation and an inventory (decision 0039). `Guard::key`
  gives the one *Active* key with a name. `Guard::rotate` (`RotateOptions`,
  `Rotated`) gives it new material with *Re-key* or *Re-key Key Pair*, if it
  is what the recipe says and its dates let the new key protect data, leaves
  the new key *Active* with the mark of the policies in force, and never
  destroys or revokes the old one; what is not as it should be then is in its
  answer (`RotationProblem`, `RotationProblemKind`). These fail with a
  `KeyError`, which says whether there is no such key, there are several or
  it is not the recipe's, and becomes a `kmipkit::Error` with `?`.
  `Guard::rotate_if_due` does it when the key is older than the
  `rotate_every` of its recipe (`90 days`, `12 hours`; new in the format,
  `Recipe::rotate_every`). `Guard::inventory` (`InventoryOptions`,
  `Inventory`, `InventoryKey`, `MadeUnder`, `RulesToday`, `MarkedPolicy`)
  only reads: under which policies each key was made, whether the rules would
  allow it today and whether it is due. With the feature `tokio`, each has
  its `_async`. Example `policy_rotate`.
- A `require` rule on an attribute does not refuse a *Re-key* or a *Re-key
  Key Pair*, which copy the attributes of the key, unless the rule names that
  operation.
- `Guard::key_request` and `KeyRequest`: the request `create_key` sends,
  with the mark, to send it another way (a batch, a pool, another
  language's library).
- The mark of the policies: the guard writes in each object made under its
  policies which ones they were (name, version, serial) and, for a key
  made by recipe, which recipe, in *Application Specific Information*
  with the namespace `kmipkit-agility` (`Guard::set_tag`, `PolicyTag`,
  `TAG_NAMESPACE`, `TAG_VENDOR`): in Enforce mode in each request that
  makes an object, and in every key `create_key` makes; never over the
  program's, never in a *Locate*, and unseen by the rules.
  `Policy::version`: the first 16 digits of the SHA-256 of its text, the
  digits the central server names its versions with. Example `policy_tag`.
- The crate: policies kept outside the program, in a YAML format of its
  own (`docs/agility/policy-format.md`, `format: 1`), read strictly and
  checked whole, with **recipes** (how each kind of key is made: `Policy`,
  `Recipe`, `Makes`) and **rules** on any field of any operation, by the
  names of the specification (`allow`, `deny`, `warn`, `require`, `fill`;
  scoped by `operations`, `object_types`, `names` and `when`). Rules look
  at the request only, and fill fields in only in requests that make an
  object. A recipe its own rules refuse, as the request that makes it,
  makes the policy invalid.
- `Guard`: a policy applied to every request of a client through its
  request hook, in `Mode::Enforce`, `Mode::Warn` or `Mode::Off` (the
  default); what it
  does is logged (`LOG_TARGET`) and given to `Guard::on_finding` as a
  `Finding`. `Guard::set_policy` and `Guard::set_mode` change them while the
  program runs.
- A program applies a set of policies, every one at once (decision 0037):
  a request must pass the rules of all, the recipes are those of all (two
  with one name, or one another policy refuses, do not go together), and
  each refusal and `Finding` names the policy of its rule.
  `Store::guard(mode)` takes no name; `Guard::policies` and
  `Store::policies` (`StoredPolicy`) say what is held. The key
  `deprecated: true` (`Policy::deprecated`) takes a policy out of the set
  (`ChangeKind::Deprecated`); a policy a central server no longer gives
  is withdrawn (`ChangeKind::Withdrawn`), or, with signatures, kept
  (`ChangeKind::Kept`); a file removed from a folder, or the folder
  emptied, takes nothing away.
  `StoreBuilder::remember_serials(path)` keeps the highest serial taken
  of each signed policy in a file, so that a restart takes no older
  version.
  `Source::kmip(connect, names)` names the policies to read on a KMS;
  `Source::central` reads every policy the server gives, and listens once
  the first guard has read them.
- `Store`: policies read from a `Source` (`Source::folder`: every
  `*.yaml` and `*.yml` file of a folder, each the policy its `name:` says,
  whatever the file is called; or
  `Source::kmip`: an *Opaque Object* found by name on a KMIP server), kept
  up to date by fingerprint on a thread of its own (`StoreBuilder::every`)
  or by `Store::refresh`, each new version checked whole before it is put
  in force in the guards it gives (`Store::guard`); a local floor no policy
  can lower (`StoreBuilder::floor`, `Policy::under`); what to do when a
  policy cannot be had (`WhenUnavailable`, `FindingKind::Unavailable`); and
  what it did, logged and given to `Store::on_change` as a `Change` (a
  listener that panics is logged, and the store goes on).
- The central server of policies (`CentralServer`, and the program
  `kmipkit-agility-server`): it reads the policies from a folder of its
  own, checks each new version, gives them over KMIP (*Locate*, *Get
  Attributes*, *Get*) and pushes them (*Put*) to the stores that hand it
  their turn (*Set Endpoint Role*), keeping who each program is and what it
  answered (`ClientReport`, `Delivery`, `Answer`). `Source::central`: a
  store that reads from it and listens, opening a lost connection again
  after a wait that grows (`StoreBuilder::reconnect_between`). A
  `Source::kmip` whose connection the server closed while idle opens it
  again at once. The server gives each program only what its line of
  `clients.yaml` names, by the Common Name of its certificate (decision
  0037; `CentralBuilder::clients`, `CLIENTS_FILE`,
  `ClientReport::policies`, docs/agility/clients-format.md): the first
  line that matches decides; a program with no line is refused
  (*Permission Denied*); a policy given later is sent (*Put*), one no
  longer given is told (*Notify*), and the store reads its set again,
  as it does each time its listening connection comes back. The
  assignments are required and checked against the folder: invalid ones
  keep the server from starting, or, later, are logged while the last
  valid ones stay, and a policy file removed while assigned stays
  published. The server makes each TLS handshake on a thread of its own,
  within a deadline all told (`CentralBuilder::handshake_timeout`, 5 s),
  at most `CentralBuilder::handshakes` (64) at once and
  `handshakes_per_address` (8) from one address, keeps at most
  `CentralBuilder::max_connections` open, answers batches with the *ID
  Placeholder* and stops them at a failure, and still gives the versions
  replaced lately to *Get*.
  It writes nothing but its state folder (`CentralBuilder::state`,
  `.state` in the folder of the policies by default), where it keeps each version
  published (`history/`), a line for each (`journal.jsonl`), and what it
  knows now (`status.json`, `CentralServer::status`, `Status`); it
  publishes no version whose serial is below the one published last
  (with signatures, nor the same), across restarts. `validate`,
  `deprecate` and `restore`, and the program's commands of the same
  names and `status`, do by hand what an administrator does. A store
  with signatures that keeps a policy no longer given answers the
  *Notify* with why (`Answer::Kept`); asking a guard for a recipe of a
  deprecated policy says it is deprecated.
- Signed policies, optional: `StoreBuilder::signed_by` with a `TrustedKey`
  (any key OpenSSL verifies with), `Policy::from_signed_yaml`, and
  `SigningKey::sign` (or `sign_with`, naming the digest) for whoever signs.
  A key that signs a digest names it in the signature line (`sha256:`),
  SHA-256 when the line names none. The signature is the policy's last
  line (`SIGNATURE_PREFIX`), over the bytes before it; the `openssl`
  command line makes the same signatures. A signed policy is replaced only
  by one with a higher `serial` (`Policy::serial`), a new optional key of
  the format.
- `Guard::create_key`, and `Guard::create_key_async` with the feature
  `tokio`: a key, or a key pair, made as a recipe says; the public key of a
  pair is named with `PUBLIC_SUFFIX` after the name given.

### Fixed

- **Security**: a signed policy whose line names a weak digest (MD5, SHA-1...)
  is refused, and `SigningKey::sign_with` does not make one: SHA-2 and SHA-3
  of 256 bits or more, and SM3.
- A rule with `object_types` applies to *Re-key* (`Symmetric Key`), *Certify*
  and *Re-certify* (`Certificate`), whose requests do not say what they make:
  a key a *Create* could not have, a *Re-key* could. `require` on an attribute
  does not refuse a *Re-certify* unless the rule names it, as for *Re-key*.
- A store of a central server whose connection is lost and cannot be opened
  again says that its policies are unavailable, and follows
  `when_unavailable`: without `every` it never did.
- A file added to the folder of a store whose policy cannot be known is
  reported (`ChangeKind::Invalid`, with no policy): it was passed over.
- A store with `signed_by` and without `remember_serials` says so in the log.
- The floor of a store counts where no other policy is in force: two
  signatures and an inventory took its keys as judged by none.
- Two signatures with a key whose *Cryptographic Length* the server does not
  say, as of ML-DSA, are made and verified.
- The central server: a *Set Endpoint Role* whose answer is too large is not
  done, a response is measured whole against the server's own limit, and the
  subject of a certificate cannot add a line to the log.
- The message of a store whose policies cannot be read says that the guards
  that enforce refuse every request, not that every request is refused.
- What a rule says of a value that may be a secret, as a *Password*, is
  `(hidden)`, and the central server erases the messages it receives.
- The central server gives no response larger than the client says (*Maximum
  Response Size*) nor than the messages it takes (*Response Too Large*), and
  finds no policy for a *Locate* of archived or system objects.
- A name of a policy has at most 1024 bytes; a recipe whose two keys of a pair
  would have another algorithm or length is refused; a rule on *Name Value*
  waits for the name, as one on *Name*.
- `Guard::inventory` is not complete if the server says a number of keys below
  zero.
- The sample `post-quantum.yaml` refuses a key pair without an algorithm.
- `Guard::rotate` refuses a pair whose public key the server does not say,
  neither activates nor marks a new key that is not what the recipe says
  (`RotationProblemKind::NotAsRecipe`), and reads its state once activated.
- `Guard::migrate` goes on with a key it made before only if the rules still
  let the name have it, nothing replaced it and the two keys of each pair lead
  to each other; makes no key if the recipe changed meanwhile or the server
  says it found keys it does not give; and writes the links of KMIP 3.0 as
  references.
- `Guard::verify_dual` asks that the private key be one and lead back to the
  public one, and refuses a key given by its name.
- `Guard::reencrypt` fails if an IV repeats that of other data of the key.
- A store gives its guards all a refresh changed at once, and looks at the
  first set whole: the order of its policies does not matter. `validate`
  puts them together by name too, as a program does.
- `StoreBuilder::remember_serials`: a version whose serial cannot be written
  is not put in force, and is tried again; the policies are `Unavailable`
  until then, or the first guard fails.
- A store that reads a KMIP server takes no policy away for a *Locate* that
  gave less than it found, reads the list again if a policy went while it was
  read (it said the policies could not be had), and reads its set again when a
  central server that refused it talks to it.
- `Policy::under` of a deprecated policy gives the floor, in force.
- The central server does not publish a version it could not keep in its state
  folder, starts with a journal cut inside a character, and never answers that
  a version being replaced does not exist.
- `deprecate` and `restore` with a signing key refuse a file that key did not
  sign, or changed since, and a new version over the size limit.
- A file written whole has a file of its own beside it: two writers at once
  do not spoil each other's.
Found in review before the first release:

- Assignments (`clients.yaml`) that name a policy whose file cannot be
  published are not put in force, and keep the server from starting, which
  then writes nothing. They took the policies before from the programs, and
  gave them nothing instead.
- A store keeps a policy no longer given (`ChangeKind::Kept`) while the others
  do not go together without it. It said `Withdrawn`, and went on applying it.
- A rule on an identifier (*Unique Identifier*, the links of KMIP 3.0) takes
  texts; one on an *Attribute Reference* takes the names of the attributes, and
  is no longer passed over; a text of a field of no known type is compared as
  it is written (`"007"`).
- A *Rotate Name* in a recipe or a `fill` works in KMIP 2.1 too.
- A recipe named `""` is refused.
- The rules look at what the *Cryptographic Parameters* of a re-encryption or
  a signature leave out and the key's own say. An *EC* key signs with ECDSA for
  a rule on the *Digital Signature Algorithm*, and *Padding Method* *None* is
  no padding.
- `Guard::reencrypt` fails if a ChaCha20 key gives no IV, or a
  ChaCha20Poly1305 one no tag, and encrypts again what the key in use encrypted
  with other parameters than its own, if none are asked for.
- `Guard::inventory` asks secret data for no curve, and leaves out a rule whose
  `when` is about an attribute the key does not have.
- `deprecate` and `restore` refuse a file whose rules or recipes they would
  change (a text of several lines, one of which starts as a key does), and the
  command `check` says that a file is too long rather than not text.
- A guard that refuses because its policies cannot be had
  (`WhenUnavailable::Refuse`) went on sending once another version was put in force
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
- Over KMIP 3.0, the other key of a pair is found when the server gives its
  link as a *Reference*.
- Re-encryption fails if the IV is missing and the mode was in the key's own
  parameters, as it did if the program gave the mode.
- `fill` of *Description* adds none beside the mark of the policies, with
  `PolicyTag::Description`; and each request of a batch that could not be
  marked has its `FindingKind::NotMarked`, not only the last.
- `StoreBuilder::remember_serials` keeps nothing of a first read that failed,
  and writes its file whole, as the central server does its own.
- `Policy::check` finds the algorithm and the length written for one key of a
  pair only.
- The central server publishes nothing if it cannot start, and refuses whole a
  batch that asks to be undone (*Feature Not Supported*).
- `deprecate` and `restore` sign again with the digest the signature named.
- `validate` says why a file cannot be read, and that it is too long rather
  than not text; what is not a file (a pipe) is an error, never waited for; the
  commands `validate` and `status` refuse a word they do not take.
- What a program answers is cut to 500 characters, and shown by `status`
  without control characters.
- A version of a policy refused for another policy of the set (both have a
  recipe of one name, or a rule of one refuses a recipe of the other) is
  tried again when the set changes. It stayed out until a restart, or a
  newer version, even once the other policy had changed, and so a recipe
  could not move to a policy read before the one that had it. The
  central server sends it again then, so its status is not left at
  `refused`.
- Rules no longer let a request through for want of reading its field: a
  *Rotate Name* of KMIP 2.x is compared by its text, as a *Name* is; a
  value of KMIP 3.0's Identifier, Reference and Name Reference types is a
  text; a field whose type the library cannot tell takes values of one
  type only, and no range, and a number or a boolean of it matches a text
  written the same. The type of a field inside a structure (*Tag Length*)
  is the one the library reads it with there. A policy named `""` is
  refused.
- A `fill` rule for one key of a pair fills that key's attributes in, not
  those common to both.
- `Guard::new` and `Guard::set_policy` do not apply a deprecated policy.
- A store with signatures no longer takes the same text with its signature
  taken away or forged as the version in force; with `remember_serials`,
  a signed policy no longer given at a restart, and not deprecated, makes
  the first guard fail (the file of serials says which were deprecated). A
  deprecated policy no longer given is not reported kept.
- `WhenUnavailable::Refuse` also refuses while a policy of a folder is gone,
  cannot be read, or is said by two files, and a folder of files that
  cannot be read no longer lifts it.
- A *Digest* without its value no longer freezes a policy read from a KMS.
  `Source::kmip` with no names fails instead of reading every *Opaque
  Object*.
- A store listening to a central server reads its set again when the
  server first speaks on a connection: a policy withdrawn before is
  withdrawn.
- The mark: a request where the program wrote its own *Application
  Specific Information* (or vendor attribute, with
  `PolicyTag::VendorAttribute`) is sent unmarked, with a finding of the new
  kind `FindingKind::NotMarked`, instead of being refused by the request
  hook. A *Description* mark no longer keeps a vendor mark out.
- The central server refuses to start with a listener that accepts anyone,
  and a certificate without a Common Name matches no line of
  `clients.yaml`. It starts when a published policy's file is gone or
  wrong (the history publishes it), logs a file without a name once, sets
  and empties the *ID Placeholder* after a *Locate* as KMIP says, refuses a
  negative *Offset Items* or *Maximum Items*, keeps the roles on a
  *Set Endpoint Role* of *Client*, gives back the *Client Correlation
  Value*, and no longer panics on a clock less than a second old.
- `validate` writes nothing; a journal line whose version the server did
  not write is refused; `deprecate` and `restore` refuse the largest
  serial.
- Signatures: an RSA-PSS key bound to another digest is taken; an
  encrypted signing key is refused without a password being asked for;
  the `--sign-with` key is erased from memory after use.
