# Adding a KMIP operation

Each KMIP operation is one self-contained file in
`crates/kmipkit/src/protocol/operations/`, readable side by side with the
specification. `destroy.rs` is the shortest complete example; `get.rs` shows
optional fields and a nested structure.

## Steps

1. **Read the specification** for the operation in every version (2.0, 2.1,
   3.0). Note the request and response payload tables, which fields are
   required in which version, and the error table.
2. **Look at the vectors**: which shapes of the payload appear in
   `tests/vectors/oasis/` (field order, optional fields, value types).
3. **Create the file** `operations/<operation_name>.rs` with:
   - A module comment citing the section of the specification and saying how
     the versions differ.
   - `XxxRequest` and `XxxResponse` structs with one public field per row of
     the payload tables, in the same order. Fields use typed values (generated
     enums, `Attribute`, `Identifier`, `ManagedObject`), never raw TTLV.
   - `impl Payload` for both: `encode(&self, Version) -> Vec<Ttlv>` and
     `decode(&[Ttlv], Version)`, written with `fields::Writer` and
     `fields::Reader` like every other structure in `protocol`
     (`Writer::new(Tag::RequestPayload, version)` ... `into_fields()`;
     `Reader::of_fields(Tag::RequestPayload, fields, version)` ... `finish()`).
   - `impl Operation for XxxRequest` with the operation's value and
     `type Response = XxxResponse`.
4. **Declare it** in `operations/mod.rs` (`mod` and `pub use`).
5. **Handle version differences inside the file**, with an exhaustive `match`
   on `Version` (see [versioning.md](versioning.md)). Fields that merely do
   not exist in a version need no code: `Reader` and `Writer` check every tag
   against its generated `VersionSet`. A rule shared by several operations is
   a function in `operations/mod.rs` (for example `put_target` and
   `take_target` for the *Unique Identifier* of a request).
6. **Add the fluent call** in `client/calls.rs`: a method of `Client` that
   builds the request with its required values, and an `impl Call<'_,
   XxxRequest>` with one method per optional field. They only fill the request.
7. **Test it:**
   - add the operation to `check_payload` in
     `crates/kmipkit/tests/oasis_operations.rs`: every payload of the
     operation in the vectors must then round-trip;
   - unit tests for what the vectors do not cover: fields they never use,
     rejection in versions that do not define the operation or a field;
   - if the fake server (`tests/fake/mod.rs`) can answer it in a few lines, a
     client test in `tests/client.rs`.

## What not to do

- Do not write tags or enumeration values as numbers
  ([decision 0005](decisions/0005-no-hardcoded-protocol-constants.md));
  `cargo xtask check` fails if you do.
- Do not compare version numbers (`version >= ...`). Use the `VersionSet` of
  the tag or value, or an exhaustive `match`.
- Do not add a second way to send an operation. A request type, one client
  method and its `Call` methods are the whole surface
  ([decision 0006](decisions/0006-request-response-per-operation.md)).
