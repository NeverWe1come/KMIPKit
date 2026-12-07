# Adding a KMIP operation

> **Status:** the message layer exists; the `Operation` trait does not yet
> (it arrives with the first operations, build step 6). This guide describes
> the intended workflow and will be completed then.

Each KMIP operation is one self-contained file in
`crates/kmipkit/src/protocol/operations/`, readable side by side with the
specification.

## Steps

1. **Read the specification** for the operation in every version (2.0, 2.1,
   3.0). Note the request and response payload tables, which fields are
   required in which version, and the error table.
2. **Create the file** `operations/<operation_name>.rs` with:
   - `XxxRequest` and `XxxResponse` structs. Fields use typed values (generated
     enums, typed attributes), never raw TTLV.
   - A doc comment citing the section for each version.
   - An `impl Operation for XxxRequest` with `encode(&self, Version)` and
     `decode_response(&Ttlv, Version)`, written with `fields::Reader` and
     `fields::Writer` like every other structure in `protocol`.
3. **Handle version differences inside this file**, with an exhaustive `match`
   on `Version` (see [versioning.md](versioning.md)).
4. **Add the fluent builder** in `client`, which only fills `XxxRequest`.
5. **Test it:**
   - encoding and decoding for each version that defines the operation;
   - rejection in versions that do not;
   - every OASIS test vector that uses the operation (see [testing.md](testing.md)).
