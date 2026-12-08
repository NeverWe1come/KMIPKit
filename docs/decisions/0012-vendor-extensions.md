# 0012. Vendor extensions are tables per vendor, named by type

**Status:** Accepted · 2026-12-08

## Context

Real KMIP servers add tags and enumeration values of their own, in the ranges
the specification reserves for that. Until now the library carried them
without understanding them (a number, an untyped item) and failed to read a
response whose payload had one. The goal is for the library to know each
vendor's extensions as well as it knows the standard, from the vendor's
documentation or a server to test against.

Two vendors may give the same number to different things, and a response does
not say whose its items are.

## Decision

- Each vendor has its tables in `vendors/<vendor>/`, in the same form as
  `spec/`, and a generated module `kmipkit::vendors::<vendor>`, apart from
  `spec` and from the other vendors.
- **The vendor is named where the item is used, by its Rust type**, not on the
  connection: a vendor's value or tag is put in a request like a standard
  one, and a response's vendor items are read with that vendor's trait.
- A response keeps the fields of its payload that have an extension tag, in
  `extensions`, instead of failing. It interprets nothing.
- Every row has the version of the product it exists since (required) and
  until (optional), and says whether the first is where the item was
  introduced or only the oldest version verified.
- Telling the client which product it talks to is optional and has two
  effects only: a request using what that version does not have is not sent,
  and the product's names are read in JSON and XML. In those encodings vendor
  items are written in hexadecimal unless the caller asks for names.
- An application can describe a vendor in its own code with the same public
  types.

## Rationale

- **By type, not on the connection.** A connection-wide setting ("this is
  vendor X") makes the meaning of a number depend on configuration far from
  the code that uses it. With the type, the collision between vendors cannot
  be written: `cosmian::Tag` and another vendor's are different types.
- **Reading is explicit** because it has to be: only the caller knows which
  server it is talking to. The alternative, a field per vendor in every
  response, would change every response type with every vendor added and
  could not decide a collision either.
- **Text encodings are the exception.** A name in JSON or XML is converted to
  a number before any typed code runs, so reading names needs the vendor on
  the connection. It is limited to that.
- **The same tables and generator as the standard**
  ([decision 0005](0005-no-hardcoded-protocol-constants.md)): no number is
  written by hand, and each has a source.
- **`verified` is not `introduced`.** Documentation rarely says when an item
  appeared. Recording the oldest version checked, as such, avoids claiming
  that older versions lack it; the check before sending fails only for what
  the tables know.
- **Names KMIP uses stay with KMIP.** Vendors have used names the standard
  later adopted with another number; reading such a name as the vendor's
  would misread a standard message.

## Consequences

- Publishing a vendor's tables publishes them: documentation under a
  non-disclosure agreement needs permission, or stays in the application.
- Every vendor added is something to keep up to date.
- A response has one more field, and its `==` counts it.
- Decision 0005 said vendor tags are passed in by applications at run time.
  They still can be; those of the vendors in `vendors/` are now generated.
