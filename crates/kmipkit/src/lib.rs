//! # KMIPKit
//!
//! A client library for the OASIS Key Management Interoperability Protocol
//! (KMIP), versions 2.0, 2.1 and 3.0.
//!
//! KMIPKit is designed so that applications can talk to a KMIP server without
//! knowing the protocol's internals: no tags, no TTLV, no batch items. Those
//! layers exist and are documented, but the public entry point is a typed,
//! fluent client.
//!
//! **Status:** early development. Only the foundations are in place; see
//! `docs/architecture.md` for the planned module layout and build order.
//!
//! ## Modules
//!
//! - [`version`]: the supported KMIP versions and version sets.
//! - [`spec`]: tags, enumerations and bit masks generated from the
//!   specification.
//! - [`ttlv`]: the TTLV tree and its binary encoder and decoder.
//! - [`codec`]: the XML and JSON encodings of the same tree.
//! - [`protocol`]: the typed model of KMIP messages.

pub mod codec;
pub mod protocol;
pub mod spec;
pub mod ttlv;
pub mod version;

pub use version::{Version, VersionSet};
