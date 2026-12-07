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
//! **Status:** early development. The protocol core, TLS and the first
//! operations (Create, Get, Destroy, Discover Versions) work; see
//! `docs/architecture.md` for the module layout and build order. Start at
//! [`Client`].
//!
//! ## Modules
//!
//! - [`version`]: the supported KMIP versions and version sets.
//! - [`spec`]: tags, enumerations and bit masks generated from the
//!   specification.
//! - [`ttlv`]: the TTLV tree and its binary encoder and decoder.
//! - [`codec`]: the XML and JSON encodings of the same tree.
//! - [`protocol`]: the typed model of KMIP: messages, attributes, objects and
//!   operations.
//! - [`transport`]: moving encoded messages to a server (TLS).
//! - [`client`]: the fluent client applications use.

pub mod client;
pub mod codec;
pub mod protocol;
pub mod spec;
pub mod transport;
pub mod ttlv;
pub mod version;

pub use client::{Client, Error};
pub use version::{Version, VersionSet};
