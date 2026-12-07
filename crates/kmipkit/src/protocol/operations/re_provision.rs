//! *Re-Provision*: replaces the certificate a client authenticates with.
//!
//! Specification: *Re-Provision* in *Client-to-Server Operations* (KMIP 2.0,
//! 2.1 and 3.0). The same payloads in the three versions. The tables do not
//! give the encoding of the two request fields; they are read here as the
//! *Certificate Request* and *Certificate* objects. No OASIS test case uses
//! the operation.

use crate::protocol::Identifier;
use crate::protocol::layout::{Optional, Typed};
use crate::protocol::objects::{Certificate, CertificateRequest};

payload! {
    /// The request payload of *Re-Provision*.
    #[derive(Default)]
    pub struct ReProvisionRequest in RequestPayload {
        /// *Certificate Request* for the server to sign.
        pub certificate_request: Option<CertificateRequest> = Optional<Typed<CertificateRequest>>[CertificateRequest],
        /// *Certificate* to replace the current one with.
        pub certificate: Option<Certificate> = Optional<Typed<Certificate>>[Certificate],
    }
}

operation!(ReProvisionRequest, ReProvision, ReProvisionResponse);

payload! {
    /// The response payload of *Re-Provision*.
    #[derive(Default)]
    pub struct ReProvisionResponse in ResponsePayload {
        /// *Unique Identifier* of the certificate or private key.
        pub unique_identifier: Option<Identifier> = Optional<Typed<Identifier>>[UniqueIdentifier],
    }
}
