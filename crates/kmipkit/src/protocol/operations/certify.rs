//! *Certify*: asks the server to issue a certificate for a public key or a
//! certificate request.
//!
//! Specification: *Certify* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    Attributes, ByteString, Enumerate, Optional, Required, StorageMasks, Typed,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{CertificateRequestType, ProtectionStorageMask};

payload! {
    /// The request payload of *Certify*.
    #[derive(Default)]
    pub struct CertifyRequest in RequestPayload {
        /// *Unique Identifier* of the public key or of the certificate request
        /// object to certify. If absent, the ID Placeholder is used.
        pub unique_identifier: Option<Identifier> = Optional<Typed<Identifier>>[UniqueIdentifier],
        /// *Certificate Request Type*, if the request carries a certificate
        /// request.
        pub certificate_request_type: Option<Enumerated<CertificateRequestType>> = Optional<Enumerate<CertificateRequestType>>[CertificateRequestType],
        /// *Certificate Request Value*: the certificate request.
        pub certificate_request_value: Option<Vec<u8>> = Optional<ByteString>[CertificateRequestValue],
        /// *Attributes* for the new certificate.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
        /// *Protection Storage Masks*: the acceptable ways of protecting the
        /// new object in storage, any of which the server may use.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
    }
}

operation!(CertifyRequest, Certify, CertifyResponse);

payload! {
    /// The response payload of *Certify*.
    pub struct CertifyResponse in ResponsePayload {
        /// *Unique Identifier* of the new certificate.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
