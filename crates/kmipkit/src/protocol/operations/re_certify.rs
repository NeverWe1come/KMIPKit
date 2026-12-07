//! *Re-certify*: renews a certificate.
//!
//! Specification: *Re-certify* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    Attributes, ByteString, Enumerate, Interval, Optional, Required, StorageMasks, Target, Typed,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{CertificateRequestType, ProtectionStorageMask};

payload! {
    /// The request payload of *Re-certify*.
    #[derive(Default)]
    pub struct ReCertifyRequest in RequestPayload {
        /// *Unique Identifier* of the certificate to renew. `None`, only in
        /// KMIP 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Certificate Request Unique Identifier* of a certificate request
        /// object.
        pub certificate_request_unique_identifier: Option<Identifier> = Optional<Typed<Identifier>>[CertificateRequestUniqueIdentifier],
        /// *Certificate Request Type*, if the request carries a certificate
        /// request.
        pub certificate_request_type: Option<Enumerated<CertificateRequestType>> = Optional<Enumerate<CertificateRequestType>>[CertificateRequestType],
        /// *Certificate Request Value*: the certificate request.
        pub certificate_request_value: Option<Vec<u8>> = Optional<ByteString>[CertificateRequestValue],
        /// *Offset*: seconds between the *Initial Date* and the *Activation
        /// Date* of the new certificate.
        pub offset: Option<u32> = Optional<Interval>[Offset],
        /// *Attributes* for the new certificate.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
        /// *Protection Storage Masks*: the acceptable ways of protecting the
        /// new object in storage, any of which the server may use.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
    }
}

operation!(ReCertifyRequest, ReCertify, ReCertifyResponse);

payload! {
    /// The response payload of *Re-certify*.
    pub struct ReCertifyResponse in ResponsePayload {
        /// *Unique Identifier* of the new certificate.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
