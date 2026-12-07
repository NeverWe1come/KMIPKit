//! *Derive Key*: derives a symmetric key or secret from keys or secrets the
//! server holds.
//!
//! Specification: *Derive Key* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use super::DerivationParameters;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{Attributes, Enumerate, Repeated, Required, Typed};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{DerivationMethod, ObjectType};

payload! {
    /// The request payload of *Derive Key*.
    pub struct DeriveKeyRequest in RequestPayload {
        /// *Object Type* to create: a symmetric key or secret data.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Unique Identifier* of each object to derive from; at least one.
        pub unique_identifiers: Vec<Identifier> = Repeated<Typed<Identifier>>[UniqueIdentifier],
        /// *Derivation Method*.
        pub derivation_method: Enumerated<DerivationMethod> = Required<Enumerate<DerivationMethod>>[DerivationMethod],
        /// *Derivation Parameters*.
        pub derivation_parameters: DerivationParameters = Required<Typed<DerivationParameters>>[DerivationParameters],
        /// *Attributes* of the new object; its length must be among them.
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
    }
}

operation!(DeriveKeyRequest, DeriveKey, DeriveKeyResponse);

payload! {
    /// The response payload of *Derive Key*.
    pub struct DeriveKeyResponse in ResponsePayload {
        /// *Unique Identifier* of the new object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
