//! *Join Split Key*: rebuilds a key or secret from its parts.
//!
//! Specification: *Join Split Key* in *Client-to-Server Operations* (KMIP 2.0,
//! 2.1 and 3.0). The same payloads in the three versions.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    Attributes, Enumerate, Optional, Repeated, Required, StorageMasks, Typed,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{ObjectType, ProtectionStorageMask, SecretDataType};

payload! {
    /// The request payload of *Join Split Key*.
    pub struct JoinSplitKeyRequest in RequestPayload {
        /// *Object Type* to create from the parts.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Unique Identifier* of each part to join; at least the threshold.
        pub unique_identifiers: Vec<Identifier> = Repeated<Typed<Identifier>>[UniqueIdentifier],
        /// *Secret Data Type*, when the parts form secret data.
        pub secret_data_type: Option<Enumerated<SecretDataType>> = Optional<Enumerate<SecretDataType>>[SecretDataType],
        /// *Attributes* of the new object.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
        /// *Protection Storage Masks*: the acceptable ways of protecting the
        /// new object in storage, any of which the server may use.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
    }
}

operation!(JoinSplitKeyRequest, JoinSplitKey, JoinSplitKeyResponse);

payload! {
    /// The response payload of *Join Split Key*.
    pub struct JoinSplitKeyResponse in ResponsePayload {
        /// *Unique Identifier* of the new object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
