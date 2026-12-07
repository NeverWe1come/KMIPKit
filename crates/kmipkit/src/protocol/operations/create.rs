//! *Create*: asks the server to generate a new symmetric key or secret.
//!
//! Specification: *Create* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The payloads are the same in the three versions.

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{Attributes, Enumerate, Optional, Required, StorageMasks, Typed};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{ObjectType, ProtectionStorageMask};

payload! {
    /// The request payload of *Create*.
    pub struct CreateRequest in RequestPayload {
        /// *Object Type*: what to create.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Attributes* of the new object (algorithm, length, usage, name...).
        pub attributes: Vec<Attribute> = Required<Attributes>[Attributes],
        /// *Protection Storage Masks*: the acceptable ways of protecting the
        /// object in storage, any of which the server may use.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
    }
}

operation!(CreateRequest, Create, CreateResponse);

payload! {
    /// The response payload of *Create*.
    pub struct CreateResponse in ResponsePayload {
        /// *Object Type* of the object created.
        pub object_type: Enumerated<ObjectType> = Required<Enumerate<ObjectType>>[ObjectType],
        /// *Unique Identifier* of the object created.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
