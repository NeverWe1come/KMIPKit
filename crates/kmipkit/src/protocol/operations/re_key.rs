//! *Re-key*: replaces a symmetric key with a new one that has the same
//! attributes.
//!
//! Specification: *Re-key* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    Attributes, Interval, Optional, Required, StorageMasks, Target, Typed,
};
use crate::spec::ProtectionStorageMask;

payload! {
    /// The request payload of *Re-key*.
    #[derive(Default)]
    pub struct ReKeyRequest in RequestPayload {
        /// *Unique Identifier* of the key to replace. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Offset*: seconds between the *Initial Date* and the *Activation
        /// Date* of the new key.
        pub offset: Option<u32> = Optional<Interval>[Offset],
        /// *Attributes* for the new key that differ from the old one.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
        /// *Protection Storage Masks*: the acceptable ways of protecting the
        /// new object in storage, any of which the server may use.
        pub protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[ProtectionStorageMasks],
    }
}

operation!(ReKeyRequest, ReKey, ReKeyResponse);

payload! {
    /// The response payload of *Re-key*.
    pub struct ReKeyResponse in ResponsePayload {
        /// *Unique Identifier* of the new key.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
