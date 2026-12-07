//! *Modify Attribute*: changes the value of an attribute an object already has.
//!
//! Specification: *Modify Attribute* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{OneAttribute, Optional, Required, Target, Typed};

payload! {
    /// The request payload of *Modify Attribute*.
    pub struct ModifyAttributeRequest in RequestPayload {
        /// *Unique Identifier* of the object to modify. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Current Attribute*: the value to replace, needed when the
        /// attribute has several.
        pub current_attribute: Option<Attribute> = Optional<OneAttribute>[CurrentAttribute],
        /// *New Attribute*: the new value.
        pub new_attribute: Attribute = Required<OneAttribute>[NewAttribute],
    }
}

operation!(
    ModifyAttributeRequest,
    ModifyAttribute,
    ModifyAttributeResponse
);

payload! {
    /// The response payload of *Modify Attribute*.
    pub struct ModifyAttributeResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
