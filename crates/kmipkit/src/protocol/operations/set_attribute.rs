//! *Set Attribute*: sets the value of a single-valued attribute, replacing any
//! value it had.
//!
//! Specification: *Set Attribute* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{OneAttribute, Required, Target, Typed};

payload! {
    /// The request payload of *Set Attribute*.
    pub struct SetAttributeRequest in RequestPayload {
        /// *Unique Identifier* of the object to set the attribute of. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *New Attribute*: the attribute and its new value.
        pub new_attribute: Attribute = Required<OneAttribute>[NewAttribute],
    }
}

operation!(SetAttributeRequest, SetAttribute, SetAttributeResponse);

payload! {
    /// The response payload of *Set Attribute*.
    pub struct SetAttributeResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
