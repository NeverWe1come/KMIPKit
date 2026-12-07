//! *Add Attribute*: adds an attribute, or one more value of a multi-valued
//! attribute, to an object.
//!
//! Specification: *Add Attribute* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{OneAttribute, Required, Target, Typed};

payload! {
    /// The request payload of *Add Attribute*.
    pub struct AddAttributeRequest in RequestPayload {
        /// *Unique Identifier* of the object to add the attribute to. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *New Attribute*: the attribute to add.
        pub new_attribute: Attribute = Required<OneAttribute>[NewAttribute],
    }
}

operation!(AddAttributeRequest, AddAttribute, AddAttributeResponse);

payload! {
    /// The response payload of *Add Attribute*.
    pub struct AddAttributeResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
