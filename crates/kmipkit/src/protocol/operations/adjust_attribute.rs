//! *Adjust Attribute*: increments, decrements or negates a numeric or Boolean
//! attribute on the server, without reading it first.
//!
//! Specification: *Adjust Attribute* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use super::{AdjustmentValue, AttributeReference};
use crate::protocol::Enumerated;
use crate::protocol::Identifier;
use crate::protocol::layout::{Enumerate, Optional, Required, Target, Typed};
use crate::spec::AdjustmentType;

payload! {
    /// The request payload of *Adjust Attribute*.
    pub struct AdjustAttributeRequest in RequestPayload {
        /// *Unique Identifier* of the object to adjust. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Attribute Reference*: the attribute to adjust.
        pub attribute_reference: AttributeReference = Required<Typed<AttributeReference>>[AttributeReference],
        /// *Adjustment Type*: what to do to the value.
        pub adjustment_type: Enumerated<AdjustmentType> = Required<Enumerate<AdjustmentType>>[AdjustmentType],
        /// *Adjustment Value*: by how much (one, if absent).
        pub adjustment_value: Option<AdjustmentValue> = Optional<Typed<AdjustmentValue>>[AdjustmentValue],
    }
}

operation!(
    AdjustAttributeRequest,
    AdjustAttribute,
    AdjustAttributeResponse
);

payload! {
    /// The response payload of *Adjust Attribute*.
    pub struct AdjustAttributeResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
