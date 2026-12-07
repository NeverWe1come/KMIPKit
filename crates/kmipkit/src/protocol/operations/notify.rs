//! *Notify*: a server tells a client that attributes of an object changed.
//!
//! Specification: *Notify* in *Server-to-Client Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions. Only servers send it;
//! this library answers it (see [`s2c`](crate::s2c)).

use super::AttributeReference;
use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{Attributes, Optional, Repeated, Required, Typed};

payload! {
    /// The request payload of *Notify*.
    pub struct NotifyRequest in RequestPayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Attributes* that changed, with their new values; the *Last
        /// Change Date* is among them.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
        /// *Attribute Reference*, once for each attribute that was deleted.
        pub deleted_attributes: Vec<AttributeReference> = Repeated<Typed<AttributeReference>>[AttributeReference],
    }
}

operation!(NotifyRequest, Notify, NotifyResponse);

payload! {
    /// The response payload of *Notify*: empty.
    #[derive(Default)]
    pub struct NotifyResponse in ResponsePayload {}
}
