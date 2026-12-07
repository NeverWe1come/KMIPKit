//! *Deactivate*: ends the active life of an object (state *Deactivated*).
//!
//! Specification: *Deactivate* in *Client-to-Server Operations* (KMIP 3.0
//! only; earlier versions deactivate with *Revoke*).

use crate::protocol::Identifier;
use crate::protocol::attributes::DeactivationReason;
use crate::protocol::layout::{DateTime, Optional, Required, Typed};

payload! {
    /// The request payload of *Deactivate*.
    pub struct DeactivateRequest in RequestPayload {
        /// *Unique Identifier* of the object to deactivate.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Deactivation Reason*.
        pub deactivation_reason: Option<DeactivationReason> = Optional<Typed<DeactivationReason>>[DeactivationReason],
        /// *Deactivation Date*: when the deactivation happened, in seconds
        /// since the Unix epoch.
        pub deactivation_date: Option<i64> = Optional<DateTime>[DeactivationDate],
    }
}

operation!(DeactivateRequest, Deactivate, DeactivateResponse);

payload! {
    /// The response payload of *Deactivate*.
    pub struct DeactivateResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
