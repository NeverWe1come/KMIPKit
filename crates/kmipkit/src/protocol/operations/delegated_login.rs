//! *Delegated Login*: asks for a ticket to give to someone else, which lets
//! its holder do only what the request lists.
//!
//! Specification: *Delegated Login* in *Client-to-Server Operations*, and
//! *Rights*, *Right* and *Objects* in *Operations Data Structures* (KMIP 2.0,
//! 2.1 and 3.0). The same payloads in the three versions.

use super::{LeaseTime, ObjectGroups, Operations};
use crate::protocol::Identifier;
use crate::protocol::attributes::UsageLimits;
use crate::protocol::credential::Ticket;
use crate::protocol::layout::{Integer, Optional, Repeated, Required, Typed};

structure! {
    /// *Objects*: a list of managed objects.
    #[derive(Default)]
    pub struct Objects {
        /// *Unique Identifier*, once for each.
        pub unique_identifiers: Vec<Identifier> = Repeated<Typed<Identifier>>[UniqueIdentifier],
    }
}

structure! {
    /// *Right*: something the holder of a ticket may do.
    #[derive(Default)]
    pub struct Right {
        /// *Usage Limits* of the right.
        pub usage_limits: Option<UsageLimits> = Optional<Typed<UsageLimits>>[UsageLimits],
        /// *Operations* allowed.
        pub operations: Option<Operations> = Optional<Typed<Operations>>[Operations],
        /// *Objects* they are allowed on.
        pub objects: Option<Objects> = Optional<Typed<Objects>>[Objects],
        /// *Object Groups* on whose members they are allowed.
        pub object_groups: Option<ObjectGroups> = Optional<Typed<ObjectGroups>>[ObjectGroups],
    }
}

structure! {
    /// *Rights*: what the holder of a ticket may do.
    #[derive(Default)]
    pub struct Rights {
        /// *Right*, once for each.
        pub rights: Vec<Right> = Repeated<Typed<Right>>[Right],
    }
}

payload! {
    /// The request payload of *Delegated Login*.
    #[derive(Default)]
    pub struct DelegatedLoginRequest in RequestPayload {
        /// *Lease Time*: how long the ticket should last.
        pub lease_time: Option<LeaseTime> = Optional<Typed<LeaseTime>>[LeaseTime],
        /// *Request Count*: how many requests may be made with the ticket.
        pub request_count: Option<i32> = Optional<Integer>[RequestCount],
        /// *Usage Limits* for the operations performed with the ticket.
        pub usage_limits: Option<UsageLimits> = Optional<Typed<UsageLimits>>[UsageLimits],
        /// *Rights* the ticket gives its holder.
        pub rights: Rights = Required<Typed<Rights>>[Rights],
    }
}

operation!(
    DelegatedLoginRequest,
    DelegatedLogin,
    DelegatedLoginResponse
);

payload! {
    /// The response payload of *Delegated Login*.
    pub struct DelegatedLoginResponse in ResponsePayload {
        /// *Ticket*: the ticket.
        pub ticket: Ticket = Required<Typed<Ticket>>[Ticket],
    }
}
