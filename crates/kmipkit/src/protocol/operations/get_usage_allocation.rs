//! *Get Usage Allocation*: reserves part of the usage limits of a key for
//! this client.
//!
//! Specification: *Get Usage Allocation* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::layout::{LongInteger, Required, Target, Typed};

payload! {
    /// The request payload of *Get Usage Allocation*.
    pub struct GetUsageAllocationRequest in RequestPayload {
        /// *Unique Identifier* of the object whose usage is reserved. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Usage Limits Count*: the amount to reserve, in the units of
        /// the object's *Usage Limits*.
        pub usage_limits_count: i64 = Required<LongInteger>[UsageLimitsCount],
    }
}

operation!(
    GetUsageAllocationRequest,
    GetUsageAllocation,
    GetUsageAllocationResponse
);

payload! {
    /// The response payload of *Get Usage Allocation*.
    pub struct GetUsageAllocationResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
