//! *Check*: asks whether an object may be used in a given way, without
//! using it. The server answers with the values that are *not* allowed.
//!
//! Specification: *Check* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::layout::{BitMask, Interval, LongInteger, Optional, Required, Target, Typed};
use crate::spec::CryptographicUsageMask;

payload! {
    /// The request payload of *Check*.
    pub struct CheckRequest in RequestPayload {
        /// *Unique Identifier* of the object to check. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Usage Limits Count*: the amount of usage the client intends.
        pub usage_limits_count: Option<i64> = Optional<LongInteger>[UsageLimitsCount],
        /// *Cryptographic Usage Mask*: the uses the client intends.
        pub cryptographic_usage_mask: Option<CryptographicUsageMask> = Optional<BitMask<CryptographicUsageMask>>[CryptographicUsageMask],
        /// *Lease Time* the client wants, in seconds.
        pub lease_time: Option<u32> = Optional<Interval>[LeaseTime],
    }
}

operation!(CheckRequest, Check, CheckResponse);

payload! {
    /// The response payload of *Check*.
    pub struct CheckResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Usage Limits Count*: returned if the amount asked for is not
        /// available.
        pub usage_limits_count: Option<i64> = Optional<LongInteger>[UsageLimitsCount],
        /// *Cryptographic Usage Mask*: returned if the uses asked for are
        /// not all allowed.
        pub cryptographic_usage_mask: Option<CryptographicUsageMask> = Optional<BitMask<CryptographicUsageMask>>[CryptographicUsageMask],
        /// *Lease Time*: returned if the lease asked for is too long.
        pub lease_time: Option<u32> = Optional<Interval>[LeaseTime],
    }
}
