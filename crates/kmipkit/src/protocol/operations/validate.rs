//! *Validate*: asks the server to validate a certificate chain.
//!
//! Specification: *Validate* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use crate::protocol::layout::{DateTime, Enumerate, Optional, Repeated, Required, Typed};
use crate::protocol::objects::Certificate;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::ValidityIndicator;

payload! {
    /// The request payload of *Validate*.
    #[derive(Default)]
    pub struct ValidateRequest in RequestPayload {
        /// *Certificate*: certificates of the chain, given by value.
        pub certificates: Vec<Certificate> = Repeated<Typed<Certificate>>[Certificate],
        /// *Unique Identifier* of certificates of the chain the server holds.
        pub unique_identifiers: Vec<Identifier> = Repeated<Typed<Identifier>>[UniqueIdentifier],
        /// *Validity Date*: the instant the chain must be valid at (now, if
        /// absent), in seconds since the Unix epoch.
        pub validity_date: Option<i64> = Optional<DateTime>[ValidityDate],
    }
}

operation!(ValidateRequest, Validate, ValidateResponse);

payload! {
    /// The response payload of *Validate*.
    pub struct ValidateResponse in ResponsePayload {
        /// *Validity Indicator*: valid, invalid or unknown.
        pub validity_indicator: Enumerated<ValidityIndicator> = Required<Enumerate<ValidityIndicator>>[ValidityIndicator],
    }
}
