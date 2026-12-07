//! *MAC Verify*: verifies a message authentication code with a key the server
//! holds.
//!
//! Specification: *MAC Verify* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required. Data may be given in several
//! requests (*Init Indicator*, *Correlation Value*, *Final Indicator*). The
//! response may lack fields the tables mark as required when the request batch
//! item asked for an ephemeral result; the OASIS test cases return an empty
//! payload then.

use super::Data;
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::layout::{Boolean, ByteString, Enumerate, Optional, Target, Typed};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::ValidityIndicator;

payload! {
    /// The request payload of *MAC Verify*.
    #[derive(Default)]
    pub struct MacVerifyRequest in RequestPayload {
        /// *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the
        /// ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Cryptographic Parameters* (mode, padding, hashing algorithm...);
        /// if absent, those of the key are used.
        pub cryptographic_parameters: Option<CryptographicParameters> = Optional<Typed<CryptographicParameters>>[CryptographicParameters],
        /// *Data* that was authenticated.
        pub data: Option<Data> = Optional<Typed<Data>>[Data],
        /// *MAC Data*: the code to verify.
        pub mac_data: Option<Vec<u8>> = Optional<ByteString>[MacData],
        /// *Correlation Value*: continues the multi-part operation that
        /// returned this value.
        pub correlation_value: Option<Vec<u8>> = Optional<ByteString>[CorrelationValue],
        /// *Init Indicator*: this is the first request of a multi-part
        /// operation.
        pub init_indicator: Option<bool> = Optional<Boolean>[InitIndicator],
        /// *Final Indicator*: this is the last request of a multi-part
        /// operation.
        pub final_indicator: Option<bool> = Optional<Boolean>[FinalIndicator],
    }
}

operation!(MacVerifyRequest, MacVerify, MacVerifyResponse);

payload! {
    /// The response payload of *MAC Verify*.
    #[derive(Default)]
    pub struct MacVerifyResponse in ResponsePayload {
        /// *Unique Identifier* of the key used. Absent if the request asked
        /// for an ephemeral result.
        pub unique_identifier: Option<Identifier> = Optional<Typed<Identifier>>[UniqueIdentifier],
        /// *Validity Indicator*: valid, invalid or unknown.
        pub validity_indicator: Option<Enumerated<ValidityIndicator>> = Optional<Enumerate<ValidityIndicator>>[ValidityIndicator],
        /// *Correlation Value*: to give in the next request of a multi-part
        /// operation.
        pub correlation_value: Option<Vec<u8>> = Optional<ByteString>[CorrelationValue],
    }
}
