//! *Hash*: computes a digest of data on the server.
//!
//! Specification: *Hash* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same payloads in the three versions. Data may be given in several
//! requests (*Init Indicator*, *Correlation Value*, *Final Indicator*).

use super::Data;
use crate::Secret;
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::layout::{Boolean, ByteString, Optional, Required, SecretByteString, Typed};

payload! {
    /// The request payload of *Hash*.
    pub struct HashRequest in RequestPayload {
        /// *Cryptographic Parameters*: the hashing algorithm.
        pub cryptographic_parameters: CryptographicParameters = Required<Typed<CryptographicParameters>>[CryptographicParameters],
        /// *Data* to hash.
        pub data: Option<Data> = Optional<Typed<Data>>[Data],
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

operation!(HashRequest, Hash, HashResponse);

payload! {
    /// The response payload of *Hash*.
    #[derive(Default)]
    pub struct HashResponse in ResponsePayload {
        /// *Data*: the digest.
        pub data: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Data],
        /// *Correlation Value*: to give in the next request of a multi-part
        /// operation.
        pub correlation_value: Option<Vec<u8>> = Optional<ByteString>[CorrelationValue],
    }
}
