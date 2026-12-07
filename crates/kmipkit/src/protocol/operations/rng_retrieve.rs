//! *RNG Retrieve*: asks the server for random bytes.
//!
//! Specification: *RNG Retrieve* in *Client-to-Server Operations* (KMIP 2.0,
//! 2.1 and 3.0). The same payloads in the three versions.

use crate::Secret;
use crate::protocol::layout::{Integer, Required, SecretByteString};

payload! {
    /// The request payload of *RNG Retrieve*.
    pub struct RngRetrieveRequest in RequestPayload {
        /// *Data Length*: how many bytes.
        pub data_length: i32 = Required<Integer>[DataLength],
    }
}

operation!(RngRetrieveRequest, RngRetrieve, RngRetrieveResponse);

payload! {
    /// The response payload of *RNG Retrieve*.
    pub struct RngRetrieveResponse in ResponsePayload {
        /// *Data*: the random bytes.
        pub data: Secret<Vec<u8>> = Required<SecretByteString>[Data],
    }
}
