//! *RNG Seed*: gives the server's random number generator additional seed
//! material.
//!
//! Specification: *RNG Seed* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions.

use crate::Secret;
use crate::protocol::layout::{Integer, Required, SecretByteString};

payload! {
    /// The request payload of *RNG Seed*.
    pub struct RngSeedRequest in RequestPayload {
        /// *Data*: the seed material.
        pub data: Secret<Vec<u8>> = Required<SecretByteString>[Data],
    }
}

operation!(RngSeedRequest, RngSeed, RngSeedResponse);

payload! {
    /// The response payload of *RNG Seed*.
    pub struct RngSeedResponse in ResponsePayload {
        /// *Data Length*: how many bytes of it the server used.
        pub data_length: i32 = Required<Integer>[DataLength],
    }
}
