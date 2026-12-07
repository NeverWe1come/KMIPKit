//! *Decapsulate*: recovers the shared secret a peer encapsulated (a key
//! encapsulation mechanism).
//!
//! Specification: *Decapsulate* in *Client-to-Server Operations* (KMIP 3.0
//! only).

use crate::Secret;
use crate::protocol::Identifier;
use crate::protocol::attributes::{Attribute, CryptographicParameters};
use crate::protocol::layout::{Attributes, Optional, Required, SecretByteString, Typed};

payload! {
    /// The request payload of *Decapsulate*.
    pub struct DecapsulateRequest in RequestPayload {
        /// *Unique Identifier* of the private key.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Cryptographic Parameters* (mode, padding, hashing algorithm...);
        /// if absent, those of the key are used.
        pub cryptographic_parameters: Option<CryptographicParameters> = Optional<Typed<CryptographicParameters>>[CryptographicParameters],
        /// *Data*: the encapsulated secret received from the peer.
        pub data: Secret<Vec<u8>> = Required<SecretByteString>[Data],
        /// *Attributes* of the new secret.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
    }
}

operation!(DecapsulateRequest, Decapsulate, DecapsulateResponse);

payload! {
    /// The response payload of *Decapsulate*.
    pub struct DecapsulateResponse in ResponsePayload {
        /// *Unique Identifier* of the new secret data.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
    }
}
