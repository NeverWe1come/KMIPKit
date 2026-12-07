//! *Encapsulate*: generates a shared secret and encapsulates it for the holder
//! of a private key (a key encapsulation mechanism).
//!
//! Specification: *Encapsulate* in *Client-to-Server Operations* (KMIP 3.0
//! only).

use crate::Secret;
use crate::protocol::Identifier;
use crate::protocol::attributes::{Attribute, CryptographicParameters};
use crate::protocol::layout::{Attributes, Optional, Required, SecretByteString, Typed};

payload! {
    /// The request payload of *Encapsulate*.
    pub struct EncapsulateRequest in RequestPayload {
        /// *Unique Identifier* of the public key to encapsulate for.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Cryptographic Parameters* (mode, padding, hashing algorithm...);
        /// if absent, those of the key are used.
        pub cryptographic_parameters: Option<CryptographicParameters> = Optional<Typed<CryptographicParameters>>[CryptographicParameters],
        /// *Attributes* of the new secret.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
    }
}

operation!(EncapsulateRequest, Encapsulate, EncapsulateResponse);

payload! {
    /// The response payload of *Encapsulate*.
    pub struct EncapsulateResponse in ResponsePayload {
        /// *Unique Identifier* of the new secret data.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Data*: the encapsulated secret, to send to the peer.
        pub data: Secret<Vec<u8>> = Required<SecretByteString>[Data],
    }
}
