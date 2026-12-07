//! *Encrypt*: encrypts data with a key the server holds.
//!
//! Specification: *Encrypt* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required. Data may be given in several
//! requests (*Init Indicator*, *Correlation Value*, *Final Indicator*). The
//! response may lack fields the tables mark as required when the request batch
//! item asked for an ephemeral result; the OASIS test cases return an empty
//! payload then.

use super::Data;
use crate::Secret;
use crate::protocol::Identifier;
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::layout::{Boolean, ByteString, Optional, SecretByteString, Target, Typed};

payload! {
    /// The request payload of *Encrypt*.
    #[derive(Default)]
    pub struct EncryptRequest in RequestPayload {
        /// *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the
        /// ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
        /// *Cryptographic Parameters* (mode, padding, hashing algorithm...);
        /// if absent, those of the key are used.
        pub cryptographic_parameters: Option<CryptographicParameters> = Optional<Typed<CryptographicParameters>>[CryptographicParameters],
        /// *Data* to encrypt.
        pub data: Option<Data> = Optional<Typed<Data>>[Data],
        /// *IV/Counter/Nonce*, if the mode needs one and the server is not
        /// asked to generate it.
        pub iv_counter_nonce: Option<Vec<u8>> = Optional<ByteString>[IvCounterNonce],
        /// *Correlation Value*: continues the multi-part operation that
        /// returned this value.
        pub correlation_value: Option<Vec<u8>> = Optional<ByteString>[CorrelationValue],
        /// *Init Indicator*: this is the first request of a multi-part
        /// operation.
        pub init_indicator: Option<bool> = Optional<Boolean>[InitIndicator],
        /// *Final Indicator*: this is the last request of a multi-part
        /// operation.
        pub final_indicator: Option<bool> = Optional<Boolean>[FinalIndicator],
        /// *Authenticated Encryption Additional Data*: authenticated but not
        /// encrypted (AEAD modes).
        pub authenticated_encryption_additional_data: Option<Vec<u8>> = Optional<ByteString>[AuthenticatedEncryptionAdditionalData],
    }
}

operation!(EncryptRequest, Encrypt, EncryptResponse);

payload! {
    /// The response payload of *Encrypt*.
    #[derive(Default)]
    pub struct EncryptResponse in ResponsePayload {
        /// *Unique Identifier* of the key used. Absent if the request asked
        /// for an ephemeral result.
        pub unique_identifier: Option<Identifier> = Optional<Typed<Identifier>>[UniqueIdentifier],
        /// *Data*: the ciphertext.
        pub data: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Data],
        /// *IV/Counter/Nonce* the server generated, if it was asked to.
        pub iv_counter_nonce: Option<Vec<u8>> = Optional<ByteString>[IvCounterNonce],
        /// *Correlation Value*: to give in the next request of a multi-part
        /// operation.
        pub correlation_value: Option<Vec<u8>> = Optional<ByteString>[CorrelationValue],
        /// *Authenticated Encryption Tag*, needed to decrypt (AEAD modes).
        pub authenticated_encryption_tag: Option<Vec<u8>> = Optional<ByteString>[AuthenticatedEncryptionTag],
    }
}
