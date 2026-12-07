//! Calls that use keys on the server.
//!
//! The data of a call may also be something produced earlier in the same
//! batch ([`Data`]); the bytes are the common case, so a `Vec<u8>` or a
//! `&[u8]` is accepted wherever a [`Data`] is.

use super::Call;
use crate::Secret;
use crate::client::Client;
use crate::protocol::Identifier;
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::operations::{
    Data, DecapsulateRequest, DecryptRequest, EncapsulateRequest, EncryptRequest, HashRequest,
    MacRequest, MacVerifyRequest, RngRetrieveRequest, RngSeedRequest, SignRequest,
    SignatureVerifyRequest,
};

impl Client {
    /// *Encrypt*: encrypts `data` with a key on the server.
    pub fn encrypt(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        data: impl Into<Data>,
    ) -> Call<'_, EncryptRequest> {
        self.call(EncryptRequest {
            unique_identifier: Some(unique_identifier.into()),
            data: Some(data.into()),
            ..EncryptRequest::default()
        })
    }

    /// *Decrypt*: decrypts `data` with a key on the server.
    pub fn decrypt(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        data: impl Into<Data>,
    ) -> Call<'_, DecryptRequest> {
        self.call(DecryptRequest {
            unique_identifier: Some(unique_identifier.into()),
            data: Some(data.into()),
            ..DecryptRequest::default()
        })
    }

    /// *Sign*: signs `data` with a private key on the server.
    pub fn sign(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        data: impl Into<Data>,
    ) -> Call<'_, SignRequest> {
        self.call(SignRequest {
            unique_identifier: Some(unique_identifier.into()),
            data: Some(data.into()),
            ..SignRequest::default()
        })
    }

    /// *Signature Verify*: checks the signature of `data` with a public key
    /// on the server.
    pub fn signature_verify(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        data: impl Into<Data>,
        signature: impl Into<Vec<u8>>,
    ) -> Call<'_, SignatureVerifyRequest> {
        self.call(SignatureVerifyRequest {
            unique_identifier: Some(unique_identifier.into()),
            data: Some(data.into()),
            signature_data: Some(signature.into()),
            ..SignatureVerifyRequest::default()
        })
    }

    /// *MAC*: computes a message authentication code of `data` with a key on
    /// the server.
    pub fn mac(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        data: impl Into<Data>,
    ) -> Call<'_, MacRequest> {
        self.call(MacRequest {
            unique_identifier: Some(unique_identifier.into()),
            data: Some(data.into()),
            ..MacRequest::default()
        })
    }

    /// *MAC Verify*: checks the message authentication code of `data` with a
    /// key on the server.
    pub fn mac_verify(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        data: impl Into<Data>,
        mac: impl Into<Vec<u8>>,
    ) -> Call<'_, MacVerifyRequest> {
        self.call(MacVerifyRequest {
            unique_identifier: Some(unique_identifier.into()),
            data: Some(data.into()),
            mac_data: Some(mac.into()),
            ..MacVerifyRequest::default()
        })
    }

    /// *Hash*: computes a digest of `data` on the server, with the hashing
    /// algorithm of `parameters`.
    pub fn hash(
        &mut self,
        parameters: CryptographicParameters,
        data: impl Into<Data>,
    ) -> Call<'_, HashRequest> {
        self.call(HashRequest {
            cryptographic_parameters: parameters,
            data: Some(data.into()),
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        })
    }

    /// *RNG Retrieve*: asks the server for `length` random bytes.
    pub fn rng_retrieve(&mut self, length: i32) -> Call<'_, RngRetrieveRequest> {
        self.call(RngRetrieveRequest {
            data_length: length,
        })
    }

    /// *RNG Seed*: gives the server's random number generator more seed
    /// material.
    pub fn rng_seed(&mut self, seed: impl Into<Secret<Vec<u8>>>) -> Call<'_, RngSeedRequest> {
        self.call(RngSeedRequest { data: seed.into() })
    }

    /// *Encapsulate*: generates a shared secret and encapsulates it for the
    /// holder of the private key of this public key. KMIP 3.0.
    pub fn encapsulate(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, EncapsulateRequest> {
        self.call(EncapsulateRequest {
            unique_identifier: unique_identifier.into(),
            cryptographic_parameters: None,
            attributes: None,
        })
    }

    /// *Decapsulate*: recovers, with a private key, the shared secret a peer
    /// encapsulated. KMIP 3.0.
    pub fn decapsulate(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        encapsulated: impl Into<Secret<Vec<u8>>>,
    ) -> Call<'_, DecapsulateRequest> {
        self.call(DecapsulateRequest {
            unique_identifier: unique_identifier.into(),
            cryptographic_parameters: None,
            data: encapsulated.into(),
            attributes: None,
        })
    }
}

/// Declares `parameters` for the calls whose *Cryptographic Parameters* are
/// optional.
macro_rules! calls_with_parameters {
    ($($request:ident),*) => {
        $(
            impl Call<'_, $request> {
                /// Gives the *Cryptographic Parameters* (mode, padding,
                /// hashing algorithm...); without them, the server uses
                /// those of the key.
                pub fn parameters(mut self, parameters: CryptographicParameters) -> Self {
                    self.request.cryptographic_parameters = Some(parameters);
                    self
                }
            }
        )*
    };
}

calls_with_parameters!(
    EncryptRequest,
    DecryptRequest,
    SignRequest,
    SignatureVerifyRequest,
    MacRequest,
    MacVerifyRequest,
    EncapsulateRequest,
    DecapsulateRequest
);

/// Declares the methods of the operations whose data may be given in
/// several requests.
macro_rules! calls_in_several_parts {
    ($($request:ident),*) => {
        $(
            impl Call<'_, $request> {
                /// Marks this request as the first of several that carry
                /// the data in parts.
                pub fn first_part(mut self) -> Self {
                    self.request.init_indicator = Some(true);
                    self
                }

                /// Continues the operation whose previous response had this
                /// *Correlation Value*.
                pub fn next_part(mut self, correlation_value: impl Into<Vec<u8>>) -> Self {
                    self.request.correlation_value = Some(correlation_value.into());
                    self
                }

                /// Marks this request as the last part: the response has
                /// the final result.
                pub fn last_part(mut self) -> Self {
                    self.request.final_indicator = Some(true);
                    self
                }
            }
        )*
    };
}

calls_in_several_parts!(
    EncryptRequest,
    DecryptRequest,
    SignRequest,
    SignatureVerifyRequest,
    MacRequest,
    MacVerifyRequest,
    HashRequest
);

impl Call<'_, EncryptRequest> {
    /// Gives the IV, counter or nonce, if the mode needs one and the server
    /// should not generate it.
    pub fn iv(mut self, iv: impl Into<Vec<u8>>) -> Self {
        self.request.iv_counter_nonce = Some(iv.into());
        self
    }

    /// Gives additional data to authenticate but not encrypt (AEAD modes).
    pub fn additional_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.request.authenticated_encryption_additional_data = Some(data.into());
        self
    }
}

impl Call<'_, DecryptRequest> {
    /// Gives the IV, counter or nonce the data was encrypted with.
    pub fn iv(mut self, iv: impl Into<Vec<u8>>) -> Self {
        self.request.iv_counter_nonce = Some(iv.into());
        self
    }

    /// Gives the additional data that was authenticated with the
    /// ciphertext (AEAD modes).
    pub fn additional_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.request.authenticated_encryption_additional_data = Some(data.into());
        self
    }

    /// Gives the authentication tag of the ciphertext (AEAD modes).
    pub fn tag(mut self, tag: impl Into<Vec<u8>>) -> Self {
        self.request.authenticated_encryption_tag = Some(tag.into());
        self
    }
}
