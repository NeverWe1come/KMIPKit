//! The fluent calls: one method of [`Client`] per operation, and the methods
//! that refine each request.
//!
//! Nothing here encodes or sends: the methods fill the request types of
//! [`protocol::operations`], and
//! [`Call::send`] hands the request to [`Client::send`].

use super::{Client, Error};
use crate::protocol::attributes::{Attribute, Name};
use crate::protocol::operations::{
    CreateRequest, DestroyRequest, DiscoverVersionsRequest, GetRequest, KeyWrappingSpecification,
    Operation,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, KeyCompressionType, KeyFormatType, KeyWrapType,
    ObjectType,
};

/// A request that is being prepared: refine it with the methods available
/// for its operation, then [`send`](Call::send) it.
#[derive(Debug)]
#[must_use = "a call does nothing until it is sent"]
pub struct Call<'c, O: Operation> {
    client: &'c mut Client,
    request: O,
}

impl<O: Operation> Call<'_, O> {
    /// Sends the request and returns the server's response.
    pub fn send(self) -> Result<O::Response, Error> {
        self.client.send(&self.request)
    }

    /// The request as it would be sent.
    pub fn request(&self) -> &O {
        &self.request
    }
}

impl Client {
    fn call<O: Operation>(&mut self, request: O) -> Call<'_, O> {
        Call {
            client: self,
            request,
        }
    }

    /// *Create*: generates an object of `object_type` on the server. Give
    /// its attributes with the methods of the call.
    pub fn create(&mut self, object_type: ObjectType) -> Call<'_, CreateRequest> {
        self.call(CreateRequest {
            object_type: object_type.into(),
            attributes: Vec::new(),
            protection_storage_masks: Vec::new(),
        })
    }

    /// *Create*: generates a symmetric key for `algorithm`, `length` bits
    /// long.
    pub fn create_symmetric_key(
        &mut self,
        algorithm: CryptographicAlgorithm,
        length: i32,
    ) -> Call<'_, CreateRequest> {
        self.create(ObjectType::SymmetricKey)
            .attribute(Attribute::CryptographicAlgorithm(algorithm.into()))
            .attribute(Attribute::CryptographicLength(length))
    }

    /// *Create*: generates an AES key of 128, 192 or 256 bits.
    pub fn create_aes_key(&mut self, length: i32) -> Call<'_, CreateRequest> {
        self.create_symmetric_key(CryptographicAlgorithm::Aes, length)
    }

    /// *Get*: returns an object.
    pub fn get(&mut self, unique_identifier: impl Into<Identifier>) -> Call<'_, GetRequest> {
        self.call(GetRequest {
            unique_identifier: Some(unique_identifier.into()),
            ..GetRequest::default()
        })
    }

    /// *Destroy*: destroys the key material of an object.
    pub fn destroy(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, DestroyRequest> {
        self.call(DestroyRequest {
            unique_identifier: Some(unique_identifier.into()),
        })
    }

    /// *Discover Versions*: asks which KMIP versions the server supports,
    /// its preferred one first.
    pub fn discover_versions(&mut self) -> Call<'_, DiscoverVersionsRequest> {
        self.call(DiscoverVersionsRequest::default())
    }
}

impl Call<'_, CreateRequest> {
    /// Adds an attribute to the new object.
    pub fn attribute(mut self, attribute: Attribute) -> Self {
        self.request.attributes.push(attribute);
        self
    }

    /// Gives the new object a name.
    pub fn name(self, name: impl Into<String>) -> Self {
        self.attribute(Attribute::Name(Name::new(name)))
    }

    /// Says what the new object may be used for, for example
    /// `CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT`.
    pub fn usage(self, usage: CryptographicUsageMask) -> Self {
        self.attribute(Attribute::CryptographicUsageMask(usage))
    }
}

impl Call<'_, GetRequest> {
    /// Asks for the key in this format.
    pub fn key_format(mut self, format: impl Into<Enumerated<KeyFormatType>>) -> Self {
        self.request.key_format_type = Some(format.into());
        self
    }

    /// Asks for a key that was registered wrapped either as registered or
    /// unwrapped.
    pub fn key_wrap_type(mut self, wrap_type: impl Into<Enumerated<KeyWrapType>>) -> Self {
        self.request.key_wrap_type = Some(wrap_type.into());
        self
    }

    /// Asks for an elliptic curve public key with this compression.
    pub fn key_compression(
        mut self,
        compression: impl Into<Enumerated<KeyCompressionType>>,
    ) -> Self {
        self.request.key_compression_type = Some(compression.into());
        self
    }

    /// Asks the server to wrap the key before returning it.
    pub fn wrapped_with(mut self, specification: KeyWrappingSpecification) -> Self {
        self.request.key_wrapping_specification = Some(specification);
        self
    }
}
