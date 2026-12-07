//! *Create Key Pair*: asks the server to generate a public and private key
//! pair.
//!
//! Specification: *Create Key Pair* in *Client-to-Server Operations* (KMIP
//! 2.0, 2.1 and 3.0). KMIP 3.0 adds the *Seed*.

use crate::Secret;
use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{
    Attributes, Optional, Required, SecretByteString, StorageMasks, Typed,
};
use crate::spec::ProtectionStorageMask;

payload! {
    /// The request payload of *Create Key Pair*.
    #[derive(Default)]
    pub struct CreateKeyPairRequest in RequestPayload {
        /// *Common Attributes*: for both keys.
        pub common_attributes: Option<Vec<Attribute>> = Optional<Attributes>[CommonAttributes],
        /// *Private Key Attributes*.
        pub private_key_attributes: Option<Vec<Attribute>> = Optional<Attributes>[PrivateKeyAttributes],
        /// *Public Key Attributes*.
        pub public_key_attributes: Option<Vec<Attribute>> = Optional<Attributes>[PublicKeyAttributes],
        /// *Common Protection Storage Masks*: acceptable storage protections
        /// for both keys.
        pub common_protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[CommonProtectionStorageMasks],
        /// *Private Protection Storage Masks*.
        pub private_protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[PrivateProtectionStorageMasks],
        /// *Public Protection Storage Masks*.
        pub public_protection_storage_masks: Option<Vec<ProtectionStorageMask>> = Optional<StorageMasks>[PublicProtectionStorageMasks],
        /// *Seed* to generate the keys from, for algorithms that allow it.
        /// KMIP 3.0.
        pub seed: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Seed],
    }
}

operation!(CreateKeyPairRequest, CreateKeyPair, CreateKeyPairResponse);

payload! {
    /// The response payload of *Create Key Pair*.
    pub struct CreateKeyPairResponse in ResponsePayload {
        /// *Private Key Unique Identifier* of the new private key.
        pub private_key_unique_identifier: Identifier = Required<Typed<Identifier>>[PrivateKeyUniqueIdentifier],
        /// *Public Key Unique Identifier* of the new public key.
        pub public_key_unique_identifier: Identifier = Required<Typed<Identifier>>[PublicKeyUniqueIdentifier],
    }
}
