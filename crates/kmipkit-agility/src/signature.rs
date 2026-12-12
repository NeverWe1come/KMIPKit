//! Signed policies (decision 0036, point 4): optional, and off by default.
//! The fingerprint of a policy says that it changed; its signature says who
//! changed it.
//!
//! The signature is the last line of the policy:
//!
//! ```text
//! # kmipkit-signature: <the signature, in base64>
//! ```
//!
//! and it signs the exact bytes before that line. A YAML reader takes the
//! line for a comment, so a signed policy is still a policy; the file or
//! the object holds both, so they never get out of step. The keys are those
//! that sign the text itself, with no digest of the program's choosing:
//! Ed25519, Ed448, and ML-DSA (and SLH-DSA) where OpenSSL has them (3.5 and
//! later).

use openssl::pkey::{Id, PKey, Private, Public};
use openssl::sign::{Signer, Verifier};

/// What starts the last line of a signed policy, before the signature.
pub const SIGNATURE_PREFIX: &str = "# kmipkit-signature: ";

/// Why a key could not be read, or a text could not be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureError(String);

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignatureError {}

/// Whether a key of type `id` signs the text itself. A key of a provider
/// (ML-DSA, SLH-DSA) has no type number: OpenSSL says which it is when it
/// signs.
fn signs_the_text(id: Id) -> Result<(), SignatureError> {
    let known = [
        Id::RSA,
        Id::DSA,
        Id::DH,
        Id::EC,
        Id::HMAC,
        Id::CMAC,
        Id::X25519,
        Id::X448,
    ];
    if known.contains(&id) {
        return Err(SignatureError(
            "a policy is signed with an Ed25519, Ed448 or ML-DSA key: this key signs a digest, or does not sign".into(),
        ));
    }
    Ok(())
}

/// A public key whose signatures a [`Store`](crate::Store) accepts
/// ([`StoreBuilder::signed_by`](crate::StoreBuilder::signed_by)).
#[derive(Clone)]
pub struct TrustedKey(PKey<Public>);

impl std::fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TrustedKey").field(&self.0.id()).finish()
    }
}

impl TrustedKey {
    /// The public key in `pem` (`-----BEGIN PUBLIC KEY-----`).
    pub fn from_pem(pem: &[u8]) -> Result<TrustedKey, SignatureError> {
        let key = PKey::public_key_from_pem(pem)
            .map_err(|error| SignatureError(format!("not a public key in PEM: {error}")))?;
        signs_the_text(key.id())?;
        Ok(TrustedKey(key))
    }

    fn verifies(&self, signature: &[u8], text: &[u8]) -> bool {
        Verifier::new_without_digest(&self.0)
            .and_then(|mut verifier| verifier.verify_oneshot(signature, text))
            .unwrap_or(false)
    }
}

/// A private key that signs policies, for whoever administers them: the
/// program that only follows policies needs none.
pub struct SigningKey(PKey<Private>);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// The private key in `pem` (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pem(pem: &[u8]) -> Result<SigningKey, SignatureError> {
        let key = PKey::private_key_from_pem(pem)
            .map_err(|error| SignatureError(format!("not a private key in PEM: {error}")))?;
        signs_the_text(key.id())?;
        Ok(SigningKey(key))
    }

    /// `text` signed: its lines, without a signature line it had, ending in
    /// a newline, and then the signature line.
    pub fn sign(&self, text: &str) -> Result<String, SignatureError> {
        let mut body = split(text).map_or(text, |(body, _)| body).to_string();
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        let signature = Signer::new_without_digest(&self.0)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(body.as_bytes()))
            .map_err(|error| SignatureError(format!("cannot sign: {error}")))?;
        Ok(format!(
            "{body}{SIGNATURE_PREFIX}{}\n",
            openssl::base64::encode_block(&signature)
        ))
    }
}

/// `text` cut before its last line, and that line's signature in base64, if
/// the last line is a signature line.
fn split(text: &str) -> Option<(&str, &str)> {
    let lines = text.strip_suffix('\n').unwrap_or(text);
    let start = lines.rfind('\n').map_or(0, |newline| newline + 1);
    let signature = lines[start..].strip_prefix(SIGNATURE_PREFIX)?;
    Some((&text[..start], signature.trim_end_matches('\r')))
}

/// The part of `text` a key of `keys` signed, or why there is none.
pub(crate) fn verified<'a>(text: &'a str, keys: &[TrustedKey]) -> Result<&'a str, String> {
    let (body, signature) = split(text).ok_or_else(|| {
        format!("the policy is not signed: its last line is not \"{SIGNATURE_PREFIX}...\"")
    })?;
    let signature = openssl::base64::decode_block(signature)
        .map_err(|_| "the signature is not base64".to_string())?;
    if keys
        .iter()
        .any(|key| key.verifies(&signature, body.as_bytes()))
    {
        Ok(body)
    } else {
        Err(
            "the signature is not one of a trusted key, or the policy changed after it was signed"
                .into(),
        )
    }
}
