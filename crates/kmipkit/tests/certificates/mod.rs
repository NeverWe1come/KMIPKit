//! Certificates made for a test, and a TLS acceptor that uses them: shared
//! by the tests that run the client against a listener on the loopback
//! interface (`tls.rs`, `https.rs`).
#![allow(dead_code)] // each test binary uses a different part

use std::time::Duration;

use kmipkit::transport::tls::TlsConfig;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, SubjectAlternativeName, SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509NameBuilder};

/// The passphrase of the encrypted keys of the tests.
pub const KEY_PASSPHRASE: &str = "kmipkit test passphrase";

/// A certificate and its private key.
pub struct Identity {
    pub certificate: X509,
    pub key: PKey<Private>,
}

impl Identity {
    pub fn certificate_pem(&self) -> Vec<u8> {
        self.certificate.to_pem().unwrap()
    }

    pub fn key_pem(&self) -> Vec<u8> {
        self.key.private_key_to_pem_pkcs8().unwrap()
    }

    /// The key in PEM, encrypted with [`KEY_PASSPHRASE`] (PKCS #8).
    pub fn encrypted_key_pem(&self) -> Vec<u8> {
        self.key
            .private_key_to_pem_pkcs8_passphrase(
                openssl::symm::Cipher::aes_256_cbc(),
                KEY_PASSPHRASE.as_bytes(),
            )
            .unwrap()
    }

    /// The key in PEM, encrypted with [`KEY_PASSPHRASE`] in OpenSSL's older
    /// form (`Proc-Type: 4,ENCRYPTED`).
    pub fn encrypted_key_pem_traditional(&self) -> Vec<u8> {
        self.key
            .ec_key()
            .unwrap()
            .private_key_to_pem_passphrase(
                openssl::symm::Cipher::aes_256_cbc(),
                KEY_PASSPHRASE.as_bytes(),
            )
            .unwrap()
    }
}

/// Makes a certificate for `name`, signed by `issuer` (or by itself, as a
/// certificate authority). `dns` is the host name it is valid for.
pub fn identity(name: &str, issuer: Option<&Identity>, dns: Option<&str>) -> Identity {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(name.len() as u32 + 1).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&subject).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    match issuer {
        Some(issuer) => {
            builder
                .set_issuer_name(issuer.certificate.subject_name())
                .unwrap();
            if let Some(dns) = dns {
                let context = builder.x509v3_context(Some(&issuer.certificate), None);
                let names = SubjectAlternativeName::new()
                    .dns(dns)
                    .build(&context)
                    .unwrap();
                builder.append_extension(names).unwrap();
            }
            // Which authority signed it, by its key: the authorities of two
            // tests have the same name, and one that trusts both must not
            // have to guess (OpenSSL on Windows guessed the other).
            let context = builder.x509v3_context(Some(&issuer.certificate), None);
            let signer = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&context)
                .unwrap();
            builder.append_extension(signer).unwrap();
            builder.sign(&issuer.key, MessageDigest::sha256()).unwrap();
        }
        None => {
            builder.set_issuer_name(&subject).unwrap();
            let authority = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(authority).unwrap();
            let context = builder.x509v3_context(None, None);
            let own_key = SubjectKeyIdentifier::new().build(&context).unwrap();
            builder.append_extension(own_key).unwrap();
            builder.sign(&key, MessageDigest::sha256()).unwrap();
        }
    }
    Identity {
        certificate: builder.build(),
        key,
    }
}

/// The certificates of one test: an authority, a server certificate for
/// `localhost` and a client certificate.
pub struct Certificates {
    pub authority: Identity,
    pub server: Identity,
    pub client: Identity,
}

impl Certificates {
    pub fn new() -> Certificates {
        let authority = identity("Test CA", None, None);
        Certificates {
            server: identity("server", Some(&authority), Some("localhost")),
            client: identity("client", Some(&authority), None),
            authority,
        }
    }

    /// Settings that trust the authority and present the client certificate.
    pub fn config(&self) -> TlsConfig {
        TlsConfig::new()
            .ca_pem(self.authority.certificate_pem())
            .identity_pem(self.client.certificate_pem(), self.client.key_pem())
            .timeout(Some(Duration::from_secs(10)))
    }
}

impl Certificates {
    /// A TLS acceptor for exactly the protocol version `tls`, with the
    /// server certificate, that requires a client certificate signed by the
    /// authority. Still a builder, for the tests that change it.
    pub fn acceptor(&self, tls: SslVersion) -> SslAcceptorBuilder {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_min_proto_version(Some(tls)).unwrap();
        acceptor.set_max_proto_version(Some(tls)).unwrap();
        acceptor.set_certificate(&self.server.certificate).unwrap();
        acceptor.set_private_key(&self.server.key).unwrap();
        acceptor
            .cert_store_mut()
            .add_cert(self.authority.certificate.clone())
            .unwrap();
        acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        acceptor
    }
}
