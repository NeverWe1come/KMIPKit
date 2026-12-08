//! Have the server issue an X.509 certificate for a key pair it holds, and
//! write it as PEM.
//!
//! ```text
//! cargo run --example certificate
//! KMIP_VENDOR=cosmian cargo run --example certificate
//! ```
//!
//! The first form is KMIP and nothing else. The second is for Cosmian KMS,
//! which reads the subject only from a structure of its own: it shows how a
//! vendor's extension is used (`kmipkit::vendors`) without leaving the
//! typed API.

mod common;

use std::env;
use std::process::ExitCode;

use kmipkit::client::WithAttributes;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{CertificateType, CryptographicAlgorithm, CryptographicUsageMask, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::vendors::cosmian;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    let code = run();
    if code != ExitCode::SUCCESS && env::var("KMIP_VENDOR").is_err() {
        eprintln!(
            "note: Cosmian KMS reads the subject from a structure of its own: set KMIP_VENDOR=cosmian"
        );
    }
    code
}

fn run() -> ExitCode {
    common::run(|client| {
        let pair = client
            .create_key_pair(CryptographicAlgorithm::Rsa, 2048)
            .usage(
                CryptographicUsageMask::SIGN | CryptographicUsageMask::CERTIFICATE_SIGN,
                CryptographicUsageMask::VERIFY,
            )
            .send()?;
        let (private, public) = (
            pair.private_key_unique_identifier,
            pair.public_key_unique_identifier,
        );
        let mut made = Vec::new();
        let result = example(client, &private, &public, &mut made);
        for id in made.iter().chain([&private, &public]) {
            common::retire(client, id);
        }
        result
    })
}

fn example(
    client: &mut Client,
    private: &Identifier,
    public: &Identifier,
    made: &mut Vec<Identifier>,
) -> Result<(), Error> {
    client.activate(private).send()?;
    client.activate(public).send()?;
    let common_name = common::unique_name("certificate");

    // Certify the public key. Without an issuer, the certificate is signed
    // with the private key of the same pair: self-signed.
    let call = client.certify(public);
    let call = if env::var("KMIP_VENDOR").as_deref() == Ok("cosmian") {
        call.extension_attribute(cosmian_subject(&common_name))
    } else {
        // KMIP 2.x: the subject is one attribute per field.
        call.attribute(Attribute::CertificateType(CertificateType::X509.into()))
            .attribute(Attribute::CertificateSubjectCn(common_name.clone()))
            .attribute(Attribute::CertificateSubjectO("Example".into()))
            .attribute(Attribute::CertificateSubjectC("ES".into()))
    };
    let certificate = call.send()?.unique_identifier;
    made.push(certificate.clone());
    println!("issued certificate {certificate}");

    // A certificate is a managed object like a key: Get returns it, in DER.
    let got = client.get(&certificate).send()?;
    let ManagedObject::Certificate(object) = got.object else {
        panic!("{certificate} is not a certificate");
    };
    println!("{}", pem(&object.certificate_value));
    Ok(())
}

/// The subject as Cosmian KMS 5.30.0 reads it: every field of its
/// *Certificate Attributes* structure, the empty ones too.
fn cosmian_subject(common_name: &str) -> Ttlv {
    let text = |tag: Tag, value: &str| Ttlv::new(tag, Value::TextString(value.into()));
    let fields = [
        (Tag::CertificateSubjectCn, common_name),
        (Tag::CertificateSubjectO, "Example"),
        (Tag::CertificateSubjectOu, ""),
        (Tag::CertificateSubjectEmail, ""),
        (Tag::CertificateSubjectC, "ES"),
        (Tag::CertificateSubjectSt, ""),
        (Tag::CertificateSubjectL, ""),
        (Tag::CertificateSubjectUid, ""),
        (Tag::CertificateSubjectSerialNumber, ""),
        (Tag::CertificateSubjectTitle, ""),
        (Tag::CertificateSubjectDc, ""),
        (Tag::CertificateSubjectDnQualifier, ""),
        (Tag::CertificateIssuerCn, ""),
        (Tag::CertificateIssuerO, ""),
        (Tag::CertificateIssuerOu, ""),
        (Tag::CertificateIssuerEmail, ""),
        (Tag::CertificateIssuerC, ""),
        (Tag::CertificateIssuerSt, ""),
        (Tag::CertificateIssuerL, ""),
        (Tag::CertificateIssuerUid, ""),
        (Tag::CertificateIssuerSerialNumber, ""),
        (Tag::CertificateIssuerTitle, ""),
        (Tag::CertificateIssuerDc, ""),
        (Tag::CertificateIssuerDnQualifier, ""),
    ];
    let fields = fields.map(|(tag, value)| text(tag, value)).to_vec();
    cosmian::Tag::CertificateAttributes.structure(fields)
}

/// DER bytes as a PEM certificate.
fn pem(der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut base64 = String::new();
    for chunk in der.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let group = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for position in 0..4 {
            let index = (group >> (18 - 6 * position)) & 0x3F;
            base64.push(if position <= chunk.len() {
                ALPHABET[index as usize] as char
            } else {
                '='
            });
        }
    }
    let lines: Vec<&str> = base64
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        lines.join("\n")
    )
}
