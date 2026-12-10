//! `extension_names`: how a vendor's own items are written. KMIP gives
//! them no name, so no request of KMIP alone shows whether a server reads
//! them by name or in hexadecimal; only a request with an item of the
//! vendor does, and only for a vendor whose items the probe knows how to
//! use (`--vendor`).
//!
//! INTEROP (2026-12-10, Cosmian KMS 5.30.0): Cosmian KMS reads the subject
//! of a certificate from its own structure *Certificate Attributes* (tag
//! 0x540001), and over JSON reads that structure only when its tag is
//! written by name: written in hexadecimal it is ignored, and the
//! certificate is made without the subject (D5 of
//! docs/interop/cosmian-kms-5.30.0-discrepancies.md). Nothing is refused,
//! so no request that creates nothing tells the two apart: the case makes
//! a key pair and certifies its public key once per form, and reads the
//! subject of each certificate. Those objects are the probe's own and are
//! destroyed by its cleanup. Standard: the KMIP Profiles give no name to an
//! extension, and a server must read its tag in hexadecimal (KMIP Profiles
//! 2.1 §5.4.1.3 and §5.5.1.3).

use kmipkit::Version;
use kmipkit::client::ExtensionNames;
use kmipkit::profiles::Setting;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    ActivateRequest, CertifyRequest, CreateKeyPairRequest, GetRequest,
};
use kmipkit::spec::{CertificateType, CryptographicAlgorithm, CryptographicUsageMask, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::vendors::{Vendor, cosmian};

use crate::knobs::{Choice, Knob};
use crate::method::{Outcome, numbers_text};
use crate::objects::{Ledger, Place};
use crate::session::{Session, answer_of};
use crate::wire::Channel;

/// Whether the probe has a request that measures `vendor`'s items.
pub(crate) fn knows(vendor: &Vendor) -> bool {
    std::ptr::eq(vendor, &cosmian::VENDOR)
}

/// Measures `extension_names` with `vendor`'s items: in TTLV at `place`
/// first (the control), then in each of `cells` with each value.
pub(crate) fn probe(
    session: &mut Session,
    place: Place,
    cells: &[(Channel, Version, Choice)],
    ledger: &mut Ledger,
    vendor: &'static Vendor,
) -> (Outcome, Vec<usize>, Vec<String>) {
    if !knows(vendor) {
        return (
            Outcome::NotProbed(format!(
                "the probe has no request that measures the items of {}",
                vendor.product
            )),
            Vec::new(),
            Vec::new(),
        );
    }
    let mut lines = Vec::new();
    let mut evidence = Vec::new();
    let public = match key_pair(session, place, ledger) {
        Ok(public) => public,
        Err(why) => {
            return (
                Outcome::NotProbed(format!("no key pair to certify: {why}")),
                evidence,
                vec![why],
            );
        }
    };
    let control = certify(session, place, ledger, &public);
    lines.push(format!(
        "{} {} (control): {}",
        place.channel.label(),
        place.version,
        control.1
    ));
    evidence.extend(control.2.iter().copied());
    if !control.0 {
        return (
            Outcome::NotProbed(format!(
                "a certificate made in TTLV did not have the subject either: {}",
                control.1
            )),
            evidence,
            lines,
        );
    }
    let mut needed = Vec::new();
    let mut none = Vec::new();
    let mut probed = 0;
    for (channel, version, choice) in cells {
        if !Knob::ExtensionNames.applies(*channel) {
            continue;
        }
        probed += 1;
        let mut works = Vec::new();
        for value in Knob::ExtensionNames.values() {
            let at = Place {
                channel: *channel,
                version: *version,
                choice: choice.with(Knob::ExtensionNames, value),
            };
            let (ok, what, numbers) = certify(session, at, ledger, &public);
            evidence.extend(numbers.iter().copied());
            lines.push(format!(
                "{} {} with {}: {} ({})",
                channel.label(),
                version,
                value.value(),
                if ok { "works" } else { "refused" },
                what
            ));
            works.push((value, ok));
        }
        let place = format!("{} {}", channel.label(), version);
        match (works[0].1, works[1].1) {
            (true, _) => {}
            (false, true) => needed.push(place),
            (false, false) => none.push(place),
        }
    }
    evidence.sort_unstable();
    evidence.dedup();
    let outcome = if !none.is_empty() {
        Outcome::NoValueWorks
    } else if probed == 0 {
        Outcome::NotProbed("no channel in JSON or XML answered".into())
    } else if needed.is_empty() {
        Outcome::StandardWorks
    } else {
        Outcome::Needs(Setting::ExtensionNames(ExtensionNames::ByName).value())
    };
    (outcome, evidence, lines)
}

/// An RSA key pair of 2048 bits, both keys activated, with two names of
/// the ledger: the public key.
fn key_pair(session: &mut Session, place: Place, ledger: &mut Ledger) -> Result<String, String> {
    let private_name = ledger.reserve()?;
    let public_name = match ledger.reserve() {
        Ok(name) => name,
        Err(why) => {
            ledger.unused(&private_name);
            return Err(why);
        }
    };
    let request = CreateKeyPairRequest {
        common_attributes: Some(vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
            Attribute::CryptographicLength(2048),
        ]),
        private_key_attributes: Some(vec![
            Attribute::Name(Name::new(private_name.clone())),
            Attribute::CryptographicUsageMask(
                CryptographicUsageMask::SIGN | CryptographicUsageMask::CERTIFICATE_SIGN,
            ),
        ]),
        public_key_attributes: Some(vec![
            Attribute::Name(Name::new(public_name.clone())),
            Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY),
        ]),
        ..CreateKeyPairRequest::default()
    };
    let what = format!("Create Key Pair (RSA 2048, named {private_name} and {public_name})");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    let pair = match result {
        Ok(pair) => pair,
        Err(error) => {
            ledger.not_made(&error, &private_name);
            ledger.not_made(&error, &public_name);
            return Err(format!(
                "Create Key Pair (#{number}): {}",
                answer_of(&error).describe()
            ));
        }
    };
    let private = pair.private_key_unique_identifier.to_string();
    let public = pair.public_key_unique_identifier.to_string();
    // Both before anything else: each is an object to destroy.
    let recorded = [
        (
            &private,
            &private_name,
            "the private key of an RSA key pair",
        ),
        (&public, &public_name, "the public key of an RSA key pair"),
    ]
    .map(|(id, name, what)| ledger.record(id, name, what));
    recorded.into_iter().collect::<Result<(), String>>()?;
    for id in [&private, &public] {
        let request = ActivateRequest {
            unique_identifier: Some(id.clone().into()),
        };
        let what = format!("Activate ({id}, the probe's own)");
        let (number, result) = session.send(
            place.channel,
            place.version,
            &what,
            &place.choice.forms(place.channel),
            &request,
            place.choice.settings(),
            false,
        );
        if let Err(error) = result {
            return Err(format!(
                "Activate (#{number}): {}",
                answer_of(&error).describe()
            ));
        }
    }
    Ok(public)
}

/// Certifies `public` at `place`, the subject in Cosmian's structure with
/// a common name of the ledger, and reads the certificate: whether its
/// subject has that name, what happened, and the numbers of the requests.
fn certify(
    session: &mut Session,
    place: Place,
    ledger: &mut Ledger,
    public: &str,
) -> (bool, String, Vec<usize>) {
    let name = match ledger.reserve() {
        Ok(name) => name,
        Err(why) => return (false, why, Vec::new()),
    };
    let request = CertifyRequest {
        unique_identifier: Some(public.to_string().into()),
        attributes: Some(vec![
            Attribute::CertificateType(CertificateType::X509.into()),
            Attribute::Name(Name::new(name.clone())),
            subject(&name),
        ]),
        ..CertifyRequest::default()
    };
    let what = format!("Certify ({public}; the subject in Certificate Attributes, CN {name})");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    let certificate = match result {
        Ok(response) => response.unique_identifier.to_string(),
        Err(error) => {
            ledger.not_made(&error, &name);
            return (
                false,
                format!("#{number}: {}", answer_of(&error).describe()),
                vec![number],
            );
        }
    };
    if let Err(why) = ledger.record(&certificate, &name, "a certificate") {
        return (false, why, vec![number]);
    }
    // A certificate is public: reading it is not reading key material.
    let request = GetRequest {
        unique_identifier: Some(certificate.clone().into()),
        ..GetRequest::default()
    };
    let what = format!("Get ({certificate}, the probe's own certificate)");
    let (read, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    let numbers = vec![number, read];
    let object = match result {
        Ok(response) => response.object,
        Err(error) => {
            return (
                false,
                format!("#{read}: {}", answer_of(&error).describe()),
                numbers,
            );
        }
    };
    let ManagedObject::Certificate(certificate) = &object else {
        return (false, format!("#{read}: not a certificate"), numbers);
    };
    let common_names: Vec<String> = openssl::x509::X509::from_der(&certificate.certificate_value)
        .map(|parsed| {
            parsed
                .subject_name()
                .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                .map(|entry| String::from_utf8_lossy(entry.data().as_slice()).into_owned())
                .collect()
        })
        .unwrap_or_default();
    let has = common_names.contains(&name);
    let what = if has {
        format!("the subject has CN {name} ({})", numbers_text(&numbers))
    } else {
        format!(
            "the subject does not have CN {name}: {} ({})",
            if common_names.is_empty() {
                "it has no CN".to_string()
            } else {
                format!("it has CN {}", common_names.join(", "))
            },
            numbers_text(&numbers)
        )
    };
    (has, what, numbers)
}

/// The subject inside the structure Cosmian KMS reads: *Certificate
/// Attributes*, with every field it has, those not used empty (as
/// `kmipkit-verify` sends it).
fn subject(common_name: &str) -> Attribute {
    let text = |tag: Tag, value: &str| Ttlv::new(tag, Value::TextString(value.into()));
    let mut fields = vec![
        text(Tag::CertificateSubjectCn, common_name),
        text(Tag::CertificateSubjectO, "KMIPKit probe"),
    ];
    for tag in [
        Tag::CertificateSubjectOu,
        Tag::CertificateSubjectEmail,
        Tag::CertificateSubjectC,
        Tag::CertificateSubjectSt,
        Tag::CertificateSubjectL,
        Tag::CertificateSubjectUid,
        Tag::CertificateSubjectSerialNumber,
        Tag::CertificateSubjectTitle,
        Tag::CertificateSubjectDc,
        Tag::CertificateSubjectDnQualifier,
        Tag::CertificateIssuerCn,
        Tag::CertificateIssuerO,
        Tag::CertificateIssuerOu,
        Tag::CertificateIssuerEmail,
        Tag::CertificateIssuerC,
        Tag::CertificateIssuerSt,
        Tag::CertificateIssuerL,
        Tag::CertificateIssuerUid,
        Tag::CertificateIssuerSerialNumber,
        Tag::CertificateIssuerTitle,
        Tag::CertificateIssuerDc,
        Tag::CertificateIssuerDnQualifier,
    ] {
        fields.push(text(tag, ""));
    }
    Attribute::Other(cosmian::Tag::CertificateAttributes.structure(fields))
}
