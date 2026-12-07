//! The encoding examples of KMIP Profiles §5.4.1 (XML) and §5.5.1 (JSON),
//! identical in 2.0, 2.1 and 3.0, copied verbatim. Every spelling of an example
//! must decode to the same item, and that item must round-trip.

use kmipkit::codec::{json, xml};
use kmipkit::spec::Tag;
use kmipkit::ttlv::{TagId, Ttlv, Value};

/// 2001-01-01T10:00:00+10:00, the date of the Profiles examples.
const EXAMPLE_DATE: i64 = 978_307_200;

fn vendor(raw: u32) -> TagId {
    TagId::new(raw).unwrap()
}

fn check(xml_forms: &[&str], json_forms: &[&str], expected: Ttlv) {
    for text in xml_forms {
        assert_eq!(xml::decode(text).as_ref(), Ok(&expected), "{text}");
    }
    for text in json_forms {
        assert_eq!(json::decode(text).as_ref(), Ok(&expected), "{text}");
    }
    assert_eq!(
        xml::decode(&xml::encode(&expected).unwrap()),
        Ok(expected.clone())
    );
    assert_eq!(
        json::decode(&json::encode(&expected).unwrap()),
        Ok(expected)
    );
}

#[test]
fn tags() {
    check(
        &[
            r#"<TTLV tag="0x420001" name="ActivationDate" type="DateTime" value="2001-01-01T10:00:00+10:00"/>"#,
            r#"<TTLV tag="0x420001" type="DateTime" value="2001-01-01T10:00:00+10:00"/>"#,
            r#"<ActivationDate type="DateTime" value="2001-01-01T10:00:00+10:00"/>"#,
            r#"<ActivationDate xmlns="urn:oasis:tc:kmip:xmlns" type="DateTime" value="2001-01-01T10:00:00+10:00"/>"#,
        ],
        &[
            r#"{"tag": "ActivationDate", "type":"DateTime", "value":"2001-01-01T10:00:00+10:00"}"#,
            r#"{"tag": "0x420001", "type":"DateTime", "value":"2001-01-01T10:00:00+10:00"}"#,
        ],
        Ttlv::new(Tag::ActivationDate, Value::DateTime(EXAMPLE_DATE)),
    );
    check(
        &[
            r#"<TTLV tag="0x54FFFF" name="SomeExtension" type="DateTime" value="2001-01-01T10:00:00+10:00"/>"#,
        ],
        &[],
        Ttlv::new(vendor(0x54_FFFF), Value::DateTime(EXAMPLE_DATE)),
    );
    check(
        &[],
        &[r#"{"tag": "0x54FFFF", "name":"SomeExtension", "type":"Integer", "value":"0x00000001"}"#],
        Ttlv::new(vendor(0x54_FFFF), Value::Integer(1)),
    );
    check(
        &[r#"<IVCounterNonce type="ByteString" value="a1b2c3d4"/>"#],
        &[r#"{"tag": "IVCounterNonce", "type":"ByteString", "value":"a1b2c3d4"}"#],
        Ttlv::new(
            Tag::IvCounterNonce,
            Value::ByteString(vec![0xA1, 0xB2, 0xC3, 0xD4]),
        ),
    );
    check(
        &[
            r#"<TTLV tag="0x545352" name="SomeExtension" type="TextString" value="This is an extension"/>"#,
        ],
        &[r#"{"tag": "0x545352", "type":"TextString", "value":"This is an extension"}"#],
        Ttlv::new(
            vendor(0x54_5352),
            Value::TextString("This is an extension".into()),
        ),
    );
}

/// Names this library cannot resolve: a KMIP 1.x tag removed in 2.0, and an
/// extension known only by name (the Profiles allow such names, but the
/// receiver must know their numbers).
#[test]
fn unknown_tag_names_are_errors() {
    assert!(xml::decode(r#"<PrivateKeyTemplateAttribute type="Structure"/>"#).is_err());
    assert!(
        json::decode(r#"{"tag": "PrivateKeyTemplateAttribute", "type":"Structure", "value":[]}"#)
            .is_err()
    );
    assert!(
        xml::decode(r#"<WELL_KNOWN_EXTENSION type="TextString" value="This is an extension"/>"#)
            .is_err()
    );
    assert!(json::decode(r#"{"tag": "WELL_KNOWN_EXTENSION", "type":"TextString", "value":"This is an extension"}"#).is_err());
}

#[test]
fn structure() {
    check(
        &[
            "<ProtocolVersion type=\"Structure\">\n  <ProtocolVersionMajor type=\"Integer\" value=\"1\"/>\n  <ProtocolVersionMinor type=\"Integer\" value=\"0\"/>\n</ProtocolVersion>",
            "<ProtocolVersion>\n  <ProtocolVersionMajor type=\"Integer\" value=\"1\"/>\n  <ProtocolVersionMinor type=\"Integer\" value=\"0\"/>\n</ProtocolVersion>",
        ],
        &[],
        Ttlv::structure(
            Tag::ProtocolVersion,
            vec![
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(1)),
                Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(0)),
            ],
        ),
    );
    // The JSON examples repeat ProtocolVersionMajor; kept as published.
    check(
        &[],
        &[
            "{\"tag\": \"ProtocolVersion\", \"type\":\"Structure\", \"value\":[\n  {\"tag\": \"ProtocolVersionMajor\", \"type\":\"Integer\", \"value\":1},\n  {\"tag\": \"ProtocolVersionMajor\", \"type\":\"Integer\", \"value\":0}\n]}",
            "{\"tag\": \"ProtocolVersion\", \"value\":[\n  {\"tag\": \"ProtocolVersionMajor\", \"type\":\"Integer\", \"value\":1},\n   {\"tag\": \"ProtocolVersionMajor\", \"type\":\"Integer\", \"value\":0}\n]}",
        ],
        Ttlv::structure(
            Tag::ProtocolVersion,
            vec![
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(1)),
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(0)),
            ],
        ),
    );
}

#[test]
fn integer_and_masks() {
    check(
        &[r#"<BatchCount type="Integer" value="10"/>"#],
        &[
            r#"{"tag": "BatchCount", "type":"Integer", "value":10}"#,
            r#"{"tag": "BatchCount", "type":"Integer", "value":"0x0000000A"}"#,
        ],
        Ttlv::new(Tag::BatchCount, Value::Integer(10)),
    );
    check(
        &[
            r#"<CryptographicUsageMask type="Integer" value="0x0000100c"/>"#,
            r#"<CryptographicUsageMask type="Integer" value="Encrypt Decrypt CertificateSign"/>"#,
            r#"<CryptographicUsageMask type="Integer" value="CertificateSign 0x00000004 0x0000008"/>"#,
            r#"<CryptographicUsageMask type="Integer" value="CertificateSign 0x0000000c"/>"#,
        ],
        &[
            r#"{"tag": "CryptographicUsageMask", "type":"Integer", "value": "0x0000100c"}"#,
            r#"{"tag": "CryptographicUsageMask", "type":"Integer", "value": "Encrypt|Decrypt|CertificateSign"}"#,
            r#"{"tag": "CryptographicUsageMask", "type":"Integer", "value": "CertificateSign|0x00000004|0x0000008"}"#,
            r#"{"tag": "CryptographicUsageMask", "type":"Integer", "value": "CertificateSign|0x0000000c"}"#,
        ],
        Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(0x100C)),
    );
}

#[test]
fn long_integer() {
    check(
        &[r#"<x540001 type="LongInteger" value="-2"/>"#],
        &[
            r#"{"tag": "0x540001", "type":"LongInteger", "value":"0xfffffffffffffffe"}"#,
            r#"{"tag": "0x540001", "type":"LongInteger", "value":-2}"#,
        ],
        Ttlv::new(vendor(0x54_0001), Value::LongInteger(-2)),
    );
    check(
        &[r#"<UsageLimitsCount type="LongInteger" value="1152921504606846976"/>"#],
        &[r#"{"tag": "UsageLimitsCount", "type":"LongInteger", "value":"0x1000000000000000"}"#],
        Ttlv::new(Tag::UsageLimitsCount, Value::LongInteger(1 << 60)),
    );
    assert_eq!(
        json::encode(&Ttlv::new(
            Tag::UsageLimitsCount,
            Value::LongInteger(1 << 60)
        ))
        .unwrap(),
        r#"{"tag":"UsageLimitsCount","type":"LongInteger","value":"0x1000000000000000"}"#
    );
}

#[test]
fn big_integer() {
    check(
        &[r#"<X type="BigInteger" value="0000000000000000"/>"#],
        &[
            r#"{"tag": "X", "type":"BigInteger", "value":0}"#,
            r#"{"tag": "X", "type":"BigInteger", "value":"0x0000000000000000"}"#,
        ],
        Ttlv::new(Tag::X, Value::BigInteger(vec![0; 8])),
    );
}

#[test]
fn enumeration() {
    check(
        &[
            r#"<ObjectType type="Enumeration" value="0x00000002"/>"#,
            r#"<ObjectType type="Enumeration" value="SymmetricKey"/>"#,
        ],
        &[
            r#"{"tag": "0x420057", "type":"Enumeration", "value":2}"#,
            r#"{"tag": "ObjectType", "type":"Enumeration", "value":"0x00000002"}"#,
            r#"{"tag": "ObjectType", "type":"Enumeration", "value":"SymmetricKey"}"#,
        ],
        Ttlv::new(Tag::ObjectType, Value::Enumeration(2)),
    );
}

#[test]
fn boolean() {
    // The XML example is published with a typographic quote (type=”Boolean");
    // it is written here with plain quotes.
    check(
        &[r#"<BatchOrderOption type="Boolean" value="true"/>"#],
        &[
            r#"{"tag": "BatchOrderOption", "type":"Boolean", "value":true}"#,
            r#"{"tag": "BatchOrderOption", "type":"Boolean", "value":"0x0000000000000001"}"#,
        ],
        Ttlv::new(Tag::BatchOrderOption, Value::Boolean(true)),
    );
}

#[test]
fn strings() {
    check(
        &[r#"<AttributeName type="TextString" value="Cryptographic Algorithm"/>"#],
        &[r#"{"tag": "AttributeName", "type":"TextString", "value":"Cryptographic Algorithm"}"#],
        Ttlv::new(
            Tag::AttributeName,
            Value::TextString("Cryptographic Algorithm".into()),
        ),
    );
    check(
        &[r#"<MACSignature type="ByteString" value="C50F77"/>"#],
        &[r#"{"tag": "MACSignature", "type":"ByteString", "value":"C50F77"}"#],
        Ttlv::new(Tag::MacSignature, Value::ByteString(vec![0xC5, 0x0F, 0x77])),
    );
}

#[test]
fn date_time() {
    check(
        &[r#"<ArchiveDate type="DateTime" value="2001-01-01T10:00:00+10:00"/>"#],
        &[r#"{"tag": "ArchiveDate", "type":"DateTime", "value":"2001-01-01T10:00:00+10:00"} "#],
        Ttlv::new(Tag::ArchiveDate, Value::DateTime(EXAMPLE_DATE)),
    );
    // Published as the same example, but 0x3a505520 is 2001-01-01T10:00:00Z,
    // ten hours later.
    check(
        &[],
        &[r#"{"tag": "ArchiveDate", "type":"DateTime", "value":"0x000000003a505520"}"#],
        Ttlv::new(Tag::ArchiveDate, Value::DateTime(EXAMPLE_DATE + 10 * 3600)),
    );
}

#[test]
fn interval() {
    check(
        &[r#"<Offset type="Interval" value="27"/>"#],
        &[
            r#"{"tag": "Offset", "type":"Interval", "value":27}"#,
            r#"{"tag": "Offset", "type":"Interval", "value":"0x0000001b"}"#,
        ],
        Ttlv::new(Tag::Offset, Value::Interval(27)),
    );
}

#[test]
fn date_time_extended() {
    check(
        &[r#"<x540001 type="DateTimeExtended" value="2"/>"#],
        &[r#"{"tag": "0x540001", "type":"DateTimeExtended", "value":2}"#],
        Ttlv::new(vendor(0x54_0001), Value::DateTimeExtended(2)),
    );
    check(
        &[],
        &[r#"{"tag": "0x540001", "type":"DateTimeExtended", "value":"0xfffffffffffffffe"}"#],
        Ttlv::new(vendor(0x54_0001), Value::DateTimeExtended(-2)),
    );
    check(
        &[r#"<X540001 type="DateTimeExtended" value="1152921504606846976"/>"#],
        &[],
        Ttlv::new(vendor(0x54_0001), Value::DateTimeExtended(1 << 60)),
    );
}
