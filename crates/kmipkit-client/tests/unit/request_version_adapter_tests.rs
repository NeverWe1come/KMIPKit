use kmipkit_protocol::{ProtocolVersion, UniqueIdentifier};
use kmipkit_ttlv::{Item, RawTag, Structure, Value};

use crate::request_version_adapter::adapt_request_payload;

const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const PRIVATE_KEY_UNIQUE_IDENTIFIER: u32 = 0x0042_0066;
const RE_KEY_KEY_PAIR: u32 = 0x0000_001D;
const QUERY: u32 = 0x0000_0018;
const REVOKE: u32 = 0x0000_0013;
const OBJECT_GROUPS: u32 = 0x0042_0166;
const KEY_WRAPPING_SPECIFICATION: u32 = 0x0042_0047;
const ENCRYPTION_KEY_INFORMATION: u32 = 0x0042_0036;
const ATTRIBUTE_NAME: u32 = 0x0042_000A;
const ATTRIBUTE_REFERENCE: u32 = 0x0042_013B;
const ACTIVATE: u32 = 0x0000_0012;
const LOCATE: u32 = 0x0000_0008;
const OFFSET: u32 = 0x0042_0050;

fn item(raw_tag: u32, value: Value) -> Item {
    Item::new(RawTag::new(raw_tag).unwrap().try_checked().unwrap(), value).unwrap()
}

fn payload(items: Vec<Item>) -> Structure {
    let mut structure = Structure::new();
    for item in items {
        structure.try_push(item).unwrap();
    }
    structure
}

fn first(structure: &Structure) -> (u32, Option<UniqueIdentifier>) {
    let child = &structure.view().children()[0];
    (child.tag().raw(), UniqueIdentifier::from_item(child))
}

#[test]
fn kmip_3_0_makes_omitted_required_identifier_an_explicit_id_placeholder() {
    let adapted =
        adapt_request_payload(ACTIVATE, &Structure::new(), ProtocolVersion::V3_0).unwrap();
    assert_eq!(
        first(&adapted),
        (UNIQUE_IDENTIFIER, Some(UniqueIdentifier::id_placeholder()))
    );
    let unchanged =
        adapt_request_payload(ACTIVATE, &Structure::new(), ProtocolVersion::V2_1).unwrap();
    assert!(unchanged.view().children().is_empty());
    let not_required =
        adapt_request_payload(LOCATE, &Structure::new(), ProtocolVersion::V3_0).unwrap();
    assert!(not_required.view().children().is_empty());
}

#[test]
fn text_identifiers_use_the_encoding_of_the_target_version() {
    let text = payload(vec![item(
        UNIQUE_IDENTIFIER,
        Value::text_string("k".into()),
    )]);
    let adapted = adapt_request_payload(ACTIVATE, &text, ProtocolVersion::V3_0).unwrap();
    assert_eq!(
        first(&adapted).1,
        Some(UniqueIdentifier::Identifier("k".into()))
    );
    let identifier = payload(vec![item(UNIQUE_IDENTIFIER, Value::identifier("k".into()))]);
    let adapted = adapt_request_payload(ACTIVATE, &identifier, ProtocolVersion::V2_1).unwrap();
    assert_eq!(
        first(&adapted).1,
        Some(UniqueIdentifier::TextString("k".into()))
    );
}

#[test]
fn kmip_3_0_key_wrapping_specification_uses_attribute_reference_and_reference() {
    const GET: u32 = 0x0000_000A;
    let information = payload(vec![item(
        UNIQUE_IDENTIFIER,
        Value::text_string("wrap".into()),
    )]);
    let specification = payload(vec![
        item(0x0042_009E, Value::enumeration(1)),
        item(ENCRYPTION_KEY_INFORMATION, Value::structure(information)),
        item(ATTRIBUTE_NAME, Value::text_string("Name".into())),
    ]);
    let request = payload(vec![
        item(UNIQUE_IDENTIFIER, Value::text_string("k".into())),
        item(KEY_WRAPPING_SPECIFICATION, Value::structure(specification)),
    ]);
    let adapted = adapt_request_payload(GET, &request, ProtocolVersion::V3_0).unwrap();
    let wrapped = adapted.view().children()[1].as_structure().unwrap();
    assert_eq!(wrapped.children()[2].tag().raw(), ATTRIBUTE_REFERENCE);
    let key_information = wrapped.children()[1].as_structure().unwrap();
    assert_eq!(
        UniqueIdentifier::from_item(&key_information.children()[0]),
        Some(UniqueIdentifier::Reference("wrap".into()))
    );

    let unchanged = adapt_request_payload(GET, &request, ProtocolVersion::V2_1).unwrap();
    let wrapped = unchanged.view().children()[1].as_structure().unwrap();
    assert_eq!(wrapped.children()[2].tag().raw(), ATTRIBUTE_NAME);
}

#[test]
fn query_object_groups_is_only_sent_under_kmip_2_1() {
    let request = payload(vec![
        item(0x0042_0074, Value::enumeration(1)),
        item(OBJECT_GROUPS, Value::structure(Structure::new())),
    ]);
    assert!(adapt_request_payload(QUERY, &request, ProtocolVersion::V2_1).is_ok());
    for version in [ProtocolVersion::V2_0, ProtocolVersion::V3_0] {
        assert!(adapt_request_payload(QUERY, &request, version).is_err());
    }
}

#[test]
fn revoke_without_reason_is_only_sent_under_kmip_3_0() {
    let request = payload(vec![item(
        UNIQUE_IDENTIFIER,
        Value::text_string("k".into()),
    )]);
    assert!(adapt_request_payload(REVOKE, &request, ProtocolVersion::V3_0).is_ok());
    assert!(adapt_request_payload(REVOKE, &request, ProtocolVersion::V2_1).is_err());
}

#[test]
fn kmip_2_rejects_reference_identifiers() {
    let reference = payload(vec![item(UNIQUE_IDENTIFIER, Value::reference("k".into()))]);
    assert!(adapt_request_payload(ACTIVATE, &reference, ProtocolVersion::V2_1).is_err());
}

#[test]
fn kmip_3_0_re_key_key_pair_uses_unique_identifier() {
    let request = payload(vec![
        item(
            PRIVATE_KEY_UNIQUE_IDENTIFIER,
            Value::text_string("pk".into()),
        ),
        item(OFFSET, Value::interval(10)),
    ]);
    let adapted = adapt_request_payload(RE_KEY_KEY_PAIR, &request, ProtocolVersion::V3_0).unwrap();
    assert_eq!(
        first(&adapted),
        (
            UNIQUE_IDENTIFIER,
            Some(UniqueIdentifier::Identifier("pk".into()))
        )
    );
    assert_eq!(adapted.view().children().len(), 2);

    let omitted = payload(vec![item(OFFSET, Value::interval(10))]);
    let adapted = adapt_request_payload(RE_KEY_KEY_PAIR, &omitted, ProtocolVersion::V3_0).unwrap();
    assert_eq!(
        first(&adapted),
        (UNIQUE_IDENTIFIER, Some(UniqueIdentifier::id_placeholder()))
    );

    let kmip_2 = payload(vec![item(
        PRIVATE_KEY_UNIQUE_IDENTIFIER,
        Value::text_string("pk".into()),
    )]);
    let adapted = adapt_request_payload(RE_KEY_KEY_PAIR, &kmip_2, ProtocolVersion::V2_1).unwrap();
    assert_eq!(
        first(&adapted),
        (
            PRIVATE_KEY_UNIQUE_IDENTIFIER,
            Some(UniqueIdentifier::TextString("pk".into()))
        )
    );
}
