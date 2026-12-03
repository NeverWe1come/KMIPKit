#![cfg(test)]

//! Derived request/response vectors for OASIS KMIP v2.1 §6.1.20, Tables
//! 223–225, verifying request reference filtering and response attribute extraction.
//! These are derived structural tests; they do not claim an official OASIS case passed.

use crate::{
    AttributeReference, GetAttributesRequest, GetAttributesResponse, ResponseBatchItemView,
    ResponseMessage, ResultReason, ResultStatus, UniqueIdentifier,
};
use kmipkit_ttlv::{Item, ItemType, RawTag, Structure, Tag, Value, ValueView};

const GET_ATTRIBUTES_OPERATION: u32 = 0x0000_000B;
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const ATTRIBUTES: u32 = 0x0042_0125;
const ATTRIBUTE_REFERENCE: u32 = 0x0042_013B;
const COMMENT: u32 = 0x0042_00FD;
const CERTIFICATE_TYPE: u32 = 0x0042_001D;
const DIGITAL_SIGNATURE_ALGORITHM: u32 = 0x0042_00AE;
const OBJECT_TYPE: u32 = 0x0042_0057;
const NIST_KEY_TYPE: u32 = 0x0042_013A;
const VENDOR_ATTRIBUTE: u32 = 0x0042_0008;
const VENDOR_IDENTIFICATION: u32 = 0x0042_009D;
const ATTRIBUTE_NAME: u32 = 0x0042_000A;
const ATTRIBUTE_VALUE: u32 = 0x0042_000B;
const RESPONSE_HEADER: u32 = 0x0042_007A;
const PROTOCOL_VERSION: u32 = 0x0042_0069;
const PROTOCOL_VERSION_MAJOR: u32 = 0x0042_006A;
const PROTOCOL_VERSION_MINOR: u32 = 0x0042_006B;
const TIME_STAMP: u32 = 0x0042_0092;
const BATCH_COUNT: u32 = 0x0042_000D;
const BATCH_ITEM: u32 = 0x0042_000F;
const OPERATION: u32 = 0x0042_005C;
const RESULT_STATUS: u32 = 0x0042_007F;
const RESULT_REASON: u32 = 0x0042_007E;
const RESULT_MESSAGE: u32 = 0x0042_007D;
const RESPONSE_PAYLOAD: u32 = 0x0042_007C;
const OBJECT_IDENTIFIER: &str = "object-id-17";

fn tag(raw_tag: u32) -> Tag {
    RawTag::new(raw_tag)
        .expect("fixture tag fits the 24-bit KMIP field")
        .try_checked()
        .expect("fixture tag is assigned by the KMIP 2.1 catalog")
}

fn item(raw_tag: u32, value: Value) -> Item {
    Item::new(tag(raw_tag), value).expect("fixture item uses an allocated tag")
}

fn structure(items: impl IntoIterator<Item = Item>) -> Structure {
    let mut structure = Structure::new();
    for child in items {
        structure
            .try_push(child)
            .expect("fixture structure stays within the model depth limit");
    }
    structure
}

fn successful_payload(attributes: impl IntoIterator<Item = Item>) -> Structure {
    structure([
        item(
            UNIQUE_IDENTIFIER,
            Value::text_string(OBJECT_IDENTIFIER.to_owned()),
        ),
        item(ATTRIBUTES, Value::structure(structure(attributes))),
    ])
}

fn response_message(
    status: u32,
    reason: Option<u32>,
    result_message: Option<&str>,
    payload: Option<Structure>,
) -> ResponseMessage {
    let version = structure([
        item(PROTOCOL_VERSION_MAJOR, Value::integer(2)),
        item(PROTOCOL_VERSION_MINOR, Value::integer(1)),
    ]);
    let header = structure([
        item(PROTOCOL_VERSION, Value::structure(version)),
        item(TIME_STAMP, Value::date_time(1)),
        item(BATCH_COUNT, Value::integer(1)),
    ]);
    let mut batch = vec![
        item(OPERATION, Value::enumeration(GET_ATTRIBUTES_OPERATION)),
        item(RESULT_STATUS, Value::enumeration(status)),
    ];
    if let Some(reason) = reason {
        batch.push(item(RESULT_REASON, Value::enumeration(reason)));
    }
    if let Some(result_message) = result_message {
        batch.push(item(
            RESULT_MESSAGE,
            Value::text_string(result_message.to_owned()),
        ));
    }
    if let Some(payload) = payload {
        batch.push(item(RESPONSE_PAYLOAD, Value::structure(payload)));
    }
    let tree = structure([
        item(RESPONSE_HEADER, Value::structure(header)),
        item(BATCH_ITEM, Value::structure(structure(batch))),
    ]);
    ResponseMessage::try_from_ttlv(tree).expect("fixture is a valid KMIP 2.1 response message")
}

fn response_item(message: &ResponseMessage) -> ResponseBatchItemView<'_> {
    message
        .batch_items()
        .next()
        .expect("fixture contains one response batch item")
}

fn attribute_enumeration(attribute: &Item) -> Option<u32> {
    attribute.with_value(|value| match value {
        ValueView::Enumeration(value) => Some(*value),
        _ => None,
    })
}

#[test]
fn request_exposes_attribute_references_in_wire_order() {
    let references = vec![
        AttributeReference::tag(0x0042_002F),
        AttributeReference::name("KMIPKit.TestVendor_1", "Opaque.Attribute"),
    ];
    let request = GetAttributesRequest::try_new(None, references.clone())
        .expect("the request references are unique");

    assert_eq!(request.attribute_references(), references);
}

#[test]
fn request_follows_table_223_order_and_allows_repeated_reference_fields() {
    let request = GetAttributesRequest::try_new(
        Some(OBJECT_IDENTIFIER.to_owned()),
        [
            AttributeReference::tag(0x0042_002F),
            AttributeReference::name("KMIPKit.TestVendor_1", "Opaque.Attribute"),
        ],
    )
    .expect("the request references two distinct attributes");
    let payload = request
        .to_ttlv_payload()
        .expect("Table 223 request fields use allocated KMIP tags");
    let view = payload.view();
    let fields = view.children();

    let actual = fields
        .iter()
        .map(|field| (field.tag().raw(), field.item_type()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            (0x0042_0094, ItemType::TextString),
            (ATTRIBUTE_REFERENCE, ItemType::Enumeration),
            (ATTRIBUTE_REFERENCE, ItemType::Structure),
        ]
    );
    assert_eq!(
        fields[0].with_value(|value| match value {
            ValueView::TextString(value) => Some(value.as_bytes().to_vec()),
            _ => None,
        }),
        Some(b"object-id-17".to_vec())
    );
    assert_eq!(
        fields[1].with_value(|value| match value {
            ValueView::Enumeration(value) => Some(*value),
            _ => None,
        }),
        Some(0x0042_002F),
        "tag-form Attribute Reference carries the requested KMIP tag"
    );
    let name_fields = fields[2].with_value(|value| match value {
        ValueView::Structure(structure) => Some(
            structure
                .children()
                .iter()
                .map(|field| {
                    (
                        field.tag().raw(),
                        field.item_type(),
                        field.with_value(|value| match value {
                            ValueView::TextString(value) => Some(value.to_owned()),
                            _ => None,
                        }),
                    )
                })
                .collect::<Vec<_>>(),
        ),
        _ => None,
    });
    assert_eq!(
        name_fields,
        Some(vec![
            (
                VENDOR_IDENTIFICATION,
                ItemType::TextString,
                Some("KMIPKit.TestVendor_1".to_owned()),
            ),
            (
                ATTRIBUTE_NAME,
                ItemType::TextString,
                Some("Opaque.Attribute".to_owned()),
            ),
        ]),
        "name-form Attribute Reference contains vendor identification and attribute name"
    );
}

#[test]
fn request_preserves_optional_identifier_and_zero_or_more_reference_cardinality() {
    let request_without_identifier =
        GetAttributesRequest::try_new(None, [AttributeReference::tag(0x0042_002F)])
            .expect("Unique Identifier is optional in Table 223");
    let request_fields = request_without_identifier
        .to_ttlv_payload()
        .expect("the request payload is valid")
        .view()
        .children()
        .iter()
        .map(|field| field.tag().raw())
        .collect::<Vec<_>>();
    assert_eq!(request_fields, [0x0042_013B]);

    let request_without_identifier_or_references =
        GetAttributesRequest::try_new(None, []).expect("Table 223 permits zero references");
    let payload = request_without_identifier_or_references
        .to_ttlv_payload()
        .expect("an omitted identifier and zero references remain omitted");
    assert!(payload.view().children().is_empty());
}

#[test]
fn request_rejects_a_repeated_identical_attribute_reference() {
    assert!(
        GetAttributesRequest::try_new(
            None,
            [
                AttributeReference::tag(0x0042_002F),
                AttributeReference::tag(0x0042_002F),
            ],
        )
        .is_err(),
        "§6.1.20 forbids the same Attribute Reference more than once"
    );
}

#[test]
fn request_rejects_a_reserved_tag_form_reference_before_encoding() {
    // OASIS KMIP v2.1 §11.56 and tag allocation precedence require outbound raw tags to pass
    // the tag-allocation gate; an unknown Enumeration remains representable,
    // but a reserved Raw Tag cannot be emitted as an Item.
    let request = GetAttributesRequest::try_new(None, [AttributeReference::tag(0x0042_0009)])
        .expect("the raw tag is retained while constructing the reference");

    assert!(
        request.to_ttlv_payload().is_err(),
        "a reserved §11.56 tag cannot be encoded as an Attribute Reference"
    );
}

#[test]
fn request_preserves_an_accepted_extension_tag_form_reference() {
    // OASIS KMIP v2.1 §11.56 and tag allocation precedence allow this accepted Extension tag.
    const EXTENSION_TAG: u32 = 0x0054_0000;

    let request = GetAttributesRequest::try_new(None, [AttributeReference::tag(EXTENSION_TAG)])
        .expect("the extension raw tag is retained while constructing the reference");
    let payload = request
        .to_ttlv_payload()
        .expect("the accepted extension tag passes the §11.56 allocation gate");
    let view = payload.view();
    let fields = view.children();

    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].tag().raw(), ATTRIBUTE_REFERENCE);
    assert_eq!(
        fields[0].with_value(|value| match value {
            ValueView::Enumeration(raw_tag) => Some(*raw_tag),
            _ => None,
        }),
        Some(EXTENSION_TAG),
        "the accepted raw extension tag is encoded unchanged"
    );
}

#[test]
fn attribute_reference_preserves_unknown_raw_tag_enumeration() {
    // §5.5, Table 161 carries the tag form as an Enumeration; future or
    // extension values remain available without narrowing the raw value.
    const UNKNOWN_EXTENSION_TAG: u32 = 0x0054_0000;

    let item = item(
        ATTRIBUTE_REFERENCE,
        Value::enumeration(UNKNOWN_EXTENSION_TAG),
    );
    let decoded = AttributeReference::try_from_ttlv_item(&item)
        .expect("Table 161 tag form preserves an unknown raw Enumeration");

    assert_eq!(decoded.tag_value(), Some(UNKNOWN_EXTENSION_TAG));
    let encoded = decoded
        .to_ttlv_item()
        .expect("an accepted extension tag remains encodable");
    assert_eq!(
        encoded.with_value(|value| match value {
            ValueView::Enumeration(raw_tag) => Some(*raw_tag),
            _ => None,
        }),
        Some(UNKNOWN_EXTENSION_TAG),
        "decode and encode retain every bit of the raw tag Enumeration"
    );
}

#[test]
fn response_preserves_direct_attribute_instances_and_omits_missing_values() {
    let request = GetAttributesRequest::try_new(
        Some(OBJECT_IDENTIFIER.to_owned()),
        [AttributeReference::tag(NIST_KEY_TYPE)],
    )
    .expect("the selected Attribute References are distinct");
    assert_eq!(
        request
            .to_ttlv_payload()
            .expect("valid request")
            .view()
            .children()
            .len(),
        2
    );

    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([
            // §4.34 Table 98 permits multiple NIST Key Type instances.
            item(NIST_KEY_TYPE, Value::enumeration(1)),
            item(NIST_KEY_TYPE, Value::enumeration(2)),
        ])),
    );
    let actual = GetAttributesResponse::try_from_response_item(response_item(&message))
        .expect("Table 224 response has the required Unique Identifier and Attributes");

    assert_eq!(actual.result().status(), ResultStatus::from_raw(0));
    assert_eq!(actual.result().reason(), None);
    let attributes = actual
        .attributes()
        .expect("successful result has Attributes");

    assert_eq!(attributes.as_items().len(), 2);
    assert_eq!(
        attributes
            .as_items()
            .iter()
            .map(|attribute| (attribute.tag().raw(), attribute_enumeration(attribute)))
            .collect::<Vec<_>>(),
        [(NIST_KEY_TYPE, Some(1)), (NIST_KEY_TYPE, Some(2))]
    );
}

#[test]
fn response_without_requested_values_keeps_required_identifier_and_empty_attributes() {
    let _request = GetAttributesRequest::try_new(
        Some(OBJECT_IDENTIFIER.to_owned()),
        [AttributeReference::tag(0x0042_002F)],
    )
    .expect("the request has one Attribute Reference");
    let message = response_message(0, None, None, Some(successful_payload([])));
    let actual = GetAttributesResponse::try_from_response_item(response_item(&message))
        .expect("Table 224 requires the Unique Identifier and Attributes fields");

    assert_eq!(actual.unique_identifier(), Some("object-id-17"));
    assert!(
        actual
            .attributes()
            .expect("successful result has the required Attributes field")
            .as_items()
            .is_empty(),
        "the server returns no fabricated value when the requested attribute is absent"
    );
}

#[test]
fn response_with_no_matching_references_accepts_the_prose_required_identifier_only_form() {
    let payload = structure([item(
        UNIQUE_IDENTIFIER,
        Value::text_string(OBJECT_IDENTIFIER.to_owned()),
    )]);
    let message = response_message(0, None, None, Some(payload));

    let actual = GetAttributesResponse::try_from_response_item(response_item(&message))
        .expect("§6.1.20 prose permits only Unique Identifier when no requested value exists");

    assert_eq!(actual.unique_identifier(), Some("object-id-17"));
    assert!(
        actual.attributes().is_none(),
        "the absent Attributes field remains distinct from a present empty Structure"
    );
}

#[test]
fn response_without_references_preserves_the_full_direct_attribute_set_in_order() {
    let request = GetAttributesRequest::try_new(None, [])
        .expect("Table 223 allows no Attribute Reference to request all attributes");
    assert!(
        request
            .to_ttlv_payload()
            .expect("valid request")
            .view()
            .children()
            .is_empty()
    );

    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([
            item(OBJECT_TYPE, Value::enumeration(3)),
            // §4.18 Table 63 assigns Date-Time to Deactivation Date.
            item(0x0042_002F, Value::date_time(7)),
            // §4.34 Table 98 allows repeated NIST Key Type values.
            item(NIST_KEY_TYPE, Value::enumeration(3)),
            item(NIST_KEY_TYPE, Value::enumeration(4)),
        ])),
    );
    let actual = GetAttributesResponse::try_from_response_item(response_item(&message))
        .expect("all direct attributes are valid Table 224 response members");
    let debug = format!("{actual:?}");
    assert!(debug.contains("GetAttributesResponse"));
    let attributes = actual
        .attributes()
        .expect("successful result has Attributes");

    assert_eq!(
        attributes
            .as_items()
            .iter()
            .map(|attribute| (attribute.tag().raw(), attribute.item_type()))
            .collect::<Vec<_>>(),
        [
            (OBJECT_TYPE, ItemType::Enumeration),
            (0x0042_002F, ItemType::DateTime),
            (NIST_KEY_TYPE, ItemType::Enumeration),
            (NIST_KEY_TYPE, ItemType::Enumeration),
        ]
    );
}

#[test]
fn response_rejects_repeated_unconditional_single_instance_attributes() {
    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([
            item(COMMENT, Value::text_string("first".to_owned())),
            item(COMMENT, Value::text_string("second".to_owned())),
        ])),
    );

    let result = GetAttributesResponse::try_from_response_item(response_item(&message));
    assert!(
        result.is_err(),
        "KMIP v2.1 §4 and Comment Table 46 make Comment single-instance"
    );
}

#[test]
fn response_rejects_repeated_digital_signature_algorithm_for_x509_certificate() {
    // Table 72 permits repeated Digital Signature Algorithm only for PGP keys;
    // it is single-instance for X.509 certificates when that context is present.
    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([
            item(OBJECT_TYPE, Value::enumeration(1)),
            item(CERTIFICATE_TYPE, Value::enumeration(1)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(1)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(2)),
        ])),
    );

    let result = GetAttributesResponse::try_from_response_item(response_item(&message));
    assert!(
        result.is_err(),
        "Table 72 forbids duplicate values for an X.509 certificate"
    );
}

#[test]
fn response_preserves_repeated_digital_signature_algorithm_for_pgp_key() {
    // Table 72 permits multiple instances for PGP keys.
    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([
            item(OBJECT_TYPE, Value::enumeration(9)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(1)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(2)),
        ])),
    );

    let response = GetAttributesResponse::try_from_response_item(response_item(&message))
        .expect("Table 72 permits repeated DSA values for PGP keys");
    assert_eq!(
        response
            .attributes()
            .expect("successful response has Attributes")
            .len(),
        3
    );
}

#[test]
fn response_preserves_conditional_digital_signature_algorithm_without_context() {
    // Table 72's Certificate branch is undecidable without Certificate Type;
    // the generic typed response preserves values without inferring X.509.
    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([
            item(OBJECT_TYPE, Value::enumeration(1)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(1)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(2)),
        ])),
    );

    let response = GetAttributesResponse::try_from_response_item(response_item(&message))
        .expect("Table 72 multiplicity is undecidable without Certificate Type");
    assert_eq!(
        response
            .attributes()
            .expect("successful response has Attributes")
            .len(),
        3
    );
}

#[test]
fn response_does_not_infer_pgp_key_multiplicity_from_certificate_type() {
    // Table 41 scopes Certificate Type to Certificate objects. Table 72
    // permits repeated DSA only for PGP Key Object Type, not PGP Certificates.
    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([
            item(OBJECT_TYPE, Value::enumeration(1)),
            item(CERTIFICATE_TYPE, Value::enumeration(2)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(1)),
            item(DIGITAL_SIGNATURE_ALGORITHM, Value::enumeration(2)),
        ])),
    );

    let response = GetAttributesResponse::try_from_response_item(response_item(&message))
        .expect("the generic response preserves unresolved Table 72 multiplicity");
    assert_eq!(
        response
            .attributes()
            .expect("successful response has Attributes")
            .len(),
        4
    );
}

#[test]
fn response_preserves_every_table_225_failure_reason_status_and_message() {
    // Table 225: Invalid Attribute, Object Not Found, Attestation Failed,
    // Attestation Required, Feature Not Supported, Invalid Field, Invalid
    // Message, Operation Not Supported, Permission Denied, Response Too Large.
    let table_225_reasons = [0x2C, 0x37, 0x15, 0x14, 0x08, 0x07, 0x04, 0x05, 0x0C, 0x02];

    for expected_reason in table_225_reasons {
        let message = response_message(
            1,
            Some(expected_reason),
            Some("Get Attributes rejected by server"),
            None,
        );
        let actual = GetAttributesResponse::try_from_response_item(response_item(&message))
            .expect("Table 225 operation failures retain their common KMIP result");

        assert_eq!(actual.result().status(), ResultStatus::from_raw(1));
        assert_eq!(
            actual.result().reason(),
            Some(ResultReason::from_raw(expected_reason))
        );
        assert_eq!(
            actual.result().message().map(crate::ResultMessage::as_str),
            Some("Get Attributes rejected by server")
        );
        assert!(actual.attributes().is_none());
    }
}

#[test]
fn response_rejects_payloads_missing_required_fields_or_violating_table_224_shape() {
    let malformed_payloads = [
        Structure::new(),
        structure([item(ATTRIBUTES, Value::structure(Structure::new()))]),
        structure([
            item(UNIQUE_IDENTIFIER, Value::byte_string(vec![17])),
            item(ATTRIBUTES, Value::structure(Structure::new())),
        ]),
        structure([
            item(
                UNIQUE_IDENTIFIER,
                Value::text_string(OBJECT_IDENTIFIER.to_owned()),
            ),
            item(ATTRIBUTES, Value::integer(17)),
        ]),
        structure([
            item(ATTRIBUTES, Value::structure(Structure::new())),
            item(
                UNIQUE_IDENTIFIER,
                Value::text_string(OBJECT_IDENTIFIER.to_owned()),
            ),
        ]),
        structure([
            item(
                UNIQUE_IDENTIFIER,
                Value::text_string(OBJECT_IDENTIFIER.to_owned()),
            ),
            item(ATTRIBUTES, Value::structure(Structure::new())),
            item(ATTRIBUTES, Value::structure(Structure::new())),
        ]),
        structure([
            item(
                UNIQUE_IDENTIFIER,
                Value::text_string(OBJECT_IDENTIFIER.to_owned()),
            ),
            item(
                UNIQUE_IDENTIFIER,
                Value::text_string(OBJECT_IDENTIFIER.to_owned()),
            ),
            item(ATTRIBUTES, Value::structure(Structure::new())),
        ]),
    ];
    for payload in malformed_payloads {
        let message = response_message(0, None, None, Some(payload));
        assert!(
            GetAttributesResponse::try_from_response_item(response_item(&message)).is_err(),
            "only one Unique Identifier followed by an optional Attributes Structure is accepted"
        );
    }
}

#[test]
fn response_rejects_vendor_attribute_fields_outside_table_150_order() {
    // OASIS KMIP v2.1 §4.60, Table 150 lists Vendor Identification, Attribute
    // Name, then Attribute Value. Section 10.1.2 requires Structure fields to
    // appear in their defined order; §8 states the general field-order rule.
    let out_of_order_vendor_attribute = item(
        VENDOR_ATTRIBUTE,
        Value::structure(structure([
            item(
                ATTRIBUTE_NAME,
                Value::text_string("Opaque.Attribute".to_owned()),
            ),
            item(
                VENDOR_IDENTIFICATION,
                Value::text_string("KMIPKit.TestVendor_1".to_owned()),
            ),
            item(ATTRIBUTE_VALUE, Value::byte_string(vec![0, 0x80, 0xff])),
        ])),
    );
    let message = response_message(
        0,
        None,
        None,
        Some(successful_payload([out_of_order_vendor_attribute])),
    );

    assert!(
        GetAttributesResponse::try_from_response_item(response_item(&message)).is_err(),
        "a successful response cannot accept Table 150 members out of order"
    );
}

// KMIP 2.1 §4.58 and KMIP 3.0 §4.68: Unique Identifier may be an ID Placeholder
// Enumeration in requests and a KMIP 3.0 Identifier in responses.
#[test]
fn unique_identifier_keeps_its_exact_wire_encoding() {
    let request = GetAttributesRequest::try_new(None, [])
        .unwrap()
        .with_unique_identifier(UniqueIdentifier::id_placeholder());
    let payload = request.to_ttlv_payload().unwrap();
    let encoded = &payload.view().children()[0];
    assert_eq!(encoded.tag().raw(), UNIQUE_IDENTIFIER);
    assert!(encoded.with_value(|value| matches!(value, ValueView::Enumeration(&1))));
    assert_eq!(request.unique_identifier(), None);

    let version = structure([
        item(PROTOCOL_VERSION_MAJOR, Value::integer(3)),
        item(PROTOCOL_VERSION_MINOR, Value::integer(0)),
    ]);
    let header = structure([
        item(PROTOCOL_VERSION, Value::structure(version)),
        item(TIME_STAMP, Value::date_time(1)),
    ]);
    let payload = structure([item(
        UNIQUE_IDENTIFIER,
        Value::identifier(OBJECT_IDENTIFIER.to_owned()),
    )]);
    let batch = structure([
        item(OPERATION, Value::enumeration(GET_ATTRIBUTES_OPERATION)),
        item(RESULT_STATUS, Value::enumeration(0)),
        item(RESPONSE_PAYLOAD, Value::structure(payload)),
    ]);
    let message = ResponseMessage::try_from_ttlv(structure([
        item(RESPONSE_HEADER, Value::structure(header)),
        item(BATCH_ITEM, Value::structure(batch)),
    ]))
    .expect("valid KMIP 3.0 response fixture");
    let response = GetAttributesResponse::try_from_response_item(response_item(&message)).unwrap();
    assert_eq!(response.unique_identifier(), Some(OBJECT_IDENTIFIER));
    assert_eq!(
        response.unique_identifier_value(),
        Some(&UniqueIdentifier::Identifier(OBJECT_IDENTIFIER.to_owned()))
    );
}
