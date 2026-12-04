use crate::{RequestMessage, ServerNotifyRequest, ServerNotifyResponse};
use kmipkit_ttlv::{Item, RawTag, Structure, Value};

fn wrap_request_item_version(
    major: i32,
    minor: i32,
    operation: u32,
    payload: Structure,
) -> RequestMessage {
    let mut pv = Structure::new();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006A).unwrap().try_checked().unwrap(),
            Value::integer(major),
        )
        .unwrap(),
    )
    .unwrap();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006B).unwrap().try_checked().unwrap(),
            Value::integer(minor),
        )
        .unwrap(),
    )
    .unwrap();

    let mut header = Structure::new();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_0069).unwrap().try_checked().unwrap(),
                Value::structure(pv),
            )
            .unwrap(),
        )
        .unwrap();
    if major < 3 {
        header
            .try_push(
                Item::new(
                    RawTag::new(0x0042_000D).unwrap().try_checked().unwrap(),
                    Value::integer(1),
                )
                .unwrap(),
            )
            .unwrap();
    }

    let mut item_structure = Structure::new();
    item_structure
        .try_push(
            Item::new(
                RawTag::new(0x0042_005C).unwrap().try_checked().unwrap(),
                Value::enumeration(operation),
            )
            .unwrap(),
        )
        .unwrap();
    item_structure
        .try_push(
            Item::new(
                RawTag::new(0x0042_0079).unwrap().try_checked().unwrap(),
                Value::structure(payload),
            )
            .unwrap(),
        )
        .unwrap();

    let mut msg = Structure::new();
    msg.try_push(
        Item::new(
            RawTag::new(0x0042_0077).unwrap().try_checked().unwrap(),
            Value::structure(header),
        )
        .unwrap(),
    )
    .unwrap();
    msg.try_push(
        Item::new(
            RawTag::new(0x0042_000F).unwrap().try_checked().unwrap(),
            Value::structure(item_structure),
        )
        .unwrap(),
    )
    .unwrap();

    RequestMessage::try_from_ttlv(msg).expect("valid request message fixture")
}

fn wrap_request_item(operation: u32, payload: Structure) -> RequestMessage {
    wrap_request_item_version(2, 1, operation, payload)
}

#[test]
fn test_server_notify_request_decoding_with_attributes_and_deleted_references() {
    let mut attrs = Structure::new();
    attrs
        .try_push(
            Item::new(
                RawTag::new(0x0042_0048).unwrap().try_checked().unwrap(),
                Value::date_time(1_700_000_000),
            )
            .unwrap(),
        )
        .unwrap(); // Last Change Date
    attrs
        .try_push(
            Item::new(
                RawTag::new(0x0042_0057).unwrap().try_checked().unwrap(),
                Value::enumeration(2),
            )
            .unwrap(),
        )
        .unwrap(); // Object Type: Symmetric Key

    let mut del_ref = Structure::new();
    del_ref
        .try_push(
            Item::new(
                RawTag::new(0x0042_009D).unwrap().try_checked().unwrap(),
                Value::text_string("vendor".to_owned()),
            )
            .unwrap(),
        )
        .unwrap(); // Vendor Identification
    del_ref
        .try_push(
            Item::new(
                RawTag::new(0x0042_000A).unwrap().try_checked().unwrap(),
                Value::text_string("x-custom-attr".to_owned()),
            )
            .unwrap(),
        )
        .unwrap(); // Attribute Name

    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0094).unwrap().try_checked().unwrap(),
                Value::text_string("key-123".to_string()),
            )
            .unwrap(),
        )
        .unwrap(); // Unique Identifier
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0125).unwrap().try_checked().unwrap(),
                Value::structure(attrs),
            )
            .unwrap(),
        )
        .unwrap(); // Attributes
    payload
        .try_push(
            Item::new(
                kmipkit_ttlv::KmipTag::AttributeReference.into_tag(),
                Value::structure(del_ref),
            )
            .unwrap(),
        )
        .unwrap(); // Deleted Attribute Reference

    let msg = wrap_request_item(0x0000_001B, payload);
    let view = msg.batch_items().next().expect("valid view");

    let req = ServerNotifyRequest::try_from_request_item(view).expect("valid notify request");
    assert_eq!(req.unique_identifier(), "key-123");
    assert!(req.attributes().is_some());
    let binding = req.attributes().unwrap().view();
    let attr_items = binding.children();
    assert_eq!(attr_items.len(), 2);
    assert_eq!(attr_items[0].tag().raw(), 0x0042_0048);
    assert_eq!(attr_items[1].tag().raw(), 0x0042_0057);

    assert_eq!(req.deleted_attribute_references().len(), 1);

    // Response must be empty payload
    let resp = ServerNotifyResponse::new();
    let resp_payload = resp.to_ttlv_payload().expect("payload build succeeds");
    assert!(resp_payload.view().children().is_empty());
}

#[test]
fn test_server_notify_missing_unique_identifier_rejected() {
    let payload = Structure::new(); // Missing required Unique Identifier

    let msg = wrap_request_item(0x0000_001B, payload);
    let view = msg.batch_items().next().expect("valid view");

    assert!(ServerNotifyRequest::try_from_request_item(view).is_err());
}

#[test]
fn test_server_notify_constructors_and_errors() {
    use crate::server_to_client::notify::ServerNotifyError;

    let req = ServerNotifyRequest::new("id-123".to_string(), None, Vec::new());
    assert_eq!(req.unique_identifier(), "id-123");
    assert!(req.attributes().is_none());
    assert!(req.deleted_attribute_references().is_empty());

    let resp = ServerNotifyResponse::default();
    assert!(resp.to_ttlv_payload().unwrap().view().children().is_empty());

    let err1 = ServerNotifyError::UnexpectedOperation;
    assert!(format!("{err1}").contains("Notify"));

    let err2 = ServerNotifyError::MissingPayload;
    assert!(format!("{err2}").contains("missing payload"));

    let err3 = ServerNotifyError::MissingUniqueIdentifier;
    assert!(format!("{err3}").contains("Unique Identifier"));

    let err4 = ServerNotifyError::MalformedPayload;
    assert!(format!("{err4}").contains("malformed Notify payload"));

    let msg = wrap_request_item(0x0000_0001, Structure::new());
    let view = msg.batch_items().next().expect("valid view");
    let err = ServerNotifyRequest::try_from_request_item(view).unwrap_err();
    assert_eq!(err, ServerNotifyError::UnexpectedOperation);
}

#[test]
fn test_server_notify_wildcards() {
    // Mismatched types for UID, ATTRIBUTES, DELETED_ATTRIBUTE_REFERENCE, plus unknown tag
    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0094).unwrap().try_checked().unwrap(),
                Value::integer(42),
            )
            .unwrap(),
        )
        .unwrap(); // not string
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0125).unwrap().try_checked().unwrap(),
                Value::integer(43),
            )
            .unwrap(),
        )
        .unwrap(); // not structure
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_014D).unwrap().try_checked().unwrap(),
                Value::integer(44),
            )
            .unwrap(),
        )
        .unwrap(); // not structure
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0001).unwrap().try_checked().unwrap(),
                Value::integer(45),
            )
            .unwrap(),
        )
        .unwrap(); // known tag, unexpected field

    let msg = wrap_request_item(0x0000_001B, payload);
    let view = msg.batch_items().next().expect("valid view");
    let res = ServerNotifyRequest::try_from_request_item(view);
    assert!(res.is_err());
}

#[test]
fn notify_keeps_enumeration_attribute_references_and_identifier_encoding() {
    let tag = |raw: u32| RawTag::new(raw).unwrap().try_checked().unwrap();
    let mut payload = Structure::new();
    payload
        .try_push(Item::new(tag(0x0042_0094), Value::identifier("key-7".to_string())).unwrap())
        .unwrap();
    payload
        .try_push(
            Item::new(
                kmipkit_ttlv::KmipTag::AttributeReference.into_tag(),
                Value::enumeration(0x0042_0028),
            )
            .unwrap(),
        )
        .unwrap();

    let msg = wrap_request_item_version(3, 0, 0x0000_001B, payload);
    let req = ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap())
        .expect("KMIP 3.0 Identifier and tag-form Attribute Reference are valid");
    assert_eq!(req.unique_identifier(), "key-7");
    assert_eq!(
        req.unique_identifier_value(),
        Some(&crate::UniqueIdentifier::Identifier("key-7".to_string()))
    );
    assert_eq!(req.attribute_reference_items().len(), 1);
    assert!(req.deleted_attribute_references().is_empty());
}

#[test]
fn notify_rejects_duplicates_wrong_order_and_wrong_version_uid_type() {
    use crate::server_to_client::notify::ServerNotifyError;
    let tag = |raw: u32| RawTag::new(raw).unwrap().try_checked().unwrap();

    // Duplicate Unique Identifier
    let mut dup_uid = Structure::new();
    dup_uid
        .try_push(Item::new(tag(0x0042_0094), Value::text_string("a".to_owned())).unwrap())
        .unwrap();
    dup_uid
        .try_push(Item::new(tag(0x0042_0094), Value::text_string("b".to_owned())).unwrap())
        .unwrap();
    let msg = wrap_request_item(0x0000_001B, dup_uid);
    assert_eq!(
        ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap()).unwrap_err(),
        ServerNotifyError::MalformedPayload
    );

    // Duplicate Attributes
    let mut dup_attrs = Structure::new();
    dup_attrs
        .try_push(Item::new(tag(0x0042_0094), Value::text_string("a".to_owned())).unwrap())
        .unwrap();
    dup_attrs
        .try_push(Item::new(tag(0x0042_0125), Value::structure(Structure::new())).unwrap())
        .unwrap();
    dup_attrs
        .try_push(Item::new(tag(0x0042_0125), Value::structure(Structure::new())).unwrap())
        .unwrap();
    let msg = wrap_request_item(0x0000_001B, dup_attrs);
    assert_eq!(
        ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap()).unwrap_err(),
        ServerNotifyError::MalformedPayload
    );

    // Out-of-order Attributes before Unique Identifier
    let mut wrong_order = Structure::new();
    wrong_order
        .try_push(Item::new(tag(0x0042_0125), Value::structure(Structure::new())).unwrap())
        .unwrap();
    wrong_order
        .try_push(Item::new(tag(0x0042_0094), Value::text_string("a".to_owned())).unwrap())
        .unwrap();
    let msg = wrap_request_item(0x0000_001B, wrong_order);
    assert_eq!(
        ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap()).unwrap_err(),
        ServerNotifyError::MalformedPayload
    );

    // Out-of-order Attributes after Attribute Reference
    let mut wrong_order_attr = Structure::new();
    wrong_order_attr
        .try_push(Item::new(tag(0x0042_0094), Value::text_string("a".to_owned())).unwrap())
        .unwrap();
    wrong_order_attr
        .try_push(Item::new(tag(0x0042_013B), Value::enumeration(0x0042_0028)).unwrap())
        .unwrap();
    wrong_order_attr
        .try_push(Item::new(tag(0x0042_0125), Value::structure(Structure::new())).unwrap())
        .unwrap();
    let msg = wrap_request_item(0x0000_001B, wrong_order_attr);
    assert_eq!(
        ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap()).unwrap_err(),
        ServerNotifyError::MalformedPayload
    );

    // KMIP 2.1 Identifier rejected, KMIP 3.0 TextString rejected
    let mut v2_bad = Structure::new();
    v2_bad
        .try_push(Item::new(tag(0x0042_0094), Value::identifier("k".to_owned())).unwrap())
        .unwrap();
    let msg_v2 = wrap_request_item_version(2, 1, 0x0000_001B, v2_bad);
    assert_eq!(
        ServerNotifyRequest::try_from_request_item(msg_v2.batch_items().next().unwrap())
            .unwrap_err(),
        ServerNotifyError::MalformedPayload
    );

    let mut v3_bad = Structure::new();
    v3_bad
        .try_push(Item::new(tag(0x0042_0094), Value::text_string("k".to_owned())).unwrap())
        .unwrap();
    let msg_v3 = wrap_request_item_version(3, 0, 0x0000_001B, v3_bad);
    assert_eq!(
        ServerNotifyRequest::try_from_request_item(msg_v3.batch_items().next().unwrap())
            .unwrap_err(),
        ServerNotifyError::MalformedPayload
    );
}

#[test]
fn notify_validates_attributes_types_and_attribute_references_across_versions() {
    let tag = |raw| RawTag::new(raw).unwrap().try_checked().unwrap();

    for (major, minor, is_v3) in [
        (2_i32, 0_i32, false),
        (2_i32, 1_i32, false),
        (3_i32, 0_i32, true),
    ] {
        let make_uid = || {
            if is_v3 {
                Value::identifier("k-1".to_owned())
            } else {
                Value::text_string("k-1".to_owned())
            }
        };
        // #12: Cryptographic Algorithm as Integer (wrong TTLV type) rejected
        let mut bad_attrs = Structure::new();
        bad_attrs
            .try_push(Item::new(tag(0x0042_0028), Value::integer(3)).unwrap())
            .unwrap();
        let mut p = Structure::new();
        p.try_push(Item::new(tag(0x0042_0094), make_uid()).unwrap())
            .unwrap();
        p.try_push(Item::new(tag(0x0042_0125), Value::structure(bad_attrs)).unwrap())
            .unwrap();
        let msg = wrap_request_item_version(major, minor, 0x0000_001B, p);
        assert_eq!(
            ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap())
                .unwrap_err(),
            crate::ServerNotifyError::MalformedPayload
        );

        // #13: Malformed Attribute References rejected
        let invalid_refs = vec![
            Structure::new(), // empty
            {
                let mut s = Structure::new();
                s.try_push(
                    Item::new(tag(0x0042_009D), Value::text_string("v".to_owned())).unwrap(),
                )
                .unwrap();
                s // missing Attribute Name
            },
            {
                let mut s = Structure::new();
                s.try_push(
                    Item::new(tag(0x0042_000A), Value::text_string("n".to_owned())).unwrap(),
                )
                .unwrap();
                s // missing Vendor Identification
            },
            {
                let mut s = Structure::new();
                s.try_push(
                    Item::new(tag(0x0042_009D), Value::text_string("v".to_owned())).unwrap(),
                )
                .unwrap();
                s.try_push(Item::new(tag(0x0042_000A), Value::integer(1)).unwrap())
                    .unwrap();
                s // non-TextString Attribute Name
            },
            {
                let mut s = Structure::new();
                s.try_push(
                    Item::new(tag(0x0042_009D), Value::text_string("v".to_owned())).unwrap(),
                )
                .unwrap();
                s.try_push(
                    Item::new(tag(0x0042_009D), Value::text_string("v2".to_owned())).unwrap(),
                )
                .unwrap();
                s.try_push(
                    Item::new(tag(0x0042_000A), Value::text_string("n".to_owned())).unwrap(),
                )
                .unwrap();
                s // duplicate Vendor Identification
            },
        ];
        for bad_ref in invalid_refs {
            let mut p = Structure::new();
            p.try_push(Item::new(tag(0x0042_0094), make_uid()).unwrap())
                .unwrap();
            p.try_push(Item::new(tag(0x0042_013B), Value::structure(bad_ref)).unwrap())
                .unwrap();
            let msg = wrap_request_item_version(major, minor, 0x0000_001B, p);
            assert_eq!(
                ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap())
                    .unwrap_err(),
                crate::ServerNotifyError::MalformedPayload
            );
        }

        // Positive control: Cryptographic Algorithm as Enumeration + Last Change Date + valid Attribute Reference
        let mut good_attrs = Structure::new();
        good_attrs
            .try_push(Item::new(tag(0x0042_0048), Value::date_time(1_700_000_000)).unwrap())
            .unwrap();
        good_attrs
            .try_push(Item::new(tag(0x0042_0028), Value::enumeration(3)).unwrap())
            .unwrap();
        let mut good_ref = Structure::new();
        good_ref
            .try_push(Item::new(tag(0x0042_009D), Value::text_string("vendor".to_owned())).unwrap())
            .unwrap();
        good_ref
            .try_push(Item::new(tag(0x0042_000A), Value::text_string("attr".to_owned())).unwrap())
            .unwrap();
        let mut p = Structure::new();
        p.try_push(Item::new(tag(0x0042_0094), make_uid()).unwrap())
            .unwrap();
        p.try_push(Item::new(tag(0x0042_0125), Value::structure(good_attrs)).unwrap())
            .unwrap();
        p.try_push(Item::new(tag(0x0042_013B), Value::structure(good_ref)).unwrap())
            .unwrap();
        let msg = wrap_request_item_version(major, minor, 0x0000_001B, p);
        assert!(
            ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap()).is_ok()
        );
    }
}

#[test]
fn notify_enforces_strict_attribute_reference_tags_and_non_empty_name_fields() {
    let tag = |raw| RawTag::new(raw).unwrap().try_checked().unwrap();

    for (major, minor, is_v3) in [
        (2_i32, 0_i32, false),
        (2_i32, 1_i32, false),
        (3_i32, 0_i32, true),
    ] {
        let make_uid = || {
            if is_v3 {
                Value::identifier("k-1".to_owned())
            } else {
                Value::text_string("k-1".to_owned())
            }
        };

        // Invalid Enumeration tags: 0, unassigned, non-attribute protocol tags
        for bad_raw_tag in [
            0x0000_0000_u32,
            0x0042_FFFF,
            0x0042_0078,
            0x0042_000F,
            0x0042_0040,
        ] {
            let mut p = Structure::new();
            p.try_push(Item::new(tag(0x0042_0094), make_uid()).unwrap())
                .unwrap();
            p.try_push(Item::new(tag(0x0042_013B), Value::enumeration(bad_raw_tag)).unwrap())
                .unwrap();
            let msg = wrap_request_item_version(major, minor, 0x0000_001B, p);
            assert_eq!(
                ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap())
                    .unwrap_err(),
                crate::ServerNotifyError::MalformedPayload,
                "raw tag {bad_raw_tag:#010X} must be rejected in {major}.{minor}"
            );
        }

        // Empty Vendor Identification or empty Attribute Name in Structure form
        for (vendor, attr) in [("", "attr"), ("vendor", ""), ("", "")] {
            let mut bad_ref = Structure::new();
            bad_ref
                .try_push(
                    Item::new(tag(0x0042_009D), Value::text_string(vendor.to_owned())).unwrap(),
                )
                .unwrap();
            bad_ref
                .try_push(Item::new(tag(0x0042_000A), Value::text_string(attr.to_owned())).unwrap())
                .unwrap();
            let mut p = Structure::new();
            p.try_push(Item::new(tag(0x0042_0094), make_uid()).unwrap())
                .unwrap();
            p.try_push(Item::new(tag(0x0042_013B), Value::structure(bad_ref)).unwrap())
                .unwrap();
            let msg = wrap_request_item_version(major, minor, 0x0000_001B, p);
            assert_eq!(
                ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap())
                    .unwrap_err(),
                crate::ServerNotifyError::MalformedPayload
            );
        }

        // Valid standard attribute tag (Cryptographic Algorithm 0x0042_0028) & vendor extension tag
        for good_raw_tag in [0x0042_0028_u32, 0x0054_0001_u32] {
            let mut p = Structure::new();
            p.try_push(Item::new(tag(0x0042_0094), make_uid()).unwrap())
                .unwrap();
            p.try_push(Item::new(tag(0x0042_013B), Value::enumeration(good_raw_tag)).unwrap())
                .unwrap();
            let msg = wrap_request_item_version(major, minor, 0x0000_001B, p);
            assert!(
                ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap())
                    .is_ok(),
                "valid tag {good_raw_tag:#010X} must be accepted in {major}.{minor}"
            );
        }
    }
}
