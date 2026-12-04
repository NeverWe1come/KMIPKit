//! Phase 1 OASIS KMIP 2.0 / 2.1 / 3.0 conformance regression tests.

use kmipkit_protocol::{
    AttributeSet, KeyBlock, KeyMaterial, OperationCode, ProtocolVersion, RequestBatchItemView,
    RequestMessage, ResponseMessage, SeedPrivateKey, ServerNotifyError, ServerNotifyRequest,
    SetEndpointRoleRequest, SplitKey, UniqueIdentifier, VersionGate,
    validate_operation_payload_for_version,
};
use kmipkit_ttlv::{Item, ItemType, KmipTag, Structure, Value};

fn make_tagged_item(tag_raw: u32, value: Value) -> Item {
    Item::new(KmipTag::from_u32(tag_raw).expect("valid tag").into(), value).expect("valid item")
}

fn wrap_request(major: i32, minor: i32, operation: u32, payload: Structure) -> RequestMessage {
    wrap_request_with_corr(major, minor, operation, payload, None)
}

fn wrap_request_with_corr(
    major: i32,
    minor: i32,
    operation: u32,
    payload: Structure,
    server_correlation: Option<String>,
) -> RequestMessage {
    let mut pv = Structure::new();
    pv.try_push(make_tagged_item(0x0042_006A, Value::integer(major)))
        .unwrap();
    pv.try_push(make_tagged_item(0x0042_006B, Value::integer(minor)))
        .unwrap();

    let mut header = Structure::new();
    header
        .try_push(make_tagged_item(0x0042_0069, Value::structure(pv)))
        .unwrap();
    if let Some(corr) = server_correlation {
        header
            .try_push(make_tagged_item(0x0042_0106, Value::text_string(corr)))
            .unwrap();
    }
    if major < 3 {
        header
            .try_push(make_tagged_item(0x0042_000D, Value::integer(1)))
            .unwrap();
    }

    let mut batch_item = Structure::new();
    batch_item
        .try_push(make_tagged_item(0x0042_005C, Value::enumeration(operation)))
        .unwrap();
    batch_item
        .try_push(make_tagged_item(0x0042_0079, Value::structure(payload)))
        .unwrap();

    let mut root = Structure::new();
    root.try_push(make_tagged_item(0x0042_0077, Value::structure(header)))
        .unwrap();
    root.try_push(make_tagged_item(0x0042_000F, Value::structure(batch_item)))
        .unwrap();
    RequestMessage::try_from_ttlv(root).expect("valid request message")
}

#[test]
fn seed_private_key_format_0x18_validates_seed_or_key() {
    let seed_only = SeedPrivateKey::try_new(Some(vec![1, 2, 3, 4]), None).expect("seed only");
    let seed_item = seed_only.into_item();
    assert_eq!(seed_item.tag().raw(), 0x0042_0043);
    assert_eq!(seed_item.item_type(), ItemType::Structure);

    let key_only = SeedPrivateKey::try_new(None, Some(vec![5, 6, 7, 8])).expect("key only");
    assert_eq!(key_only.into_item().item_type(), ItemType::Structure);

    let both = SeedPrivateKey::try_new(Some(vec![1, 2]), Some(vec![3, 4])).expect("seed and key");
    assert_eq!(both.into_item().item_type(), ItemType::Structure);

    assert!(SeedPrivateKey::try_new(None, None).is_err());
    assert!(KeyMaterial::byte_string(0x18, vec![1, 2, 3]).is_err());
    assert!(KeyMaterial::structure(0x18, Structure::new()).is_err());
}

#[test]
fn split_key_polynomial_lives_in_attributes_not_split_key_schema() {
    let mut attrs = AttributeSet::new();
    attrs
        .try_push(make_tagged_item(0x0042_01B6, Value::enumeration(1)))
        .expect("Split Key Polynomial valid as attribute");
    assert_eq!(attrs.into_items().len(), 1);

    let make_split_structure = || {
        let kb = KeyBlock::try_new(1.into())
            .unwrap()
            .with_cryptographic_properties(Some(3), Some(128))
            .try_into_item()
            .unwrap();
        let mut s = Structure::new();
        s.try_push(make_tagged_item(0x0042_008B, Value::integer(2)))
            .unwrap();
        s.try_push(make_tagged_item(0x0042_0044, Value::integer(1)))
            .unwrap();
        s.try_push(make_tagged_item(0x0042_008C, Value::integer(2)))
            .unwrap();
        s.try_push(make_tagged_item(0x0042_008A, Value::enumeration(1)))
            .unwrap();
        s.try_push(kb).unwrap();
        s
    };
    let valid_split_item = make_tagged_item(0x0042_0089, Value::structure(make_split_structure()));
    assert!(SplitKey::try_from_item(valid_split_item).is_ok());

    let mut ok_attrs = Structure::new();
    ok_attrs
        .try_push(make_tagged_item(0x0042_01B6, Value::enumeration(1)))
        .unwrap();
    let mut ok_reg_payload = Structure::new();
    ok_reg_payload
        .try_push(make_tagged_item(0x0042_0057, Value::enumeration(5)))
        .unwrap();
    ok_reg_payload
        .try_push(make_tagged_item(0x0042_0125, Value::structure(ok_attrs)))
        .unwrap();
    ok_reg_payload
        .try_push(make_tagged_item(
            0x0042_0089,
            Value::structure(make_split_structure()),
        ))
        .unwrap();
    let ok_reg_item = make_tagged_item(0x0042_0079, Value::structure(ok_reg_payload));
    let v21_report = ok_reg_item
        .with_value(|v| match v {
            kmipkit_ttlv::ValueView::Structure(view) => {
                Some(validate_operation_payload_for_version(
                    OperationCode::Register.as_u32(),
                    &view,
                    ProtocolVersion::V2_1,
                ))
            }
            _ => None,
        })
        .unwrap();
    assert!(!v21_report.is_valid());

    let valid_report = ok_reg_item
        .with_value(|v| match v {
            kmipkit_ttlv::ValueView::Structure(view) => {
                Some(validate_operation_payload_for_version(
                    OperationCode::Register.as_u32(),
                    &view,
                    ProtocolVersion::V3_0,
                ))
            }
            _ => None,
        })
        .unwrap();
    assert!(valid_report.is_valid(), "{:?}", valid_report);
}

#[test]
fn server_notify_request_enforces_order_duplicates_and_versioned_uid_types() {
    let mut bad_order = Structure::new();
    bad_order
        .try_push(make_tagged_item(
            0x0042_0125,
            Value::structure(Structure::new()),
        ))
        .unwrap();
    bad_order
        .try_push(make_tagged_item(
            0x0042_0094,
            Value::text_string("uid".to_owned()),
        ))
        .unwrap();
    let msg = wrap_request(2, 1, 0x1B, bad_order);
    let item = msg.batch_items().next().unwrap();
    assert_eq!(
        ServerNotifyRequest::try_from_request_item(item).unwrap_err(),
        ServerNotifyError::MalformedPayload
    );

    let mut dup_uid = Structure::new();
    dup_uid
        .try_push(make_tagged_item(
            0x0042_0094,
            Value::text_string("uid-1".to_owned()),
        ))
        .unwrap();
    dup_uid
        .try_push(make_tagged_item(
            0x0042_0094,
            Value::text_string("uid-2".to_owned()),
        ))
        .unwrap();
    let msg = wrap_request(2, 1, 0x1B, dup_uid);
    assert!(ServerNotifyRequest::try_from_request_item(msg.batch_items().next().unwrap()).is_err());

    let make_v3_uid_payload = || {
        let mut s = Structure::new();
        s.try_push(make_tagged_item(
            0x0042_0094,
            Value::identifier("id-v3".to_owned()),
        ))
        .unwrap();
        s
    };
    let msg_v2 = wrap_request(2, 1, 0x1B, make_v3_uid_payload());
    assert!(
        ServerNotifyRequest::try_from_request_item(msg_v2.batch_items().next().unwrap()).is_err()
    );
    let msg_v3 = wrap_request(3, 0, 0x1B, make_v3_uid_payload());
    let parsed =
        ServerNotifyRequest::try_from_request_item(msg_v3.batch_items().next().unwrap()).unwrap();
    assert!(matches!(
        parsed.unique_identifier_value(),
        Some(UniqueIdentifier::Identifier(_))
    ));
}

#[test]
fn set_endpoint_role_rejects_non_normative_vendor_identification() {
    let mut bad_role = Structure::new();
    bad_role
        .try_push(make_tagged_item(0x0042_0151, Value::enumeration(2)))
        .unwrap();
    bad_role
        .try_push(make_tagged_item(
            0x0042_009D,
            Value::text_string("Acme".to_owned()),
        ))
        .unwrap();
    let msg = wrap_request(2, 1, 0x32, bad_role);
    let item_view: RequestBatchItemView<'_> = msg.batch_items().next().unwrap();
    assert!(SetEndpointRoleRequest::try_from_request_item(item_view).is_err());
}

#[test]
fn pending_and_undone_responses_and_server_correlation_accessor_conform() {
    let mut payload = Structure::new();
    payload
        .try_push(make_tagged_item(0x0042_0074, Value::enumeration(1)))
        .unwrap();
    let msg = wrap_request_with_corr(3, 0, 0x18, payload, Some("srv-corr-1".to_owned()));
    assert_eq!(
        msg.header().with_server_correlation_value(str::to_owned),
        Some("srv-corr-1".to_owned())
    );

    // OperationPending on non-Poll (Create = 1) without ResponsePayload + OperationUndone without ResponsePayload
    let mut resp_pv = Structure::new();
    resp_pv
        .try_push(make_tagged_item(0x0042_006A, Value::integer(2)))
        .unwrap();
    resp_pv
        .try_push(make_tagged_item(0x0042_006B, Value::integer(1)))
        .unwrap();
    let mut resp_hdr = Structure::new();
    resp_hdr
        .try_push(make_tagged_item(0x0042_0069, Value::structure(resp_pv)))
        .unwrap();
    resp_hdr
        .try_push(make_tagged_item(
            0x0042_0092,
            Value::date_time(1_700_000_000),
        ))
        .unwrap();
    resp_hdr
        .try_push(make_tagged_item(0x0042_000D, Value::integer(2)))
        .unwrap();

    let mut pending_item = Structure::new();
    pending_item
        .try_push(make_tagged_item(0x0042_005C, Value::enumeration(0x01)))
        .unwrap();
    pending_item
        .try_push(make_tagged_item(0x0042_007F, Value::enumeration(2)))
        .unwrap();
    pending_item
        .try_push(make_tagged_item(
            0x0042_0006,
            Value::byte_string(vec![1, 2]),
        ))
        .unwrap();

    let mut undone_item = Structure::new();
    undone_item
        .try_push(make_tagged_item(0x0042_005C, Value::enumeration(0x01)))
        .unwrap();
    undone_item
        .try_push(make_tagged_item(0x0042_007F, Value::enumeration(3)))
        .unwrap();

    let mut resp_root = Structure::new();
    resp_root
        .try_push(make_tagged_item(0x0042_007A, Value::structure(resp_hdr)))
        .unwrap();
    resp_root
        .try_push(make_tagged_item(
            0x0042_000F,
            Value::structure(pending_item),
        ))
        .unwrap();
    resp_root
        .try_push(make_tagged_item(0x0042_000F, Value::structure(undone_item)))
        .unwrap();
    assert!(ResponseMessage::try_from_ttlv(resp_root).is_ok());

    assert!(
        VersionGate::validate_operation(ProtocolVersion::V2_0, OperationCode::Create.as_u32())
            .is_ok()
    );
}
