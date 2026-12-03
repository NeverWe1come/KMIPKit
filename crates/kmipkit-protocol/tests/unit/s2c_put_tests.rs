use crate::{PutFunction, RequestMessage, ServerPutRequest, ServerPutResponse};
use kmipkit_ttlv::{Item, RawTag, Structure, Value};

fn wrap_request_item(operation: u32, payload: Structure) -> RequestMessage {
    let mut pv = Structure::new();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006A).unwrap().try_checked().unwrap(),
            Value::integer(2),
        )
        .unwrap(),
    )
    .unwrap();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006B).unwrap().try_checked().unwrap(),
            Value::integer(1),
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
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_000D).unwrap().try_checked().unwrap(),
                Value::integer(1),
            )
            .unwrap(),
        )
        .unwrap();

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

#[test]
fn test_put_function_values() {
    assert_eq!(PutFunction::NEW.raw(), 1);
    assert_eq!(PutFunction::REPLACE.raw(), 2);
    assert!(PutFunction::NEW.is_known());
    assert!(PutFunction::REPLACE.is_known());
    assert_eq!(PutFunction::NEW.wire_name(), "New");
    assert_eq!(PutFunction::REPLACE.wire_name(), "Replace");
}

#[test]
fn test_server_put_request_decoding_new() {
    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0070).unwrap().try_checked().unwrap(),
                Value::enumeration(1),
            )
            .unwrap(),
        )
        .unwrap(); // Put Function: New
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0094).unwrap().try_checked().unwrap(),
                Value::text_string("key-uuid-1".to_string()),
            )
            .unwrap(),
        )
        .unwrap(); // Unique Identifier
    payload.try_push(valid_opaque_object()).unwrap(); // Symmetric Key

    let msg = wrap_request_item(0x0000_001C, payload);
    let view = msg.batch_items().next().expect("valid view");

    let req = ServerPutRequest::try_from_request_item(view).expect("valid put request");
    assert_eq!(req.put_function(), PutFunction::NEW);
    assert_eq!(req.unique_identifier(), "key-uuid-1");
    assert_eq!(req.replaced_unique_identifier(), None);
    assert_eq!(req.object_item().tag().raw(), 0x0042_005B);

    // effective_put_function with New always returns New
    assert_eq!(req.effective_put_function(false), PutFunction::NEW);
    assert_eq!(req.effective_put_function(true), PutFunction::NEW);

    let resp = ServerPutResponse::new();
    let resp_payload = resp.to_ttlv_payload().expect("empty payload succeeds");
    assert!(resp_payload.view().children().is_empty());
}

#[test]
fn test_server_put_request_decoding_replace_and_effective_put_function() {
    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0070).unwrap().try_checked().unwrap(),
                Value::enumeration(2),
            )
            .unwrap(),
        )
        .unwrap(); // Put Function: Replace
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0094).unwrap().try_checked().unwrap(),
                Value::text_string("key-uuid-2".to_string()),
            )
            .unwrap(),
        )
        .unwrap();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0076).unwrap().try_checked().unwrap(),
                Value::text_string("key-uuid-1".to_string()),
            )
            .unwrap(),
        )
        .unwrap(); // Replaced Unique Identifier
    payload.try_push(valid_opaque_object()).unwrap();

    let msg = wrap_request_item(0x0000_001C, payload);
    let view = msg.batch_items().next().expect("valid view");

    let req = ServerPutRequest::try_from_request_item(view).expect("valid put request");
    assert_eq!(req.put_function(), PutFunction::REPLACE);
    assert_eq!(req.replaced_unique_identifier(), Some("key-uuid-1"));

    // Normative rule §6.2.3: If replaced object does NOT exist, treat as New
    assert_eq!(req.effective_put_function(false), PutFunction::NEW);
    // If replaced object DOES exist, treat as Replace
    assert_eq!(req.effective_put_function(true), PutFunction::REPLACE);
}

#[test]
fn test_server_put_replace_without_replaced_uid_rejected() {
    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0070).unwrap().try_checked().unwrap(),
                Value::enumeration(2),
            )
            .unwrap(),
        )
        .unwrap(); // Replace
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0094).unwrap().try_checked().unwrap(),
                Value::text_string("key-uuid-2".to_string()),
            )
            .unwrap(),
        )
        .unwrap();
    // Missing Replaced Unique Identifier!
    payload.try_push(valid_opaque_object()).unwrap();

    let msg = wrap_request_item(0x0000_001C, payload);
    let view = msg.batch_items().next().expect("valid view");

    assert!(ServerPutRequest::try_from_request_item(view).is_err());
}

#[test]
fn test_put_function_and_server_put_constructors_and_errors() {
    use crate::server_to_client::put::{PutFunction, ServerPutError};

    let f_new = PutFunction::NEW;
    assert!(f_new.is_known());
    assert!(!f_new.is_extension());
    assert_eq!(f_new.wire_name(), "New");
    assert_eq!(format!("{f_new:?}"), "PutFunction(1: New)");
    assert_eq!(format!("{f_new}"), "New");

    let f_replace = PutFunction::REPLACE;
    assert!(f_replace.is_known());
    assert!(!f_replace.is_extension());
    assert_eq!(f_replace.wire_name(), "Replace");

    let ext = PutFunction::from_raw(0x8000_0001);
    assert!(!ext.is_known());
    assert!(ext.is_extension());
    assert_eq!(ext.wire_name(), "Unknown");

    let dummy_item = Item::new(
        RawTag::new(0x0042_008F).unwrap().try_checked().unwrap(),
        Value::structure(Structure::new()),
    )
    .unwrap();

    let req = ServerPutRequest::new(
        PutFunction::REPLACE,
        "new-id".to_string(),
        Some("old-id".to_string()),
        dummy_item,
        None,
    );
    assert_eq!(req.put_function(), PutFunction::REPLACE);
    assert_eq!(req.unique_identifier(), "new-id");
    assert_eq!(req.replaced_unique_identifier(), Some("old-id"));
    assert!(req.attributes().is_none());

    let resp = ServerPutResponse::new();
    let resp_payload = resp.to_ttlv_payload().expect("to_ttlv_payload succeeds");
    assert!(resp_payload.view().children().is_empty());

    let err1 = ServerPutError::UnexpectedOperation;
    assert!(format!("{err1}").contains("Put"));

    let err2 = ServerPutError::MissingPayload;
    assert!(format!("{err2}").contains("missing payload"));

    let err3 = ServerPutError::MissingUniqueIdentifier;
    assert!(format!("{err3}").contains("Unique Identifier"));

    let err4 = ServerPutError::MissingReplacedUniqueIdentifier;
    assert!(format!("{err4}").contains("Replaced Unique Identifier"));

    let err5 = ServerPutError::MissingManagedObject;
    assert!(format!("{err5}").contains("Managed Object"));

    let err6 = ServerPutError::MalformedPayload;
    assert!(format!("{err6}").contains("malformed Put payload"));

    let msg = wrap_request_item(0x0000_0001, Structure::new());
    let view = msg.batch_items().next().expect("valid view");
    let err = ServerPutRequest::try_from_request_item(view).unwrap_err();
    assert_eq!(err, ServerPutError::UnexpectedOperation);
}

#[test]
fn test_server_put_attributes_and_wildcards() {
    // Test with ATTRIBUTES structure
    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0070).unwrap().try_checked().unwrap(),
                Value::enumeration(1),
            )
            .unwrap(),
        )
        .unwrap();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0094).unwrap().try_checked().unwrap(),
                Value::text_string("uid-1".to_string()),
            )
            .unwrap(),
        )
        .unwrap();
    payload.try_push(valid_opaque_object()).unwrap();
    let attrs = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0125).unwrap().try_checked().unwrap(),
                Value::structure(attrs),
            )
            .unwrap(),
        )
        .unwrap();

    let msg = wrap_request_item(0x0000_001C, payload);
    let view = msg.batch_items().next().expect("valid view");
    let req = ServerPutRequest::try_from_request_item(view).expect("valid put request");
    assert!(req.attributes().is_some());

    // Test with mismatched value types for wildcards:
    let mut bad_payload = Structure::new();
    bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0070).unwrap().try_checked().unwrap(),
                Value::integer(1),
            )
            .unwrap(),
        )
        .unwrap(); // not enum
    bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0094).unwrap().try_checked().unwrap(),
                Value::integer(42),
            )
            .unwrap(),
        )
        .unwrap(); // not string
    bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0073).unwrap().try_checked().unwrap(),
                Value::integer(43),
            )
            .unwrap(),
        )
        .unwrap(); // not string
    bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0008).unwrap().try_checked().unwrap(),
                Value::integer(44),
            )
            .unwrap(),
        )
        .unwrap(); // not structure

    let msg2 = wrap_request_item(0x0000_001C, bad_payload);
    let view2 = msg2.batch_items().next().expect("valid view");
    let res = ServerPutRequest::try_from_request_item(view2);
    assert!(res.is_err());
}

fn valid_opaque_object() -> Item {
    let tag = |raw| RawTag::new(raw).unwrap().try_checked().unwrap();
    let mut object = Structure::new();
    object
        .try_push(Item::new(tag(0x0042_0059), Value::enumeration(0x8000_0001)).unwrap())
        .unwrap();
    object
        .try_push(Item::new(tag(0x0042_005a), Value::byte_string(vec![1])).unwrap())
        .unwrap();
    Item::new(tag(0x0042_005b), Value::structure(object)).unwrap()
}

#[test]
fn put_validates_attributes_types_and_vendor_attribute_across_versions() {
    let tag = |raw| RawTag::new(raw).unwrap().try_checked().unwrap();

    // Cryptographic Algorithm encoded as Integer (wrong TTLV type) rejected
    let mut bad_attrs = Structure::new();
    bad_attrs
        .try_push(Item::new(tag(0x0042_0028), Value::integer(3)).unwrap())
        .unwrap();
    let mut p = Structure::new();
    p.try_push(Item::new(tag(0x0042_0070), Value::enumeration(1)).unwrap())
        .unwrap();
    p.try_push(Item::new(tag(0x0042_0094), Value::text_string("k-1".to_owned())).unwrap())
        .unwrap();
    p.try_push(valid_opaque_object()).unwrap();
    p.try_push(Item::new(tag(0x0042_0125), Value::structure(bad_attrs)).unwrap())
        .unwrap();
    let msg = wrap_request_item(0x0000_001C, p);
    assert_eq!(
        ServerPutRequest::try_from_request_item(msg.batch_items().next().unwrap()).unwrap_err(),
        crate::ServerPutError::MalformedPayload
    );

    // Vendor Attribute missing Attribute Value rejected
    let mut bad_va = Structure::new();
    bad_va
        .try_push(Item::new(tag(0x0042_009D), Value::text_string("vendor".to_owned())).unwrap())
        .unwrap();
    bad_va
        .try_push(Item::new(tag(0x0042_000A), Value::text_string("attr".to_owned())).unwrap())
        .unwrap();
    let mut bad_attrs2 = Structure::new();
    bad_attrs2
        .try_push(Item::new(tag(0x0042_0008), Value::structure(bad_va)).unwrap())
        .unwrap();
    let mut p2 = Structure::new();
    p2.try_push(Item::new(tag(0x0042_0070), Value::enumeration(1)).unwrap())
        .unwrap();
    p2.try_push(Item::new(tag(0x0042_0094), Value::text_string("k-1".to_owned())).unwrap())
        .unwrap();
    p2.try_push(valid_opaque_object()).unwrap();
    p2.try_push(Item::new(tag(0x0042_0125), Value::structure(bad_attrs2)).unwrap())
        .unwrap();
    let msg2 = wrap_request_item(0x0000_001C, p2);
    assert_eq!(
        ServerPutRequest::try_from_request_item(msg2.batch_items().next().unwrap()).unwrap_err(),
        crate::ServerPutError::MalformedPayload
    );

    // Positive control: Cryptographic Algorithm as Enumeration accepted
    let mut good_attrs = Structure::new();
    good_attrs
        .try_push(Item::new(tag(0x0042_0028), Value::enumeration(3)).unwrap())
        .unwrap();
    let mut p3 = Structure::new();
    p3.try_push(Item::new(tag(0x0042_0070), Value::enumeration(1)).unwrap())
        .unwrap();
    p3.try_push(Item::new(tag(0x0042_0094), Value::text_string("k-1".to_owned())).unwrap())
        .unwrap();
    p3.try_push(valid_opaque_object()).unwrap();
    p3.try_push(Item::new(tag(0x0042_0125), Value::structure(good_attrs)).unwrap())
        .unwrap();
    let msg3 = wrap_request_item(0x0000_001C, p3);
    assert!(ServerPutRequest::try_from_request_item(msg3.batch_items().next().unwrap()).is_ok());
}
