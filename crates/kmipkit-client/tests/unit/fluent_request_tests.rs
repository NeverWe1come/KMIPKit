use kmipkit_protocol::attribute::typed;
use kmipkit_protocol::{
    AdjustmentType, Attribute, AttributeDefinition, AttributeReference, AttributeSet, CheckRequest,
    CreateRequest, CurrentAttribute, DiscoverVersionsRequest, EndpointRole, GetConstraintsRequest,
    GetUsageAllocationRequest, KeyCompressionType, KeyFormatType, KeyWrapType, ManagedObject,
    NewAttribute, ObjectType, ObtainLeaseRequest, PingRequest, ProtectionStorageMasks,
    ProtocolVersion, QueryFunction, QueryRequest, SecretBytes, SecretText, SplitKeyReference,
    Ticket, TicketType, UniqueIdentifier,
};
use kmipkit_test_support::ExchangeScript;
use kmipkit_transport::RequestOptions;
use kmipkit_ttlv::codec::CodecLimits;
use kmipkit_ttlv::{Item, ItemType, RawTag, Structure, Value, ValueView};

use crate::asynchronous_execution_test_support::client_for;
use crate::execute::{ClientBatchOutcome, ClientOperation, ClientRequest, encode_message_for_test};
use crate::execute_test_support::{asynchronous_response_bytes, test_item, test_structure};
use crate::fluent::{
    AddAttributeBuilder, AttributeAdjustmentValue, CreateSymmetricKeyBuilder,
    CryptographicUsageMask, DeleteAttributeBuilder, FluentAttributePosition, FluentBuildError,
    SetAttributeBuilder,
};

const PING_OPERATION: u32 = 0x0000_003b;
const DISCOVER_VERSIONS_OPERATION: u32 = 0x0000_001e;
const QUERY_OPERATION: u32 = 0x0000_0018;
const CHECK_OPERATION: u32 = 0x0000_0009;
const GET_CONSTRAINTS_OPERATION: u32 = 0x0000_0038;
const GET_USAGE_ALLOCATION_OPERATION: u32 = 0x0000_0011;
const OBTAIN_LEASE_OPERATION: u32 = 0x0000_0010;

#[test]
fn delete_attribute_builder_constructs_the_existing_typed_request() {
    let mut client = failed_request_client();
    let request = client
        .request()
        .delete_attribute()
        .unique_identifier("key-42")
        .current_attribute(
            Attribute::<typed::Description>::new("legacy label".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .attribute_reference(AttributeReference::tag(typed::Description::TAG))
        .build_request()
        .expect("the fluent Delete Attribute request is valid");

    assert_eq!(request.unique_identifier(), Some("key-42"));
    let current_attribute = request
        .current_attribute()
        .expect("the selected attribute is retained");
    assert_eq!(
        current_attribute.item().tag().raw(),
        typed::Description::TAG
    );
    assert!(current_attribute.item().with_value(|value| matches!(
        value,
        ValueView::TextString(text) if text == "legacy label"
    )));
    assert_eq!(
        request
            .attribute_reference()
            .and_then(AttributeReference::tag_value),
        Some(typed::Description::TAG)
    );
}

#[test]
fn detached_delete_attribute_builder_builds_without_a_client_and_refuses_execution() {
    let request = DeleteAttributeBuilder::detached()
        .unique_identifier("key-42")
        .attribute_reference(AttributeReference::tag(typed::Description::TAG))
        .build_request()
        .expect("a detached builder returns the existing typed request");
    assert_eq!(request.unique_identifier(), Some("key-42"));
    assert_eq!(
        request
            .attribute_reference()
            .and_then(AttributeReference::tag_value),
        Some(typed::Description::TAG)
    );

    let error = DeleteAttributeBuilder::detached()
        .execute(&CodecLimits::defaults())
        .expect_err("a detached builder cannot send without an explicit client");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
}

#[test]
fn delete_attribute_builder_executes_once_and_converts_to_the_typed_batch_item() {
    let mut batch_client = failed_request_client();
    let batch_item = batch_client
        .request()
        .delete_attribute()
        .unique_identifier("key-42")
        .attribute_reference(AttributeReference::tag(typed::Description::TAG))
        .to_batch_item()
        .expect("valid Delete Attribute request converts to a typed batch item");
    assert_eq!(batch_item.operation(), 0x0000_000F);
    assert!(matches!(
        batch_item.request(),
        ClientRequest::DeleteAttribute(_)
    ));

    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: delete_attribute_response_bytes(),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .delete_attribute()
        .unique_identifier("key-42")
        .attribute_reference(AttributeReference::tag(typed::Description::TAG))
        .with_options(RequestOptions::default())
        .with_asynchronous_indicator(3)
        .execute(&CodecLimits::defaults())
        .expect("Delete Attribute executes through one existing typed exchange");

    assert_eq!(
        response
            .outcome()
            .response()
            .delete_attribute()
            .and_then(|result| result.unique_identifier()),
        Some("server-key-42")
    );
    assert_eq!(fake.borrow().exchange_count(), 1);
}

#[test]
fn delete_attribute_builder_preserves_explicit_items_and_vendor_selectors() {
    let unknown = item(
        0x0042_00FC,
        Value::text_string("opaque selector".to_owned()),
    );
    let explicit = DeleteAttributeBuilder::detached()
        .current_attribute_item(unknown)
        .build_request()
        .expect("an explicitly typed unknown attribute remains generic TTLV");
    assert_eq!(
        explicit
            .current_attribute()
            .expect("the selector is preserved")
            .item()
            .tag()
            .raw(),
        0x0042_00FC
    );

    let value = item(
        typed::Description::TAG,
        Value::text_string("north".to_owned()),
    );
    let vendor = DeleteAttributeBuilder::detached()
        .current_vendor_attribute("Vendor_Name.1", "region", &value)
        .build_request()
        .expect("the vendor helper constructs the complete KMIP Vendor Attribute");
    let item = vendor
        .current_attribute()
        .expect("the vendor selector is present")
        .item();
    assert_eq!(item.tag().raw(), 0x0042_0008);
    let children = item
        .as_structure()
        .expect("Vendor Attribute is a Structure")
        .children();
    assert_eq!(children.len(), 3);
    assert_eq!(children[0].tag().raw(), 0x0042_009D);
    assert_eq!(children[1].tag().raw(), 0x0042_000A);
    assert_eq!(children[2].tag().raw(), 0x0042_000B);
}

#[test]
fn delete_attribute_builder_rejects_duplicate_and_malformed_current_attributes() {
    let first = item(0x0042_00FC, Value::text_string("first".to_owned()));
    let second = item(0x0042_00FD, Value::text_string("second".to_owned()));
    let duplicate = DeleteAttributeBuilder::detached()
        .current_attribute_item(first)
        .current_attribute_item(second);
    assert_eq!(
        duplicate.validate(),
        Err(FluentBuildError::InvalidAttributeValue)
    );
    assert_eq!(
        duplicate.build_request().err(),
        Some(FluentBuildError::InvalidAttributeValue)
    );
    assert_eq!(
        duplicate.build().err(),
        Some(FluentBuildError::InvalidAttributeValue)
    );

    let mut value = item(
        typed::Description::TAG,
        Value::text_string("vendor value".to_owned()),
    );
    for _ in 0..64 {
        let mut structure = Structure::new();
        structure
            .try_push(value)
            .expect("each nested structure remains within the model's maximum depth");
        value = item(typed::Description::TAG, Value::structure(structure));
    }
    let malformed_vendor =
        DeleteAttributeBuilder::detached().current_vendor_attribute("", "region", &value);
    assert!(malformed_vendor.validate().is_err());
    assert!(malformed_vendor.build_request().is_err());
}

#[test]
fn add_attribute_builder_constructs_the_existing_typed_request() {
    let mut client = failed_request_client();
    let request = client
        .request()
        .add_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .build_request()
        .expect("the fluent Add Attribute request is valid");

    assert_eq!(request.unique_identifier(), Some("key-42"));
    assert_eq!(
        request.new_attribute().item().tag().raw(),
        typed::Description::TAG
    );
    assert!(request.new_attribute().item().with_value(|value| matches!(
        value,
        ValueView::TextString(text) if text == "managed by fluent"
    )));
}

#[test]
fn add_attribute_builder_rejects_a_missing_required_new_attribute() {
    let mut client = failed_request_client();
    assert_eq!(
        client.request().add_attribute().validate(),
        Err(FluentBuildError::MissingAddAttributeAttribute)
    );
}

fn item(raw_tag: u32, value: Value) -> Item {
    Item::new(
        RawTag::new(raw_tag)
            .expect("test tag fits")
            .try_checked()
            .expect("test tag is allocated"),
        value,
    )
    .expect("test item construction succeeds")
}

fn failed_request_client() -> crate::execute::Client {
    client_for(ExchangeScript::FailBeforeWrite).0
}

fn read_integer(item: &Item) -> Option<i32> {
    item.with_value(|value| match value {
        ValueView::Integer(value) => Some(*value),
        _ => None,
    })
}

fn read_enumeration(item: &Item) -> Option<u32> {
    item.with_value(|value| match value {
        ValueView::Enumeration(value) => Some(*value),
        _ => None,
    })
}

#[test]
fn set_attribute_builder_constructs_the_existing_typed_request() {
    let mut client = failed_request_client();
    let request = client
        .request()
        .set_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .build_request()
        .expect("the fluent Set Attribute request is valid");

    assert_eq!(request.unique_identifier(), Some("key-42"));
    assert_eq!(
        request.new_attribute().item().tag().raw(),
        typed::Description::TAG
    );
    assert!(request.new_attribute().item().with_value(|value| matches!(
        value,
        ValueView::TextString(text) if text == "managed by fluent"
    )));
}

#[test]
fn set_attribute_builder_builds_the_existing_typed_request() {
    let mut client = failed_request_client();
    let request = client
        .request()
        .set_attribute()
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .build()
        .expect("the fluent builder returns the typed request without sending it");

    assert_eq!(request.unique_identifier(), None);
    assert_eq!(
        request.new_attribute().item().tag().raw(),
        typed::Description::TAG
    );
}

#[test]
fn detached_set_attribute_builder_builds_without_a_client_and_refuses_execution() {
    let builder = SetAttributeBuilder::detached()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Description>::new("managed by C, Java, and Python".to_owned())
                .expect("Description uses a catalogued Text String value"),
        );
    let request = builder
        .build_request()
        .expect("detached builders construct the existing typed request");
    assert_eq!(request.unique_identifier(), Some("key-42"));
    assert_eq!(
        request.new_attribute().item().tag().raw(),
        typed::Description::TAG
    );

    let error = SetAttributeBuilder::detached()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Description>::new("managed by C, Java, and Python".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .execute(&CodecLimits::defaults())
        .expect_err("a detached builder cannot send without an explicit client");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
}

#[test]
fn set_attribute_builder_rejects_missing_and_wrong_type_attributes_before_exchange() {
    let mut client = failed_request_client();
    assert_eq!(
        client.request().set_attribute().validate(),
        Err(FluentBuildError::MissingSetAttributeAttribute)
    );

    let duplicate = client
        .request()
        .set_attribute()
        .attribute(
            Attribute::<typed::Description>::new("first".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .attribute(
            Attribute::<typed::Description>::new("second".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .validate();
    assert_eq!(duplicate, Err(FluentBuildError::InvalidAttributeValue));

    let (mut client, fake, _) = client_for(ExchangeScript::FailBeforeWrite);
    let error = client
        .request()
        .set_attribute()
        .unique_identifier("key-42")
        .attribute_item(item(typed::Description::TAG, Value::integer(17)))
        .execute(&CodecLimits::defaults())
        .expect_err("a catalogued attribute with the wrong TTLV type is rejected locally");

    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(fake.borrow().exchange_count(), 0);
}

#[test]
fn set_attribute_builder_executes_one_typed_exchange_and_converts_to_batch() {
    let mut batch_client = failed_request_client();
    let batch_item = batch_client
        .request()
        .set_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .to_batch_item()
        .expect("valid Set Attribute request converts to a typed batch item");
    assert_eq!(batch_item.operation(), 0x0000_0031);
    assert!(matches!(
        batch_item.request(),
        ClientRequest::SetAttribute(_)
    ));

    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: set_attribute_response_bytes(),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .set_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .with_options(RequestOptions::default())
        .with_asynchronous_indicator(3)
        .execute(&CodecLimits::defaults())
        .expect("Set Attribute executes through one existing typed exchange");

    assert_eq!(
        response
            .outcome()
            .response()
            .set_attribute()
            .and_then(|result| result.unique_identifier()),
        Some("key-42")
    );
    assert_eq!(fake.borrow().exchange_count(), 1);
}

#[test]
fn set_attribute_builder_constructs_a_vendor_attribute_and_rejects_non_attribute_tags() {
    let mut client = failed_request_client();
    let value = item(typed::Description::TAG, Value::text_string("eu".to_owned()));
    let request = client
        .request()
        .set_attribute()
        .vendor_attribute("Vendor_Name.1", "region", &value)
        .build_request()
        .expect("Vendor Attribute helper constructs the required KMIP structure");
    let vendor = request.new_attribute().item();
    assert_eq!(vendor.tag().raw(), 0x0042_0008);
    assert_eq!(
        vendor
            .as_structure()
            .expect("Vendor Attribute is a Structure")
            .children()
            .len(),
        3
    );

    let mut client = failed_request_client();
    assert_eq!(
        client
            .request()
            .set_attribute()
            .attribute_item(item(0x0042_005C, Value::enumeration(1)))
            .validate(),
        Err(FluentBuildError::InvalidAttributeValue)
    );
}

fn response_bytes(operation: u32, status: u32, correlation: Option<&[u8]>) -> Vec<u8> {
    let mut item_fields = vec![
        test_item(0x0042_005C, Value::enumeration(operation)),
        test_item(0x0042_007F, Value::enumeration(status)),
    ];
    if let Some(correlation) = correlation {
        item_fields.push(test_item(
            0x0042_0006,
            Value::byte_string(correlation.to_vec()),
        ));
        item_fields.push(test_item(0x0042_007C, Value::structure(Structure::new())));
    } else {
        let mut payload = Structure::new();
        payload
            .try_push(test_item(0x0042_0057, Value::enumeration(2)))
            .expect("response Object Type fits");
        payload
            .try_push(test_item(
                0x0042_0094,
                Value::text_string("key-42".to_owned()),
            ))
            .expect("response identifier fits");
        item_fields.push(test_item(0x0042_007C, Value::structure(payload)));
    }
    let mut message = vec![test_item(
        0x0042_007A,
        Value::structure(test_structure([
            test_item(
                0x0042_0069,
                Value::structure(test_structure([
                    test_item(0x0042_006A, Value::integer(2)),
                    test_item(0x0042_006B, Value::integer(1)),
                ])),
            ),
            test_item(0x0042_0092, Value::date_time(1)),
            test_item(0x0042_000D, Value::integer(1)),
        ])),
    )];
    message.push(test_item(
        0x0042_000F,
        Value::structure(test_structure(item_fields)),
    ));
    encode_message_for_test(test_structure(message), &CodecLimits::defaults())
        .expect("fixture response is valid TTLV")
}

fn attribute_success_response_bytes(operation: u32) -> Vec<u8> {
    let mut payload = Structure::new();
    payload
        .try_push(test_item(
            0x0042_0094,
            Value::text_string("key-42".to_owned()),
        ))
        .expect("attribute operation response identifier fits");
    let mut message = vec![test_item(
        0x0042_007A,
        Value::structure(test_structure([
            test_item(
                0x0042_0069,
                Value::structure(test_structure([
                    test_item(0x0042_006A, Value::integer(2)),
                    test_item(0x0042_006B, Value::integer(1)),
                ])),
            ),
            test_item(0x0042_0092, Value::date_time(1)),
            test_item(0x0042_000D, Value::integer(1)),
        ])),
    )];
    message.push(test_item(
        0x0042_000F,
        Value::structure(test_structure([
            test_item(0x0042_005C, Value::enumeration(operation)),
            test_item(0x0042_007F, Value::enumeration(0)),
            test_item(0x0042_007C, Value::structure(payload)),
        ])),
    ));
    encode_message_for_test(test_structure(message), &CodecLimits::defaults())
        .expect("attribute operation fixture response is valid TTLV")
}

fn set_attribute_response_bytes() -> Vec<u8> {
    let payload = test_structure([test_item(
        0x0042_0094,
        Value::text_string("key-42".to_owned()),
    )]);
    let batch_item = test_structure([
        test_item(0x0042_005C, Value::enumeration(0x0000_0031)),
        test_item(0x0042_007F, Value::enumeration(0)),
        test_item(0x0042_007C, Value::structure(payload)),
    ]);
    let header = test_structure([
        test_item(
            0x0042_0069,
            Value::structure(test_structure([
                test_item(0x0042_006A, Value::integer(2)),
                test_item(0x0042_006B, Value::integer(1)),
            ])),
        ),
        test_item(0x0042_0092, Value::date_time(1)),
        test_item(0x0042_000D, Value::integer(1)),
    ]);
    encode_message_for_test(
        test_structure([
            test_item(0x0042_007A, Value::structure(header)),
            test_item(0x0042_000F, Value::structure(batch_item)),
        ]),
        &CodecLimits::defaults(),
    )
    .expect("Set Attribute response fixture is valid TTLV")
}

fn add_attribute_response_bytes() -> Vec<u8> {
    let payload = test_structure([test_item(
        0x0042_0094,
        Value::text_string("server-key-42".to_owned()),
    )]);
    let batch_item = test_structure([
        test_item(0x0042_005C, Value::enumeration(0x0000_000D)),
        test_item(0x0042_007F, Value::enumeration(0)),
        test_item(0x0042_007C, Value::structure(payload)),
    ]);
    let header = test_structure([
        test_item(
            0x0042_0069,
            Value::structure(test_structure([
                test_item(0x0042_006A, Value::integer(2)),
                test_item(0x0042_006B, Value::integer(1)),
            ])),
        ),
        test_item(0x0042_0092, Value::date_time(1)),
        test_item(0x0042_000D, Value::integer(1)),
    ]);
    encode_message_for_test(
        test_structure([
            test_item(0x0042_007A, Value::structure(header)),
            test_item(0x0042_000F, Value::structure(batch_item)),
        ]),
        &CodecLimits::defaults(),
    )
    .expect("Add Attribute response fixture is valid TTLV")
}

fn delete_attribute_response_bytes() -> Vec<u8> {
    let payload = test_structure([test_item(
        0x0042_0094,
        Value::text_string("server-key-42".to_owned()),
    )]);
    let batch_item = test_structure([
        test_item(0x0042_005C, Value::enumeration(0x0000_000F)),
        test_item(0x0042_007F, Value::enumeration(0)),
        test_item(0x0042_007C, Value::structure(payload)),
    ]);
    let header = test_structure([
        test_item(
            0x0042_0069,
            Value::structure(test_structure([
                test_item(0x0042_006A, Value::integer(2)),
                test_item(0x0042_006B, Value::integer(1)),
            ])),
        ),
        test_item(0x0042_0092, Value::date_time(1)),
        test_item(0x0042_000D, Value::integer(1)),
    ]);
    encode_message_for_test(
        test_structure([
            test_item(0x0042_007A, Value::structure(header)),
            test_item(0x0042_000F, Value::structure(batch_item)),
        ]),
        &CodecLimits::defaults(),
    )
    .expect("Delete Attribute response fixture is valid TTLV")
}

#[test]
fn add_attribute_builder_preserves_explicit_and_vendor_attribute_items() {
    let mut client = failed_request_client();
    let extension = client
        .request()
        .add_attribute()
        .attribute_item(item(
            0x0042_00FC,
            Value::text_string("extension".to_owned()),
        ))
        .build_request()
        .expect("an explicit allocated TTLV Item is preserved");
    assert_eq!(extension.new_attribute().item().tag().raw(), 0x0042_00FC);

    let value = item(0x0042_00FD, Value::text_string("west".to_owned()));
    let vendor = client
        .request()
        .add_attribute()
        .vendor_attribute("Vendor_Name.1", "region", &value)
        .build_request()
        .expect("the vendor helper constructs a KMIP Vendor Attribute");
    assert_eq!(vendor.new_attribute().item().tag().raw(), 0x0042_0008);

    let invalid_vendor = client
        .request()
        .add_attribute()
        .vendor_attribute("Vendor Name", "region", &value)
        .vendor_attribute("Vendor_Name.1", "", &value)
        .validate();
    assert_eq!(invalid_vendor, Err(FluentBuildError::InvalidAttributeValue));
}

#[test]
fn detached_add_attribute_builder_builds_without_a_client_and_refuses_execution() {
    let request = AddAttributeBuilder::detached()
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .build()
        .expect("a detached builder builds the existing typed request");
    assert_eq!(request.unique_identifier(), None);

    let error = AddAttributeBuilder::detached()
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .execute(&CodecLimits::defaults())
        .expect_err("a detached builder cannot execute without an explicit client");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
}

#[test]
fn add_attribute_builder_executes_once_and_returns_the_typed_result() {
    let mut batch_client = failed_request_client();
    let batch_item = batch_client
        .request()
        .add_attribute()
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .to_batch_item()
        .expect("valid Add Attribute requests convert to typed batch items");
    assert_eq!(batch_item.operation(), 0x0000_000D);
    assert!(matches!(
        batch_item.request(),
        ClientRequest::AddAttribute(_)
    ));

    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: add_attribute_response_bytes(),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .add_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Description>::new("managed by fluent".to_owned())
                .expect("Description uses a catalogued Text String value"),
        )
        .with_options(RequestOptions::default())
        .with_asynchronous_indicator(3)
        .execute(&CodecLimits::defaults())
        .expect("Add Attribute uses one existing typed exchange");

    assert_eq!(
        response
            .outcome()
            .response()
            .add_attribute()
            .and_then(|result| result.unique_identifier()),
        Some("server-key-42")
    );
    assert_eq!(fake.borrow().exchange_count(), 1);
}

#[test]
fn add_attribute_builder_rejects_wrong_type_and_duplicate_new_attributes_before_send() {
    let (mut client, fake, _) = client_for(ExchangeScript::FailBeforeWrite);
    let error = client
        .request()
        .add_attribute()
        .attribute_item(item(typed::Description::TAG, Value::integer(17)))
        .execute(&CodecLimits::defaults())
        .expect_err("a catalogued attribute with the wrong TTLV type is rejected locally");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(fake.borrow().exchange_count(), 0);

    let mut client = failed_request_client();
    assert!(
        client
            .request()
            .add_attribute()
            .attribute(
                Attribute::<typed::Description>::new("first".to_owned())
                    .expect("Description uses a catalogued Text String value"),
            )
            .attribute(
                Attribute::<typed::Description>::new("second".to_owned())
                    .expect("Description uses a catalogued Text String value"),
            )
            .validate()
            .is_err()
    );
}

#[test]
fn symmetric_key_builder_requires_algorithm_length_and_usage_mask() {
    let mut client = failed_request_client();
    let error = client
        .request()
        .create_symmetric_key()
        .build()
        .err()
        .expect("all security-relevant key properties are required");
    assert_eq!(error, FluentBuildError::MissingCryptographicAlgorithm);

    let mut client = failed_request_client();
    let error = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .build()
        .err()
        .expect("a preset does not silently choose key usage");
    assert_eq!(error, FluentBuildError::MissingCryptographicUsageMask);

    let error = CreateSymmetricKeyBuilder::detached()
        .algorithm(kmipkit_protocol::CryptographicAlgorithm::from_raw(3))
        .build()
        .err()
        .expect("algorithm alone does not select a key length or usage policy");
    assert_eq!(error, FluentBuildError::MissingCryptographicLength);
}

#[test]
fn fluent_build_errors_have_stable_user_facing_messages() {
    let cases = [
        (
            FluentBuildError::MissingCryptographicAlgorithm,
            "Create Symmetric Key requires Cryptographic Algorithm",
        ),
        (
            FluentBuildError::MissingCryptographicLength,
            "Create Symmetric Key requires Cryptographic Length",
        ),
        (
            FluentBuildError::MissingCryptographicUsageMask,
            "Create Symmetric Key requires Cryptographic Usage Mask",
        ),
        (
            FluentBuildError::InvalidAttributeValue,
            "fluent Object Attribute value is invalid",
        ),
        (
            FluentBuildError::InvalidProtocolVersions,
            "fluent Discover Versions offers are empty or unsupported",
        ),
        (
            FluentBuildError::MissingUsageLimitsCount,
            "Get Usage Allocation requires Usage Limits Count",
        ),
        (
            FluentBuildError::MissingAddAttributeValue,
            "Add Attribute requires a New Attribute",
        ),
        (
            FluentBuildError::MissingModifyAttributeValue,
            "Modify Attribute requires a New Attribute",
        ),
        (
            FluentBuildError::MissingSetAttributeValue,
            "Set Attribute requires a New Attribute",
        ),
        (
            FluentBuildError::MissingAdjustAttributeReference,
            "Adjust Attribute requires an Attribute Reference",
        ),
        (
            FluentBuildError::MissingAdjustAttributeType,
            "Adjust Attribute requires an Adjustment Type",
        ),
        (
            FluentBuildError::MissingAddAttributeAttribute,
            "Add Attribute requires one New Attribute",
        ),
        (
            FluentBuildError::MessageExtensionTagNotObjectAttribute,
            "KMIP message extension tags are not Object Attributes",
        ),
        (
            FluentBuildError::DuplicateAttributePosition,
            "fluent Object Attribute positions must be unique",
        ),
        (
            FluentBuildError::AttributePositionOutOfBounds,
            "fluent Object Attribute position is outside the final attribute list",
        ),
        (
            FluentBuildError::InvalidRequest,
            "fluent request failed typed request validation",
        ),
        (
            FluentBuildError::InvalidTtlvValue,
            "fluent TTLV value could not be represented",
        ),
        (
            FluentBuildError::MissingClientForExecution,
            "detached fluent builder has no client for execution",
        ),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn aes_256_builder_emits_typed_attributes_and_interpreted_text_name() {
    let mut client = failed_request_client();
    let request = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .name("payments-key")
        .build()
        .expect("the required typed values are present");

    let attributes = request.attributes().as_items();
    assert_eq!(attributes.len(), 4);
    assert_eq!(
        attributes[0].tag().raw(),
        typed::CryptographicAlgorithm::TAG
    );
    assert_eq!(attributes[0].item_type(), ItemType::Enumeration);
    assert_eq!(read_enumeration(&attributes[0]), Some(3));
    assert_eq!(attributes[1].tag().raw(), typed::CryptographicLength::TAG);
    assert_eq!(read_integer(&attributes[1]), Some(256));
    assert_eq!(
        attributes[2].tag().raw(),
        typed::CryptographicUsageMask::TAG
    );
    assert_eq!(read_integer(&attributes[2]), Some(12));
    assert_eq!(attributes[3].tag().raw(), typed::Name::TAG);
    let name = attributes[3]
        .as_structure()
        .expect("Name is a Structure")
        .children()
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(name.len(), 2);
    assert_eq!(name[0].tag().raw(), 0x0042_0054);
    assert_eq!(read_enumeration(name[0]), Some(1));
    assert_eq!(name[1].tag().raw(), 0x0042_0055);
    assert!(name[1].with_value(|value| matches!(
        value,
        ValueView::TextString(name) if name == "payments-key"
    )));
}

#[test]
fn explicit_extension_tag_attribute_item_is_preserved_without_reinterpretation() {
    let unknown = item(0x0054_0ABC, Value::integer(7));
    let mut client = failed_request_client();
    let request = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute_item(unknown)
        .build_request()
        .expect("an explicitly typed unknown tag is retained as a raw Item");

    let extension = request
        .attributes()
        .as_items()
        .iter()
        .find(|attribute| attribute.tag().raw() == 0x0054_0ABC)
        .expect("the extension tag remains present");
    assert!(extension.with_value(|value| matches!(value, ValueView::Integer(7))));
}

#[test]
fn vendor_attribute_copies_every_supported_ttlv_value_kind() {
    let mut nested = Structure::new();
    nested
        .try_push(item(0x0042_005C, Value::text_string("nested".to_owned())))
        .expect("nested structure item is valid");
    let values = [
        Value::structure(nested),
        Value::integer(-7),
        Value::long_integer(-9),
        Value::big_integer(vec![0x01, 0x02]),
        Value::enumeration(3),
        Value::boolean(true),
        Value::text_string("text".to_owned()),
        Value::byte_string(vec![0x00, 0xFF]),
        Value::date_time(1),
        Value::interval(2),
        Value::date_time_extended(3),
    ];
    let mut builder = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT);
    for value in values {
        let source = item(0x0042_005C, value);
        builder = builder.vendor_attribute("Vendor_Name.1", "sample", &source);
    }
    let request = builder
        .build_request()
        .expect("vendor value cloning preserves all supported TTLV value kinds");
    assert_eq!(request.attributes().len(), 14);
}

#[test]
fn catalogued_attribute_item_rejects_a_wrong_ttlv_type() {
    let wrong_type = item(typed::CryptographicAlgorithm::TAG, Value::integer(3));
    let mut client = failed_request_client();
    let builder = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute_item(wrong_type);
    assert_eq!(
        builder
            .build()
            .err()
            .expect("catalogued tags keep their assigned TTLV type"),
        FluentBuildError::InvalidAttributeValue
    );
}

#[test]
fn explicit_generic_attribute_and_vendor_attribute_are_retained() {
    let explicit = item(
        typed::ContactInformation::TAG,
        Value::text_string("expert-value".to_owned()),
    );
    let catalogued = Attribute::<typed::Description>::new("managed by fluent".to_owned())
        .expect("catalogued Text String attribute");
    let mut client = failed_request_client();
    let request = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute(catalogued)
        .attribute_item(explicit)
        .vendor_attribute(
            "Vendor_Name.1",
            "region",
            &item(0x0042_005C, Value::text_string("eu".to_owned())),
        )
        .build()
        .expect("valid expert attributes are preserved");

    let attributes = request.attributes().as_items();
    assert_eq!(attributes.len(), 6);
    assert_eq!(attributes[3].tag().raw(), typed::Description::TAG);
    assert_eq!(attributes[4].tag().raw(), typed::ContactInformation::TAG);
    assert_eq!(attributes[5].tag().raw(), typed::VendorAttribute::TAG);
    let vendor_fields = attributes[5]
        .as_structure()
        .expect("Vendor Attribute is a Structure")
        .children()
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(vendor_fields.len(), 3);
    assert_eq!(vendor_fields[0].tag().raw(), 0x0042_009D);
    assert_eq!(vendor_fields[1].tag().raw(), 0x0042_000A);
    assert_eq!(vendor_fields[2].tag().raw(), 0x0042_000B);
    assert!(vendor_fields[2].with_value(|value| matches!(
        value,
        ValueView::TextString(value) if value == "eu"
    )));
}

#[test]
fn expert_attribute_positions_apply_to_the_final_ordered_attribute_sequence() {
    let request = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .name("ordered-key")
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 0 },
            item(
                typed::ContactInformation::TAG,
                Value::text_string("first".to_owned()),
            ),
        )
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 2 },
            item(
                typed::Description::TAG,
                Value::text_string("middle".to_owned()),
            ),
        )
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 6 },
            item(typed::Comment::TAG, Value::text_string("last".to_owned())),
        )
        .build_request()
        .expect("explicit positions fit the final attribute sequence");

    let attributes = request.attributes().as_items();
    assert_eq!(attributes.len(), 7);
    assert_eq!(attributes[0].tag().raw(), typed::ContactInformation::TAG);
    assert_eq!(
        attributes[1].tag().raw(),
        typed::CryptographicAlgorithm::TAG
    );
    assert_eq!(attributes[2].tag().raw(), typed::Description::TAG);
    assert_eq!(attributes[3].tag().raw(), typed::CryptographicLength::TAG);
    assert_eq!(
        attributes[4].tag().raw(),
        typed::CryptographicUsageMask::TAG
    );
    assert_eq!(attributes[5].tag().raw(), typed::Name::TAG);
    assert_eq!(attributes[6].tag().raw(), typed::Comment::TAG);
    for (position, expected) in [(0, "first"), (2, "middle"), (6, "last")] {
        assert!(attributes[position].with_value(|value| matches!(
            value,
            ValueView::TextString(actual) if actual == expected
        )));
    }
}

#[test]
fn expert_attribute_positions_reject_duplicate_and_out_of_range_indices() {
    let duplicate = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 0 },
            item(
                typed::ContactInformation::TAG,
                Value::text_string("one".to_owned()),
            ),
        )
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 0 },
            item(
                typed::ContactInformation::TAG,
                Value::text_string("two".to_owned()),
            ),
        )
        .build_request();
    assert_eq!(
        duplicate.err(),
        Some(FluentBuildError::DuplicateAttributePosition)
    );

    let out_of_range = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 4 },
            item(
                typed::ContactInformation::TAG,
                Value::text_string("too late".to_owned()),
            ),
        )
        .build_request();
    assert_eq!(
        out_of_range.err(),
        Some(FluentBuildError::AttributePositionOutOfBounds)
    );
}

#[test]
fn expert_attribute_positions_keep_type_validation_and_extension_tags_raw() {
    let wrong_type = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 0 },
            item(typed::CryptographicAlgorithm::TAG, Value::integer(3)),
        )
        .build_request();
    assert_eq!(
        wrong_type.err(),
        Some(FluentBuildError::InvalidAttributeValue)
    );

    let extension = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 0 },
            item(0x0054_0001, Value::integer(7)),
        )
        .build_request()
        .expect("a positioned explicit extension Item remains unchanged");
    assert_eq!(
        extension.attributes().as_items()[0].tag().raw(),
        0x0054_0001
    );
}

#[test]
fn rejected_expert_attribute_position_is_not_sent() {
    let mut client = failed_request_client();
    let error = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 0 },
            item(
                typed::ContactInformation::TAG,
                Value::text_string("one".to_owned()),
            ),
        )
        .attribute_at(
            FluentAttributePosition::ObjectAttributes { index: 0 },
            item(
                typed::ContactInformation::TAG,
                Value::text_string("two".to_owned()),
            ),
        )
        .execute(&CodecLimits::defaults())
        .expect_err("duplicate positions fail before exchange");

    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert!(!error.to_string().contains("one"));
    assert!(!error.to_string().contains("two"));
}

#[test]
fn get_and_destroy_builders_require_a_typed_unique_identifier() {
    let mut client = failed_request_client();
    let get = client
        .request()
        .get(UniqueIdentifier::from("key-42"))
        .build();
    assert_eq!(
        get.unique_identifier(),
        Some(&UniqueIdentifier::from("key-42"))
    );

    let mut client = failed_request_client();
    let destroy = client
        .request()
        .destroy(UniqueIdentifier::from("key-42"))
        .build();
    assert_eq!(
        destroy.unique_identifier(),
        Some(&UniqueIdentifier::from("key-42"))
    );
}

#[test]
fn builder_request_is_the_existing_typed_create_request() {
    let mut client = failed_request_client();
    let request: CreateRequest = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .build()
        .expect("the fluent API returns the existing request type");
    assert_eq!(request.object_type().raw(), 2);
}

#[test]
fn detached_create_builder_can_build_reusable_typed_requests_without_a_client() {
    let builder = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .name("detached-key");

    let first = builder
        .build_request()
        .expect("detached builders construct a typed request");
    let second = builder
        .build_request()
        .expect("building a batch item does not consume the builder state");

    assert_eq!(first.attributes().len(), second.attributes().len());

    let detached = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT);
    let error = detached
        .execute(&CodecLimits::defaults())
        .expect_err("a detached builder cannot execute without a client");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
}

#[test]
fn execute_uses_typed_create_and_returns_the_existing_create_outcome() {
    let response = response_bytes(1, 0, None);
    let (mut client, _, captured_request) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .name("payments-key")
        .execute(&CodecLimits::defaults())
        .expect("the existing typed Create route completes the exchange");

    assert_eq!(response.outcome().operation(), ClientOperation::Create);
    match response.outcome() {
        ClientBatchOutcome::CreateCompleted(create) => assert!(matches!(
            create.unique_identifier(),
            Some(UniqueIdentifier::TextString(identifier)) if identifier == "key-42"
        )),
        outcome => panic!("expected typed Create response, got {outcome:?}"),
    }
    assert!(
        crate::asynchronous_execution_test_support::request_contains(
            &captured_request,
            b"payments-key"
        )
    );
}

#[test]
fn ping_fluent_builder_builds_the_existing_typed_request_and_executes_once() {
    let request = failed_request_client()
        .request()
        .ping()
        .build_request()
        .expect("Ping's empty payload is a valid typed request");
    assert_eq!(request, PingRequest::new());
    let batch_item = failed_request_client().request().ping().to_batch_item();
    assert_eq!(batch_item.operation(), PING_OPERATION);

    let response =
        asynchronous_response_bytes(PING_OPERATION, 0, None, None, Some(test_structure([])));
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: vec![2, 5],
    });
    let result = client
        .request()
        .ping()
        .execute(&CodecLimits::defaults())
        .expect("the scripted Ping response is valid");

    assert_eq!(
        result.outcome().operation(),
        crate::execute::ClientOperation::Ping
    );
    assert_eq!(result.outcome().result().status().raw(), 0);
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn discover_versions_builder_preserves_offers_and_executes_once() {
    let request = failed_request_client()
        .request()
        .discover_versions()
        .protocol_versions(vec![ProtocolVersion::V2_0, ProtocolVersion::V2_1])
        .build_request()
        .expect("catalogued protocol offers build a typed Discover Versions request");
    assert_eq!(
        request.protocol_versions(),
        &[ProtocolVersion::V2_0, ProtocolVersion::V2_1]
    );
    assert_eq!(
        DiscoverVersionsRequest::new().protocol_versions(),
        &[ProtocolVersion::V2_1]
    );
    let batch_item = failed_request_client()
        .request()
        .discover_versions()
        .to_batch_item()
        .expect("Discover Versions converts to the existing typed batch item");
    assert_eq!(batch_item.operation(), DISCOVER_VERSIONS_OPERATION);

    let response = asynchronous_response_bytes(
        DISCOVER_VERSIONS_OPERATION,
        0,
        None,
        None,
        Some(test_structure([])),
    );
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: vec![2, 5],
    });
    let result = client
        .request()
        .discover_versions()
        .execute(&CodecLimits::defaults())
        .expect("the scripted empty Discover Versions result is valid");

    assert_eq!(
        result.outcome().operation(),
        crate::execute::ClientOperation::DiscoverVersions
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn discover_versions_builder_rejects_invalid_offers_before_transport() {
    assert_eq!(
        failed_request_client()
            .request()
            .discover_versions()
            .protocol_versions(Vec::new())
            .build_request()
            .expect_err("an explicit empty offer is invalid"),
        FluentBuildError::InvalidProtocolVersions
    );
    assert_eq!(
        failed_request_client()
            .request()
            .discover_versions()
            .protocol_versions(vec![ProtocolVersion::from_raw(1, 4)])
            .validate()
            .expect_err("an uncatalogued version cannot be offered"),
        FluentBuildError::InvalidProtocolVersions
    );

    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);
    let error = client
        .request()
        .discover_versions()
        .protocol_versions(Vec::new())
        .execute(&CodecLimits::defaults())
        .expect_err("invalid offers fail before transport");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn execute_exposes_pending_correlation_without_polling() {
    let response = response_bytes(1, 2, Some(b"pending-correlation"));
    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .with_asynchronous_indicator(1)
        .execute(&CodecLimits::defaults())
        .expect("Pending remains an explicit typed outcome");

    assert_eq!(response.outcome().operation(), ClientOperation::Create);
    match response.outcome() {
        ClientBatchOutcome::Pending(pending) => {
            assert_eq!(
                pending.asynchronous_correlation_value(),
                b"pending-correlation"
            );
        }
        outcome => panic!("expected Pending, got {outcome:?}"),
    }
    assert_eq!(fake.borrow().exchange_count(), 1);
}

#[test]
fn invalid_fluent_create_execution_keeps_not_sent_delivery_state() {
    let (mut client, fake, _) = client_for(ExchangeScript::FailBeforeWrite);
    let error = client
        .request()
        .create_symmetric_key()
        .execute(&CodecLimits::defaults())
        .expect_err("required fluent fields are validated before transport");

    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(fake.borrow().exchange_count(), 0);
}

#[test]
fn query_builder_preserves_functions_and_groups_and_executes_once() {
    let request = failed_request_client()
        .request()
        .query()
        .functions(vec![QueryFunction::OPERATIONS, QueryFunction::OBJECTS])
        .object_groups(vec!["group-b".to_owned(), "group-a".to_owned()])
        .build_request()
        .expect("explicit Query functions form a typed request");
    assert_eq!(
        request.functions(),
        &[QueryFunction::OPERATIONS, QueryFunction::OBJECTS]
    );
    assert_eq!(
        request.object_groups(),
        Some(["group-b".to_owned(), "group-a".to_owned()].as_slice())
    );
    let _: QueryRequest = request;
    let batch_item = failed_request_client()
        .request()
        .query()
        .functions(vec![QueryFunction::OPERATIONS])
        .to_batch_item()
        .expect("Query converts to the existing typed batch item");
    assert_eq!(batch_item.operation(), QUERY_OPERATION);

    let response = asynchronous_response_bytes(
        QUERY_OPERATION,
        0,
        None,
        None,
        Some(test_structure([test_item(
            0x0042_015f,
            Value::structure(test_structure([])),
        )])),
    );
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: vec![2, 5],
    });
    let result = client
        .request()
        .query()
        .functions(vec![QueryFunction::OPERATIONS])
        .execute(&CodecLimits::defaults())
        .expect("the scripted Query response is valid");

    assert_eq!(
        result.outcome().operation(),
        crate::execute::ClientOperation::Query
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn query_builder_rejects_empty_functions_before_transport() {
    assert_eq!(
        failed_request_client()
            .request()
            .query()
            .build_request()
            .expect_err("Query requires at least one function"),
        FluentBuildError::InvalidRequest
    );

    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);
    let error = client
        .request()
        .query()
        .execute(&CodecLimits::defaults())
        .expect_err("an empty Query is rejected before transport");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn check_builder_builds_typed_policy_request_and_executes_once() {
    let identifier = UniqueIdentifier::TextString("checked-key".to_owned());
    let request = failed_request_client()
        .request()
        .check()
        .unique_identifier(identifier.clone())
        .usage_limits_count(3)
        .cryptographic_usage_mask(2)
        .lease_time(60)
        .build_request()
        .expect("explicit Check policy fields build a typed request");
    assert_eq!(request.unique_identifier(), Some(&identifier));
    let _: CheckRequest = request;
    let batch_item = failed_request_client()
        .request()
        .check()
        .to_batch_item()
        .expect("Check converts to the existing typed batch item");
    assert_eq!(batch_item.operation(), CHECK_OPERATION);

    let response = asynchronous_response_bytes(
        CHECK_OPERATION,
        0,
        None,
        None,
        Some(test_structure([test_item(
            0x0042_0094,
            Value::text_string("checked-key".to_owned()),
        )])),
    );
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: vec![2, 5],
    });
    let result = client
        .request()
        .check()
        .unique_identifier(identifier)
        .execute(&CodecLimits::defaults())
        .expect("the scripted Check result is valid");

    assert_eq!(
        result.outcome().operation(),
        crate::execute::ClientOperation::Check
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn fluent_builders_validate_typed_requests_without_sending() {
    let (mut client, fake, _) = client_for(ExchangeScript::FailBeforeWrite);

    assert_eq!(
        client.request().check().usage_limits_count(2).validate(),
        Ok(())
    );
    assert_eq!(
        client
            .request()
            .query()
            .functions(vec![QueryFunction::OPERATIONS])
            .validate(),
        Ok(())
    );
    assert_eq!(
        client
            .request()
            .discover_versions()
            .protocol_versions(vec![ProtocolVersion::V2_1])
            .validate(),
        Ok(())
    );
    assert_eq!(client.request().ping().validate(), Ok(()));

    let comment = || {
        Attribute::<typed::Comment>::new("validated-comment".to_owned())
            .expect("Comment is a catalogued Text String")
    };
    assert_eq!(
        client
            .request()
            .add_attribute()
            .attribute(comment())
            .validate(),
        Ok(())
    );
    assert_eq!(
        client
            .request()
            .set_attribute()
            .attribute(comment())
            .validate(),
        Ok(())
    );
    assert_eq!(
        client
            .request()
            .modify_attribute()
            .current_attribute(CurrentAttribute::from_typed(comment()))
            .new_attribute(NewAttribute::from_typed(comment()))
            .validate(),
        Ok(())
    );
    assert_eq!(
        client
            .request()
            .delete_attribute()
            .current_attribute(comment())
            .validate(),
        Ok(())
    );
    assert_eq!(
        client
            .request()
            .adjust_attribute()
            .attribute_reference(AttributeReference::tag(typed::UsageLimits::TAG))
            .adjustment_type(AdjustmentType::INCREMENT)
            .adjustment_value(AttributeAdjustmentValue::integer(1))
            .validate(),
        Ok(())
    );
    assert_eq!(fake.borrow().exchange_count(), 0);
}

#[test]
fn every_key_preset_builds_a_typed_request_and_batch_item() {
    for (builder, expected_algorithm, expected_length) in [
        (
            CreateSymmetricKeyBuilder::detached().aes_128(),
            kmipkit_protocol::named_values_generated::values::enumeration::cryptographic_algorithm::AES,
            128,
        ),
        (
            CreateSymmetricKeyBuilder::detached().aes_192(),
            kmipkit_protocol::named_values_generated::values::enumeration::cryptographic_algorithm::AES,
            192,
        ),
        (
            CreateSymmetricKeyBuilder::detached().hmac_sha256_256(),
            kmipkit_protocol::named_values_generated::values::enumeration::cryptographic_algorithm::HMAC_SHA256,
            256,
        ),
    ] {
        let request = builder
            .usage_mask(CryptographicUsageMask::MAC_GENERATE)
            .build_request()
            .expect("presets fill only algorithm and length");
        let attributes = request.attributes().as_items();
        assert_eq!(read_enumeration(&attributes[0]), Some(expected_algorithm));
        assert_eq!(read_integer(&attributes[1]), Some(expected_length));
    }

    let item = CreateSymmetricKeyBuilder::detached()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .to_batch_item()
        .expect("a valid fluent request converts to a batch item");
    assert_eq!(item.operation(), 1);

    let mut client = failed_request_client();
    assert_eq!(
        client
            .request()
            .get(UniqueIdentifier::from("key-42"))
            .to_batch_item()
            .operation(),
        10
    );
    let mut client = failed_request_client();
    assert_eq!(
        client
            .request()
            .destroy(UniqueIdentifier::from("key-42"))
            .to_batch_item()
            .operation(),
        20
    );
}

#[test]
fn fluent_attribute_mutation_validation_reports_missing_required_values() {
    let mut client = failed_request_client();

    assert_eq!(
        client
            .request()
            .add_attribute()
            .validate()
            .expect_err("Add Attribute requires a New Attribute"),
        FluentBuildError::MissingAddAttributeAttribute
    );
    assert_eq!(
        client
            .request()
            .modify_attribute()
            .validate()
            .expect_err("Modify Attribute requires a New Attribute"),
        FluentBuildError::MissingModifyAttributeValue
    );
    assert_eq!(
        client
            .request()
            .set_attribute()
            .validate()
            .expect_err("Set Attribute requires a New Attribute"),
        FluentBuildError::MissingSetAttributeAttribute
    );
    assert_eq!(
        client
            .request()
            .adjust_attribute()
            .validate()
            .expect_err("Adjust Attribute requires an Attribute Reference"),
        FluentBuildError::MissingAdjustAttributeReference
    );
    assert_eq!(
        client
            .request()
            .adjust_attribute()
            .attribute_reference(AttributeReference::tag(typed::UsageLimits::TAG))
            .validate()
            .expect_err("Adjust Attribute requires an Adjustment Type"),
        FluentBuildError::MissingAdjustAttributeType
    );
}

#[test]
fn adjust_attribute_value_constructors_preserve_explicit_ttlv_types() {
    let values = [
        (
            AttributeAdjustmentValue::long_integer(-7),
            ItemType::LongInteger,
        ),
        (
            AttributeAdjustmentValue::enumeration(u32::MAX),
            ItemType::Enumeration,
        ),
        (AttributeAdjustmentValue::boolean(true), ItemType::Boolean),
        (
            AttributeAdjustmentValue::text_string("exact value".to_owned()),
            ItemType::TextString,
        ),
        (AttributeAdjustmentValue::date_time(-11), ItemType::DateTime),
        (
            AttributeAdjustmentValue::interval(u32::MAX),
            ItemType::Interval,
        ),
        (
            AttributeAdjustmentValue::date_time_extended(-13),
            ItemType::DateTimeExtended,
        ),
    ];
    let mut client = failed_request_client();

    for (value, expected_type) in values {
        let builder = client
            .request()
            .adjust_attribute()
            .attribute_reference(AttributeReference::tag(typed::UsageLimits::TAG))
            .adjustment_type(AdjustmentType::INCREMENT)
            .adjustment_value(value);
        assert_eq!(builder.validate(), Ok(()));
        let request = builder
            .build_request()
            .expect("an explicit Adjustment Value is retained");
        assert_eq!(
            request
                .adjustment_value()
                .expect("the caller supplied an Adjustment Value")
                .item_type(),
            expected_type
        );
    }
}

#[test]
fn get_constraints_builder_builds_typed_request_and_executes_once() {
    failed_request_client()
        .request()
        .get_constraints()
        .validate()
        .expect("the empty typed Get Constraints request is valid");
    let request = failed_request_client()
        .request()
        .get_constraints()
        .build_request()
        .expect("Get Constraints is an empty typed request");
    assert_eq!(request, GetConstraintsRequest::new());
    let batch_item = failed_request_client()
        .request()
        .get_constraints()
        .to_batch_item();
    assert_eq!(batch_item.operation(), GET_CONSTRAINTS_OPERATION);

    let response = asynchronous_response_bytes(
        GET_CONSTRAINTS_OPERATION,
        0,
        None,
        None,
        Some(test_structure([test_item(
            0x0042_0168,
            Value::structure(test_structure([])),
        )])),
    );
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: vec![2, 5],
    });
    let result = client
        .request()
        .get_constraints()
        .execute(&CodecLimits::defaults())
        .expect("the scripted Get Constraints response is valid");

    assert_eq!(
        result.outcome().operation(),
        crate::execute::ClientOperation::GetConstraints
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn get_usage_allocation_builder_requires_count_and_executes_typed_request() {
    assert_eq!(
        failed_request_client()
            .request()
            .get_usage_allocation()
            .build_request()
            .expect_err("Get Usage Allocation requires its requested count"),
        FluentBuildError::MissingUsageLimitsCount
    );
    failed_request_client()
        .request()
        .get_usage_allocation()
        .usage_limits_count(3)
        .validate()
        .expect("a supplied Usage Limits Count validates locally");

    let identifier = UniqueIdentifier::TextString("limited-key".to_owned());
    let request = failed_request_client()
        .request()
        .get_usage_allocation()
        .usage_limits_count(3)
        .unique_identifier(identifier.clone())
        .build_request()
        .expect("an explicit count forms a typed request");
    assert_eq!(request.usage_limits_count(), 3);
    assert_eq!(request.unique_identifier(), Some(&identifier));
    let _: GetUsageAllocationRequest = request;

    let batch_item = failed_request_client()
        .request()
        .get_usage_allocation()
        .usage_limits_count(3)
        .to_batch_item()
        .expect("Get Usage Allocation converts to the existing typed batch item");
    assert_eq!(batch_item.operation(), GET_USAGE_ALLOCATION_OPERATION);

    let response = asynchronous_response_bytes(
        GET_USAGE_ALLOCATION_OPERATION,
        0,
        None,
        None,
        Some(test_structure([test_item(
            0x0042_0094,
            Value::text_string("limited-key".to_owned()),
        )])),
    );
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: vec![2, 5],
    });
    let result = client
        .request()
        .get_usage_allocation()
        .usage_limits_count(3)
        .unique_identifier(UniqueIdentifier::TextString("limited-key".to_owned()))
        .execute(&CodecLimits::defaults())
        .expect("the scripted usage allocation response is valid");

    assert_eq!(
        result.outcome().operation(),
        crate::execute::ClientOperation::GetUsageAllocation
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn obtain_lease_builder_preserves_identifier_and_executes_once() {
    let identifier = UniqueIdentifier::TextString("leased-key".to_owned());
    let request = failed_request_client()
        .request()
        .obtain_lease()
        .unique_identifier(identifier.clone())
        .build_request()
        .expect("the optional explicit object identifier is a typed request field");
    assert_eq!(request.unique_identifier(), Some(&identifier));
    let _: ObtainLeaseRequest = request;

    let batch_item = failed_request_client()
        .request()
        .obtain_lease()
        .unique_identifier(identifier.clone())
        .to_batch_item()
        .expect("Obtain Lease converts to the existing typed batch item");
    assert_eq!(batch_item.operation(), OBTAIN_LEASE_OPERATION);

    let response = asynchronous_response_bytes(
        OBTAIN_LEASE_OPERATION,
        0,
        None,
        None,
        Some(test_structure([
            test_item(0x0042_0094, Value::text_string("leased-key".to_owned())),
            test_item(0x0042_0049, Value::interval(60)),
            test_item(0x0042_0048, Value::date_time(1)),
        ])),
    );
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response,
        request_write_chunks: vec![2, 5],
    });
    let result = client
        .request()
        .obtain_lease()
        .unique_identifier(identifier)
        .execute(&CodecLimits::defaults())
        .expect("the scripted Obtain Lease result is valid");

    assert_eq!(
        result.outcome().operation(),
        crate::execute::ClientOperation::ObtainLease
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn obtain_lease_builder_validates_placeholder_request_without_sending() {
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);

    client
        .request()
        .obtain_lease()
        .validate()
        .expect("an omitted identifier is valid for an ID Placeholder batch item");

    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn obtain_lease_execute_requires_an_identifier_before_sending() {
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);

    let error = client
        .request()
        .obtain_lease()
        .execute(&CodecLimits::defaults())
        .expect_err("single-request execution has no preceding ID Placeholder");

    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn create_get_and_destroy_execute_with_exchange_options() {
    let (mut client, _, _) = client_for(ExchangeScript::Success {
        response: response_bytes(1, 0, None),
        request_write_chunks: Vec::new(),
    });
    let create = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT)
        .with_options(RequestOptions::default())
        .execute(&CodecLimits::defaults())
        .expect("Create accepts exchange-local options");
    assert_eq!(create.outcome().operation(), ClientOperation::Create);

    let mut client = failed_request_client();
    let get = client
        .request()
        .get(UniqueIdentifier::from("key-42"))
        .with_options(RequestOptions::default())
        .with_asynchronous_indicator(0)
        .execute(&CodecLimits::defaults());
    assert_eq!(
        get.expect_err("Get reaches the scripted transport")
            .delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );

    let mut client = failed_request_client();
    let destroy = client
        .request()
        .destroy(UniqueIdentifier::from("key-42"))
        .with_options(RequestOptions::default())
        .with_asynchronous_indicator(1)
        .execute(&CodecLimits::defaults());
    assert_eq!(
        destroy
            .expect_err("Destroy reaches the scripted transport")
            .delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
}

#[test]
fn attribute_value_mutation_builders_preserve_typed_selectors_and_existing_requests() {
    let mut client = failed_request_client();
    let add = client
        .request()
        .add_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Comment>::new("new-comment".to_owned())
                .expect("Comment is a catalogued Text String"),
        )
        .build_request()
        .expect("Add Attribute has its required New Attribute");
    assert_eq!(add.unique_identifier(), Some("key-42"));
    assert_eq!(add.new_attribute().item().tag().raw(), typed::Comment::TAG);
    assert_eq!(
        client
            .request()
            .add_attribute()
            .attribute(
                Attribute::<typed::Comment>::new("batch-comment".to_owned())
                    .expect("Comment is a catalogued Text String"),
            )
            .to_batch_item()
            .expect("Add Attribute converts to the existing batch item")
            .operation(),
        13
    );

    let modify = client
        .request()
        .modify_attribute()
        .unique_identifier("key-42")
        .current_attribute(CurrentAttribute::from_typed(
            Attribute::<typed::Comment>::new("old-comment".to_owned())
                .expect("Comment is a catalogued Text String"),
        ))
        .new_attribute(NewAttribute::from_typed(
            Attribute::<typed::Comment>::new("updated-comment".to_owned())
                .expect("Comment is a catalogued Text String"),
        ))
        .build_request()
        .expect("Modify Attribute has its required New Attribute");
    assert_eq!(modify.unique_identifier(), Some("key-42"));
    assert_eq!(
        modify
            .current_attribute()
            .expect("the optional current selector is preserved")
            .item()
            .tag()
            .raw(),
        typed::Comment::TAG
    );
    assert_eq!(
        modify.new_attribute().item().tag().raw(),
        typed::Comment::TAG
    );
    assert_eq!(
        client
            .request()
            .modify_attribute()
            .new_attribute(NewAttribute::from_typed(
                Attribute::<typed::Comment>::new("batch-update".to_owned())
                    .expect("Comment is a catalogued Text String"),
            ))
            .to_batch_item()
            .expect("Modify Attribute converts to the existing batch item")
            .operation(),
        14
    );

    let set = client
        .request()
        .set_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Comment>::new("replacement-comment".to_owned())
                .expect("Comment is a catalogued Text String"),
        )
        .build_request()
        .expect("Set Attribute has its required New Attribute");
    assert_eq!(set.unique_identifier(), Some("key-42"));
    assert_eq!(set.new_attribute().item().tag().raw(), typed::Comment::TAG);
    assert_eq!(
        client
            .request()
            .set_attribute()
            .attribute(
                Attribute::<typed::Comment>::new("batch-replacement".to_owned())
                    .expect("Comment is a catalogued Text String"),
            )
            .to_batch_item()
            .expect("Set Attribute converts to the existing batch item")
            .operation(),
        49
    );
}

#[test]
fn attribute_selector_mutation_builders_preserve_explicit_values_and_requests() {
    let mut client = failed_request_client();
    let delete = client
        .request()
        .delete_attribute()
        .unique_identifier("key-42")
        .current_attribute(
            Attribute::<typed::Comment>::new("old-comment".to_owned())
                .expect("Comment is a catalogued Text String"),
        )
        .build_request()
        .expect("Delete Attribute selectors form a valid typed request");
    assert_eq!(delete.unique_identifier(), Some("key-42"));
    assert_eq!(
        delete
            .current_attribute()
            .expect("the selected current value is preserved")
            .item()
            .tag()
            .raw(),
        typed::Comment::TAG
    );
    assert_eq!(
        client
            .request()
            .delete_attribute()
            .unique_identifier("key-42")
            .attribute_reference(AttributeReference::tag(typed::Comment::TAG))
            .to_batch_item()
            .expect("Delete Attribute converts to the existing batch item")
            .operation(),
        15
    );

    let adjust = client
        .request()
        .adjust_attribute()
        .unique_identifier("key-42")
        .attribute_reference(AttributeReference::tag(typed::UsageLimits::TAG))
        .adjustment_type(AdjustmentType::INCREMENT)
        .adjustment_value(AttributeAdjustmentValue::integer(1))
        .build_request()
        .expect("Adjust Attribute retains the selected type and caller value");
    assert_eq!(adjust.unique_identifier(), Some("key-42"));
    assert_eq!(
        adjust.attribute_reference().tag_value(),
        Some(typed::UsageLimits::TAG)
    );
    assert_eq!(adjust.adjustment_type(), AdjustmentType::INCREMENT);
    assert!(adjust.adjustment_value().is_some());
    assert_eq!(
        client
            .request()
            .adjust_attribute()
            .attribute_reference(AttributeReference::tag(typed::UsageLimits::TAG))
            .adjustment_type(AdjustmentType::INCREMENT)
            .adjustment_value(AttributeAdjustmentValue::integer(1))
            .to_batch_item()
            .expect("Adjust Attribute converts to the existing batch item")
            .operation(),
        48
    );
}

#[test]
fn invalid_attribute_mutation_is_rejected_without_sending() {
    let (mut client, fake, _) = client_for(ExchangeScript::FailBeforeWrite);
    let error = client
        .request()
        .add_attribute()
        .attribute_item(item(
            typed::CryptographicLength::TAG,
            Value::text_string("wrong-ttlv-type".to_owned()),
        ))
        .execute(&CodecLimits::defaults())
        .expect_err("a catalogued attribute with the wrong TTLV type is rejected locally");

    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(fake.borrow().exchange_count(), 0);
}

#[test]
fn adjust_attribute_requires_explicit_reference_and_type_before_sending() {
    let mut client = failed_request_client();
    assert_eq!(
        client
            .request()
            .adjust_attribute()
            .build_request()
            .expect_err("the reference is required"),
        FluentBuildError::MissingAdjustAttributeReference
    );

    let (mut client, fake, _) = client_for(ExchangeScript::FailBeforeWrite);
    let error = client
        .request()
        .adjust_attribute()
        .attribute_reference(AttributeReference::tag(typed::UsageLimits::TAG))
        .execute(&CodecLimits::defaults())
        .expect_err("an explicit adjustment type is required before transport");
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(fake.borrow().exchange_count(), 0);
}

#[test]
fn attribute_mutation_builders_execute_the_matching_typed_route_once() {
    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: attribute_success_response_bytes(13),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .add_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Comment>::new("added".to_owned())
                .expect("Comment is a catalogued Text String"),
        )
        .execute(&CodecLimits::defaults())
        .expect("Add Attribute uses its existing typed client route");
    assert_eq!(
        response.outcome().operation(),
        crate::execute::ClientOperation::AddAttribute
    );
    assert_eq!(fake.borrow().exchange_count(), 1);

    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: attribute_success_response_bytes(14),
        request_write_chunks: Vec::new(),
    });
    let builder = client
        .request()
        .modify_attribute()
        .unique_identifier("key-42")
        .current_attribute(CurrentAttribute::from_typed(
            Attribute::<typed::Comment>::new("before-modify".to_owned())
                .expect("Comment is a catalogued Text String"),
        ))
        .new_attribute(NewAttribute::from_typed(
            Attribute::<typed::Comment>::new("modified".to_owned())
                .expect("Comment is a catalogued Text String"),
        ));
    assert_eq!(builder.validate(), Ok(()));
    let response = builder
        .execute(&CodecLimits::defaults())
        .expect("Modify Attribute uses its existing typed client route");
    assert_eq!(
        response.outcome().operation(),
        crate::execute::ClientOperation::ModifyAttribute
    );
    assert_eq!(fake.borrow().exchange_count(), 1);

    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: attribute_success_response_bytes(49),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .set_attribute()
        .unique_identifier("key-42")
        .attribute(
            Attribute::<typed::Comment>::new("set".to_owned())
                .expect("Comment is a catalogued Text String"),
        )
        .execute(&CodecLimits::defaults())
        .expect("Set Attribute uses its existing typed client route");
    assert_eq!(
        response.outcome().operation(),
        crate::execute::ClientOperation::SetAttribute
    );
    assert_eq!(fake.borrow().exchange_count(), 1);

    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: attribute_success_response_bytes(15),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .delete_attribute()
        .unique_identifier("key-42")
        .attribute_reference(AttributeReference::tag(typed::Comment::TAG))
        .execute(&CodecLimits::defaults())
        .expect("Delete Attribute uses its existing typed client route");
    assert_eq!(
        response.outcome().operation(),
        crate::execute::ClientOperation::DeleteAttribute
    );
    assert_eq!(fake.borrow().exchange_count(), 1);

    let (mut client, fake, _) = client_for(ExchangeScript::Success {
        response: attribute_success_response_bytes(48),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .adjust_attribute()
        .unique_identifier("key-42")
        .attribute_reference(AttributeReference::tag(typed::UsageLimits::TAG))
        .adjustment_type(AdjustmentType::INCREMENT)
        .adjustment_value(AttributeAdjustmentValue::integer(1))
        .execute(&CodecLimits::defaults())
        .expect("Adjust Attribute uses its existing typed client route");
    assert_eq!(
        response.outcome().operation(),
        crate::execute::ClientOperation::AdjustAttribute
    );
    assert_eq!(fake.borrow().exchange_count(), 1);
}

// OASIS KMIP v2.1
// §6.1.8, Tables 186–187: retain actual Create fields and reuse typed execution.
#[test]
fn generic_create_builder_preserves_explicit_fields() {
    let mut client = failed_request_client();
    let attributes = AttributeSet::try_new([item(
        typed::ObjectGroup::TAG,
        Value::text_string("explicit-group".to_owned()),
    )])
    .unwrap();
    let masks = test_structure([item(0x0042_0159, Value::integer(3))]);
    let builder = client
        .request()
        .create()
        .object_type(ObjectType::from_raw(2))
        .attributes(attributes)
        .protection_storage_masks(masks);
    assert_eq!(builder.validate(), Ok(()));
    let request = builder.build_request().unwrap();
    assert_eq!(request.object_type(), ObjectType::from_raw(2));
    assert_eq!(request.attributes().len(), 1);
    let attribute = &request.attributes().as_items()[0];
    assert_eq!(attribute.tag().raw(), typed::ObjectGroup::TAG);
    assert!(attribute.with_value(|value| matches!(value,
        ValueView::TextString(value) if value == "explicit-group")));
    let masks = request.protection_storage_masks().unwrap().view();
    assert_eq!(masks.children().len(), 1);
    assert_eq!(masks.children()[0].tag().raw(), 0x0042_0159);
    assert_eq!(read_integer(&masks.children()[0]), Some(3));
}

#[test]
fn generic_create_builder_requires_object_type_before_transport() {
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);
    let builder = client.request().create();
    assert_eq!(
        builder.validate(),
        Err(FluentBuildError::MissingCreateObjectType)
    );
    assert_eq!(
        builder.build_request().err(),
        Some(FluentBuildError::MissingCreateObjectType)
    );
    let error = builder.execute(&CodecLimits::defaults()).unwrap_err();
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(transport.borrow().exchange_count(), 0);
    assert_eq!(
        FluentBuildError::MissingCreateObjectType.to_string(),
        "Create requires Object Type"
    );
}

#[test]
fn generic_create_builder_defaults_only_to_empty_attributes() {
    let mut client = failed_request_client();
    let builder = client
        .request()
        .create()
        .object_type(ObjectType::from_raw(0xf000_0002));
    let request = builder.build_request().unwrap();
    assert_eq!(request.object_type().raw(), 0xf000_0002);
    assert!(request.attributes().is_empty());
    assert!(request.protection_storage_masks().is_none());
    assert_eq!(builder.validate(), Ok(()));
    assert_eq!(builder.to_batch_item().unwrap().operation(), 1);
}

#[test]
fn generic_create_builder_preserves_unknown_attribute_order_and_values() {
    let mut client = failed_request_client();
    let attributes = AttributeSet::try_new([
        item(0x0054_0001, Value::enumeration(0xf000_0001)),
        item(
            typed::ObjectGroup::TAG,
            Value::text_string("group".to_owned()),
        ),
        item(0x0054_0002, Value::integer(17)),
    ])
    .unwrap();
    let request = client
        .request()
        .create()
        .object_type(ObjectType::from_raw(2))
        .attributes(attributes)
        .build_request()
        .unwrap();
    let attributes = request.attributes().as_items();
    assert_eq!(
        attributes
            .iter()
            .map(|attribute| attribute.tag().raw())
            .collect::<Vec<_>>(),
        [0x0054_0001, typed::ObjectGroup::TAG, 0x0054_0002]
    );
    assert_eq!(read_enumeration(&attributes[0]), Some(0xf000_0001));
    assert_eq!(read_integer(&attributes[2]), Some(17));
}

#[test]
fn generic_create_builder_rejects_invalid_cardinality_with_redacted_not_sent_error() {
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);
    let attributes = AttributeSet::try_new([
        item(
            typed::ContactInformation::TAG,
            Value::text_string("PRIVATE_SENTINEL".to_owned()),
        ),
        item(
            typed::ContactInformation::TAG,
            Value::text_string("PRIVATE_SENTINEL".to_owned()),
        ),
    ])
    .unwrap();
    let builder = client
        .request()
        .create()
        .object_type(ObjectType::from_raw(2))
        .attributes(attributes);
    assert_eq!(builder.validate(), Err(FluentBuildError::InvalidRequest));
    assert_eq!(
        builder.build_request().err(),
        Some(FluentBuildError::InvalidRequest)
    );
    let error = builder.execute(&CodecLimits::defaults()).unwrap_err();
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert!(!format!("{error:?} {error}").contains("PRIVATE_SENTINEL"));
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn generic_create_builder_executes_one_typed_exchange_with_explicit_options() {
    use crate::asynchronous_execution_test_support::client_for_with_options_observer;
    use std::cell::RefCell;
    use std::rc::Rc;
    let options = RequestOptions::default()
        .with_wire_encoding(kmipkit_transport::WireEncoding::Ttlv)
        .with_read(kmipkit_transport::TimeoutLimit::Bounded(
            std::time::Duration::from_secs(4),
        ));
    let observed = Rc::new(RefCell::new(Vec::new()));
    let (mut client, transport, captured) = client_for_with_options_observer(
        ExchangeScript::Success {
            response: response_bytes(1, 0, None),
            request_write_chunks: Vec::new(),
        },
        Rc::clone(&observed),
    );
    let response = client
        .request()
        .create()
        .object_type(ObjectType::from_raw(2))
        .with_options(options)
        .with_asynchronous_indicator(1)
        .execute(&CodecLimits::defaults())
        .unwrap();
    assert_eq!(response.outcome().operation(), ClientOperation::Create);
    assert_eq!(response.outcome().result().status().raw(), 0);
    assert_eq!(transport.borrow().exchange_count(), 1);
    assert_eq!(&*observed.borrow(), &[options]);
    let captured = captured.borrow();
    let root = kmipkit_ttlv::codec::decode_with_limits(
        captured.as_ref().unwrap(),
        &CodecLimits::defaults(),
    )
    .unwrap();
    let message = kmipkit_protocol::RequestMessage::try_from_ttlv(
        root.as_structure().unwrap().try_clone().unwrap(),
    )
    .unwrap();
    assert_eq!(message.header().protocol_version(), ProtocolVersion::V2_1);
    assert_eq!(message.header().asynchronous_indicator(), Some(1));
    assert_eq!(message.batch_items().len(), 1);
}

#[test]
fn generic_create_builder_preserves_pending_without_follow_up() {
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response: response_bytes(1, 2, Some(b"create-correlation")),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .create()
        .object_type(ObjectType::from_raw(2))
        .with_asynchronous_indicator(1)
        .execute(&CodecLimits::defaults())
        .unwrap();
    let ClientBatchOutcome::Pending(pending) = response.outcome() else {
        panic!("expected Pending")
    };
    assert_eq!(pending.operation(), ClientOperation::Create);
    assert_eq!(
        pending.asynchronous_correlation_value(),
        b"create-correlation"
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn kmip30_fluent_builders_cover_all_assigned_client_routes() {
    use crate::ClientRequest;
    use kmipkit_protocol::{
        CreateCredentialObject, PasswordCredentialObject, PasswordCredentialObjectFields,
        SecretText,
    };

    let mut client = failed_request_client();
    let id = || UniqueIdentifier::TextString("kmip30-id".to_owned());
    let requests = [
        client.request().create_group(AttributeSet::new()).build(),
        client.request().obliterate(id()).build(),
        client.request().create_user(AttributeSet::new()).build(),
        client
            .request()
            .create_credential(
                AttributeSet::new(),
                CreateCredentialObject::PasswordCredential(
                    PasswordCredentialObject::try_new(PasswordCredentialObjectFields {
                        password: Some(SecretText::new("credential".to_owned())),
                        ..PasswordCredentialObjectFields::default()
                    })
                    .unwrap(),
                ),
            )
            .build(),
        client.request().deactivate(id()).build(),
        client.request().encapsulate(id()).build(),
        client.request().decapsulate(id(), vec![1, 2, 3]).build(),
    ];
    assert!(matches!(requests[0], ClientRequest::CreateGroup(_)));
    assert!(matches!(requests[1], ClientRequest::Obliterate(_)));
    assert!(matches!(requests[2], ClientRequest::CreateUser(_)));
    assert!(matches!(requests[3], ClientRequest::CreateCredential(_)));
    assert!(matches!(requests[4], ClientRequest::Deactivate(_)));
    assert!(matches!(requests[5], ClientRequest::Encapsulate(_)));
    assert!(matches!(requests[6], ClientRequest::Decapsulate(_)));
}

#[test]
#[allow(clippy::too_many_lines)]
fn remaining_fluent_builders_construct_requests_and_cover_execution_routes() {
    let id = || UniqueIdentifier::TextString("remaining-builder-key".to_owned());
    let masks = || ProtectionStorageMasks::from_masks([1, 2]);
    let arbitrary_object = || test_item(0x0054_1234, Value::structure(Structure::new()));
    let unknown_object = || {
        ManagedObject::unknown(ObjectType::from_raw(0x8000_0001), arbitrary_object())
            .expect("the vendor object is retained as a generic managed object")
    };
    let ticket = || {
        Ticket::new(TicketType::LOGIN, SecretBytes::new(vec![1, 2, 3]))
            .expect("the test Login ticket is representable")
    };

    macro_rules! build_valid {
        ($builder:expr) => {{
            let builder = $builder;
            let validated = builder.validate().is_ok();
            let built = builder.build().is_ok();
            assert_eq!(validated, built);
        }};
    }
    macro_rules! execute_once {
        ($builder:expr) => {{
            let error = $builder
                .execute(&CodecLimits::defaults())
                .expect_err("the scripted transport fails after request construction");
            assert_eq!(
                error.delivery_state(),
                Some(kmipkit_transport::RequestDeliveryState::NotSent)
            );
        }};
    }

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .cancel(SecretBytes::new(vec![1, 2]))
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    execute_once!(client.request().cancel(SecretBytes::new(vec![1, 2])));
    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .poll(SecretBytes::new(vec![1, 2]))
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    execute_once!(client.request().poll(SecretBytes::new(vec![1, 2])));
    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .process(SecretBytes::new(vec![1, 2]))
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    execute_once!(client.request().process(SecretBytes::new(vec![1, 2])));
    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .query_async_requests()
            .correlation_values(vec![SecretBytes::new(vec![1, 2])])
            .operations(vec![0x18])
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    execute_once!(client.request().query_async_requests());

    let mut client = failed_request_client();
    let certify = client
        .request()
        .certify()
        .unique_identifier(id())
        .certificate_request_type(1)
        .certificate_request_value(SecretBytes::new(vec![1, 2]))
        .attributes(AttributeSet::new())
        .protection_storage_masks(masks())
        .with_options(RequestOptions::default())
        .asynchronous_indicator(1);
    build_valid!(certify);
    execute_once!(client.request().certify().unique_identifier(id()));

    let mut client = failed_request_client();
    let delegated = client
        .request()
        .delegated_login(Structure::new())
        .lease_time_interval(60)
        .lease_time_date_time(1)
        .request_count(2)
        .usage_limits(Structure::new())
        .with_options(RequestOptions::default())
        .asynchronous_indicator(1);
    build_valid!(delegated);
    execute_once!(client.request().delegated_login(Structure::new()));

    let mut client = failed_request_client();
    let export = client
        .request()
        .export()
        .unique_identifier(id())
        .key_format_type(KeyFormatType::from_raw(1))
        .key_wrap_type(KeyWrapType::from_raw(1))
        .key_compression_type(KeyCompressionType::from_raw(1))
        .key_wrapping_specification(Structure::new())
        .with_options(RequestOptions::default())
        .asynchronous_indicator(1);
    build_valid!(export);
    execute_once!(client.request().export());

    let mut client = failed_request_client();
    let import = client
        .request()
        .import(
            id(),
            ObjectType::from_raw(0x8000_0001),
            AttributeSet::try_new([test_item(
                typed::Description::TAG,
                Value::text_string("imported object".to_owned()),
            )])
            .unwrap(),
            arbitrary_object(),
        )
        .with_options(RequestOptions::default())
        .asynchronous_indicator(1);
    let validated = import.validate().is_ok();
    let built = import.build().is_ok();
    assert_eq!(validated, built);
    let mut client = failed_request_client();
    execute_once!(client.request().import(
        id(),
        ObjectType::from_raw(0x8000_0001),
        AttributeSet::new(),
        arbitrary_object(),
    ));

    let mut client = failed_request_client();
    let import = client
        .request()
        .import_managed_object(id(), unknown_object(), AttributeSet::new())
        .replace_existing(false)
        .key_wrap_type(KeyWrapType::from_raw(1))
        .with_options(RequestOptions::default())
        .asynchronous_indicator(1);
    let validated = import.validate().is_ok();
    let built = import.build().is_ok();
    assert_eq!(validated, built);
    let mut client = failed_request_client();
    execute_once!(client.request().import_managed_object(
        id(),
        unknown_object(),
        AttributeSet::new(),
    ));

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .interop(1, SecretText::new("synthetic".to_owned()))
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(
        client
            .request()
            .interop(1, SecretText::new("synthetic".to_owned()))
    );

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .join_split_key(
                ObjectType::from_raw(2),
                vec![SplitKeyReference::new(id()).with_split_key_threshold(1)],
            )
            .secret_data_type(1)
            .attributes(AttributeSet::new())
            .protection_storage_masks(masks())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(
        client
            .request()
            .join_split_key(ObjectType::from_raw(2), vec![SplitKeyReference::new(id())],)
    );

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .log(SecretText::new("synthetic".to_owned()))
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(
        client
            .request()
            .log(SecretText::new("synthetic".to_owned()))
    );

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .login()
            .lease_time_interval(60)
            .lease_time_date_time(1)
            .request_count(2)
            .usage_limits(Structure::new())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(client.request().login());

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .logout(ticket())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(client.request().logout(ticket()));

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .pkcs11(Structure::new())
            .interface(Structure::new())
            .correlation_value(SecretBytes::new(vec![1, 2]))
            .input_parameters(Structure::new())
    );
    let mut client = failed_request_client();
    execute_once!(client.request().pkcs11(Structure::new()));

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .pkcs11_code(1)
            .interface(Structure::new())
            .correlation_value(SecretBytes::new(vec![1, 2]))
            .input_parameters(Structure::new())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(client.request().pkcs11_vendor(-1));

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .reprovision()
            .certificate_request(Structure::new())
            .certificate(Structure::new())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(client.request().reprovision());

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .set_constraints(Structure::new())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(client.request().set_constraints(Structure::new()));

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .set_defaults()
            .defaults_information(Structure::new())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(client.request().set_defaults());

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .set_endpoint_role(EndpointRole::CLIENT)
            .vendor_identification("coverage".to_owned())
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let mut client = failed_request_client();
    execute_once!(client.request().set_endpoint_role(EndpointRole::CLIENT));

    let mut client = failed_request_client();
    build_valid!(
        client
            .request()
            .validate()
            .certificate(Structure::new())
            .unique_identifier(id())
            .validity_date(1)
            .with_options(RequestOptions::default())
            .asynchronous_indicator(1)
    );
    let invalid = client
        .request()
        .certify()
        .certificate_request_value(SecretBytes::new(vec![1, 2]));
    assert!(invalid.validate().is_err());
    assert!(invalid.build().is_err());
    let mut client = failed_request_client();
    execute_once!(client.request().validate().unique_identifier(id()));
}

#[test]
fn kmip30_create_credential_request_derives_type_from_its_object() {
    let request = kmipkit_protocol::CreateCredentialRequest::new(
        AttributeSet::new(),
        kmip30_password_credential(),
    );

    assert!(request.into_ttlv_payload().is_ok());
}

#[test]
fn kmip30_fluent_execute_requires_an_explicit_v3_version() {
    let (mut client, transport, captured) = client_for(ExchangeScript::FailBeforeWrite);
    let builder = client.request().create_group(AttributeSet::new());
    assert_eq!(builder.validate(), Ok(()));
    let error = builder.execute(&CodecLimits::defaults()).unwrap_err();
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(transport.borrow().exchange_count(), 0);
    assert!(captured.borrow().is_none());
}

// KMIP 3.0 operation conversions: pinned OASIS KMIP 3.0 WD (13 July 2026)
// §11.37 Table 584 and operation request Tables 277, 280, 290, 293, 296, 317, 374.
#[test]
fn kmip30_fluent_batch_conversion_preserves_all_seven_operation_codes_without_sending() {
    let (mut client, transport, captured) = client_for(ExchangeScript::FailBeforeWrite);
    let id = || UniqueIdentifier::Integer(42);
    let batches = [
        client
            .request()
            .create_group(AttributeSet::new())
            .to_batch_item(),
        client.request().obliterate(id()).to_batch_item(),
        client
            .request()
            .create_user(AttributeSet::new())
            .to_batch_item(),
        client
            .request()
            .create_credential(AttributeSet::new(), kmip30_password_credential())
            .to_batch_item(),
        client.request().deactivate(id()).to_batch_item(),
        client.request().encapsulate(id()).to_batch_item(),
        client
            .request()
            .decapsulate(id(), vec![1, 2, 3])
            .to_batch_item(),
    ];
    assert_eq!(
        batches.map(|batch| batch.operation()),
        [0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42]
    );
    assert_eq!(transport.borrow().exchange_count(), 0);
    assert!(captured.borrow().is_none());
}

fn kmip30_password_credential() -> kmipkit_protocol::CreateCredentialObject {
    use kmipkit_protocol::{
        CreateCredentialObject, PasswordCredentialObject, PasswordCredentialObjectFields,
        SecretText,
    };
    CreateCredentialObject::PasswordCredential(
        PasswordCredentialObject::try_new(PasswordCredentialObjectFields {
            password: Some(SecretText::new("CREDENTIAL_PRIVATE_SENTINEL".to_owned())),
            ..PasswordCredentialObjectFields::default()
        })
        .unwrap(),
    )
}

#[test]
fn kmip30_fluent_execute_encodes_all_explicit_v3_routes_once_with_not_sent_failures() {
    macro_rules! assert_route {
        ($method:ident($($argument:expr),*), $operation:literal) => {{
            let (mut client, transport, captured) = client_for(ExchangeScript::FailBeforeWrite);
            let builder = client.request().$method($($argument),*);
            assert_eq!(builder.validate(), Ok(()));
            let error = builder
                .with_options(RequestOptions::default().with_protocol_version(ProtocolVersion::V3_0))
                .execute(&CodecLimits::defaults()).unwrap_err();
            assert_eq!(error.delivery_state(), Some(kmipkit_transport::RequestDeliveryState::NotSent));
            assert_eq!(transport.borrow().exchange_count(), 1);
            let captured = captured.borrow();
            let root = kmipkit_ttlv::codec::decode_with_limits(
                captured.as_ref().unwrap(), &CodecLimits::defaults(),
            ).unwrap();
            let message = kmipkit_protocol::RequestMessage::try_from_ttlv(
                root.as_structure().unwrap().try_clone().unwrap(),
            ).unwrap();
            assert_eq!(message.header().protocol_version(), ProtocolVersion::V3_0);
            assert_eq!(message.batch_items().len(), 1);
            assert_eq!(message.batch_items().next().unwrap().operation(), Some($operation));
        }};
    }
    let id = || UniqueIdentifier::TextString("kmip30-route-id".to_owned());
    assert_route!(create_group(AttributeSet::new()), 0x3c);
    assert_route!(obliterate(id()), 0x3d);
    assert_route!(create_user(AttributeSet::new()), 0x3e);
    assert_route!(
        create_credential(AttributeSet::new(), kmip30_password_credential()),
        0x3f
    );
    assert_route!(deactivate(id()), 0x40);
    assert_route!(encapsulate(id()), 0x41);
    assert_route!(decapsulate(id(), vec![1, 2, 3]), 0x42);
}

#[test]
fn kmip30_fluent_all_routes_reject_explicit_incompatible_versions_before_transport() {
    macro_rules! assert_version_gate {
        ($method:ident($($argument:expr),*)) => {{
            for version in [ProtocolVersion::V2_0, ProtocolVersion::V2_1] {
                let (mut client, transport, captured) = client_for(ExchangeScript::FailBeforeWrite);
                let error = client.request().$method($($argument),*)
                    .with_options(RequestOptions::default().with_protocol_version(version))
                    .execute(&CodecLimits::defaults()).unwrap_err();
                assert_eq!(error.delivery_state(), Some(kmipkit_transport::RequestDeliveryState::NotSent));
                assert_eq!(transport.borrow().exchange_count(), 0);
                assert!(captured.borrow().is_none());
            }
        }};
    }
    let id = || UniqueIdentifier::Integer(42);
    assert_version_gate!(create_group(AttributeSet::new()));
    assert_version_gate!(obliterate(id()));
    assert_version_gate!(create_user(AttributeSet::new()));
    assert_version_gate!(create_credential(
        AttributeSet::new(),
        kmip30_password_credential()
    ));
    assert_version_gate!(deactivate(id()));
    assert_version_gate!(encapsulate(id()));
    assert_version_gate!(decapsulate(id(), vec![1, 2, 3]));
}

fn kmip30_ordered_attributes() -> AttributeSet {
    AttributeSet::try_new([
        item(0x0054_0001, Value::integer(17)),
        item(
            typed::ObjectGroup::TAG,
            Value::text_string("PRIVATE_GROUP_SENTINEL".to_owned()),
        ),
        item(0x0054_0002, Value::enumeration(0xf000_0002)),
    ])
    .unwrap()
}

fn assert_kmip30_ordered_attributes(attribute: &Item) {
    let attributes = attribute.as_structure().unwrap();
    let fields = attributes.children();
    assert_eq!(
        fields
            .iter()
            .map(|field| field.tag().raw())
            .collect::<Vec<_>>(),
        [0x0054_0001, typed::ObjectGroup::TAG, 0x0054_0002]
    );
    assert_eq!(read_integer(&fields[0]), Some(17));
    assert!(fields[1].with_value(|value| matches!(value,
        ValueView::TextString(value) if value == "PRIVATE_GROUP_SENTINEL")));
    assert_eq!(read_enumeration(&fields[2]), Some(0xf000_0002));
}

// KMIP 3.0 WD §§2.1.3.1, 6.1.9/10/13 and 11.11,
// Tables 277/280/290/551.
#[test]
fn kmip30_fluent_create_builders_preserve_attribute_order_and_closed_credential_value() {
    let mut client = failed_request_client();
    let crate::ClientRequest::CreateGroup(group) = client
        .request()
        .create_group(kmip30_ordered_attributes())
        .build()
    else {
        panic!("typed Create Group")
    };
    let payload = group.into_ttlv_payload().unwrap();
    assert_kmip30_ordered_attributes(&payload.view().children()[0]);
    let crate::ClientRequest::CreateUser(user) = client
        .request()
        .create_user(kmip30_ordered_attributes())
        .build()
    else {
        panic!("typed Create User")
    };
    let payload = user.into_ttlv_payload().unwrap();
    assert_kmip30_ordered_attributes(&payload.view().children()[0]);
    let request = client
        .request()
        .create_credential(kmip30_ordered_attributes(), kmip30_password_credential())
        .build();
    assert!(!format!("{request:?}").contains("CREDENTIAL_PRIVATE_SENTINEL"));
    let crate::ClientRequest::CreateCredential(credential) = request else {
        panic!("typed Create Credential")
    };
    let payload = credential.into_ttlv_payload().unwrap();
    let fields = payload.view();
    assert_eq!(fields.children()[0].tag().raw(), 0x0042_0024);
    assert_eq!(read_enumeration(&fields.children()[0]), Some(7));
    assert_kmip30_ordered_attributes(&fields.children()[1]);
    assert_eq!(fields.children()[2].tag().raw(), 0x0042_01A1);
    let credential = fields.children()[2].as_structure().unwrap();
    assert_eq!(credential.children().len(), 1);
    assert_eq!(credential.children()[0].tag().raw(), 0x0042_00A1);
    assert!(credential.children()[0].with_value(|value| matches!(value,
        ValueView::TextString(value) if value == "CREDENTIAL_PRIVATE_SENTINEL")));
}

// KMIP 3.0 WD §6.1.14/15/22, Tables 293/296/317.
#[test]
fn kmip30_fluent_optional_setters_preserve_values_and_protocol_field_order() {
    use kmipkit_protocol::{CryptographicParameters, UniqueIdentifier};
    let parameters = || {
        CryptographicParameters::try_from_ttlv(test_structure([item(
            0x0042_0038,
            Value::enumeration(6),
        )]))
        .unwrap()
    };
    let mut client = failed_request_client();
    let crate::ClientRequest::Deactivate(request) = client
        .request()
        .deactivate(UniqueIdentifier::Integer(42))
        .deactivation_date(1_700_000_000)
        .deactivation_reason(test_structure([item(0x0042_01B9, Value::enumeration(1))]))
        .build()
    else {
        panic!("typed Deactivate")
    };
    let payload = request.into_ttlv_payload().unwrap();
    let fields = payload.view();
    assert_eq!(
        fields
            .children()
            .iter()
            .map(|field| field.tag().raw())
            .collect::<Vec<_>>(),
        [0x0042_0094, 0x0042_01B8, 0x0042_002F]
    );
    assert_eq!(read_integer(&fields.children()[0]), Some(42));
    assert!(
        fields.children()[1].as_structure().unwrap().children()[0]
            .with_value(|value| matches!(value, ValueView::Enumeration(1)))
    );
    assert!(fields.children()[2].with_value(|value| matches!(value,
        ValueView::DateTime(value) if *value == 1_700_000_000)));

    let crate::ClientRequest::Encapsulate(request) = client
        .request()
        .encapsulate(UniqueIdentifier::Integer(42))
        .attributes(kmip30_ordered_attributes())
        .cryptographic_parameters(parameters())
        .build()
    else {
        panic!("typed Encapsulate")
    };
    let payload = request.into_ttlv_payload().unwrap();
    let fields = payload.view();
    assert_eq!(
        fields
            .children()
            .iter()
            .map(|field| field.tag().raw())
            .collect::<Vec<_>>(),
        [0x0042_0094, 0x0042_002B, 0x0042_0125]
    );
    assert_eq!(
        read_enumeration(&fields.children()[1].as_structure().unwrap().children()[0]),
        Some(6)
    );
    assert_kmip30_ordered_attributes(&fields.children()[2]);

    let ciphertext = b"CIPHERTEXT_PRIVATE_SENTINEL".to_vec();
    let request = client
        .request()
        .decapsulate(UniqueIdentifier::Integer(42), ciphertext.clone())
        .attributes(kmip30_ordered_attributes())
        .cryptographic_parameters(parameters())
        .build();
    assert!(!format!("{request:?}").contains("CIPHERTEXT_PRIVATE_SENTINEL"));
    let crate::ClientRequest::Decapsulate(request) = request else {
        panic!("typed Decapsulate")
    };
    assert_eq!(request.ciphertext(), ciphertext);
    let payload = request.into_ttlv_payload().unwrap();
    let fields = payload.view();
    assert_eq!(
        fields
            .children()
            .iter()
            .map(|field| field.tag().raw())
            .collect::<Vec<_>>(),
        [0x0042_0094, 0x0042_002B, 0x0042_00C2, 0x0042_0125]
    );
    assert_eq!(
        read_enumeration(&fields.children()[1].as_structure().unwrap().children()[0]),
        Some(6)
    );
    assert!(fields.children()[2].with_value(|value| matches!(value,
        ValueView::ByteString(value) if value == ciphertext)));
    assert_kmip30_ordered_attributes(&fields.children()[3]);
}

fn kmip30_response_bytes(
    operation: u32,
    status: u32,
    reason: Option<u32>,
    correlation: Option<&[u8]>,
    payload: Option<Structure>,
) -> Vec<u8> {
    crate::execute_test_support::asynchronous_response_bytes_with_version(
        ProtocolVersion::V3_0,
        operation,
        status,
        reason,
        correlation,
        payload,
    )
}

// KMIP 3.0 WD §6.1.22, Tables 317–318.
#[test]
fn kmip30_fluent_success_preserves_typed_encapsulate_fields_options_and_async_header() {
    use crate::asynchronous_execution_test_support::client_for_with_options_observer;
    use crate::execute::Kmip30OperationResponse;
    use std::{cell::RefCell, rc::Rc};
    let options = RequestOptions::default()
        .with_protocol_version(ProtocolVersion::V3_0)
        .with_wire_encoding(kmipkit_transport::WireEncoding::Ttlv)
        .with_read(kmipkit_transport::TimeoutLimit::Bounded(
            std::time::Duration::from_secs(4),
        ));
    let observed = Rc::new(RefCell::new(Vec::new()));
    let (mut client, transport, captured) = client_for_with_options_observer(
        ExchangeScript::Success {
            response: kmip30_response_bytes(
                0x41,
                0,
                None,
                None,
                Some(test_structure([
                    item(
                        0x0042_0094,
                        Value::text_string("RESPONSE_ID_PRIVATE_SENTINEL".to_owned()),
                    ),
                    item(
                        0x0042_00C2,
                        Value::byte_string(b"PUBLIC_CIPHERTEXT_SENTINEL".to_vec()),
                    ),
                ])),
            ),
            request_write_chunks: Vec::new(),
        },
        Rc::clone(&observed),
    );
    let response = client
        .request()
        .encapsulate(UniqueIdentifier::Integer(42))
        .with_options(options)
        .with_asynchronous_indicator(1)
        .execute(&CodecLimits::defaults())
        .unwrap();
    let Kmip30OperationResponse::Encapsulate(typed) = response.kmip30_response().unwrap() else {
        panic!("typed Encapsulate response")
    };
    assert_eq!(
        typed.unique_identifier(),
        Some(&UniqueIdentifier::TextString(
            "RESPONSE_ID_PRIVATE_SENTINEL".to_owned()
        ))
    );
    assert_eq!(typed.data(), Some(b"PUBLIC_CIPHERTEXT_SENTINEL".as_slice()));
    assert_eq!(typed.result().status().raw(), 0);
    assert!(typed.result().reason().is_none());
    assert!(typed.result().message().is_none());
    assert!(
        response
            .outcome()
            .asynchronous_correlation_value()
            .is_none()
    );
    assert_eq!(response.outcome().operation(), ClientOperation::Encapsulate);
    let diagnostics = format!(
        "{typed:?} {response:?} {:?} {}",
        response.outcome(),
        response.outcome()
    );
    assert!(!diagnostics.contains("RESPONSE_ID_PRIVATE_SENTINEL"));
    assert!(!diagnostics.contains("PUBLIC_CIPHERTEXT_SENTINEL"));
    assert_eq!(&*observed.borrow(), &[options]);
    assert_eq!(transport.borrow().exchange_count(), 1);
    let captured = captured.borrow();
    let root = kmipkit_ttlv::codec::decode_with_limits(
        captured.as_ref().unwrap(),
        &CodecLimits::defaults(),
    )
    .unwrap();
    let message = kmipkit_protocol::RequestMessage::try_from_ttlv(
        root.as_structure().unwrap().try_clone().unwrap(),
    )
    .unwrap();
    assert_eq!(message.header().protocol_version(), ProtocolVersion::V3_0);
    assert_eq!(message.header().asynchronous_indicator(), Some(1));
    assert_eq!(message.batch_items().len(), 1);
    assert_eq!(
        message.batch_items().next().unwrap().operation(),
        Some(0x41)
    );
}

#[test]
fn kmip30_fluent_pending_preserves_exact_correlation_without_poll_or_retry() {
    let correlation = b"CORRELATION_PRIVATE_SENTINEL";
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response: kmip30_response_bytes(0x3c, 2, None, Some(correlation), Some(Structure::new())),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .create_group(AttributeSet::new())
        .with_options(RequestOptions::default().with_protocol_version(ProtocolVersion::V3_0))
        .with_asynchronous_indicator(1)
        .execute(&CodecLimits::defaults())
        .unwrap();
    let ClientBatchOutcome::Pending(pending) = response.outcome() else {
        panic!("typed Pending")
    };
    assert_eq!(pending.operation(), ClientOperation::CreateGroup);
    assert_eq!(pending.asynchronous_correlation_value(), correlation);
    assert_eq!(
        response.outcome().asynchronous_correlation_value(),
        Some(correlation.as_slice())
    );
    assert_eq!(response.outcome().result().status().raw(), 2);
    let crate::execute::Kmip30OperationResponse::CreateGroup(typed) =
        response.kmip30_response().unwrap()
    else {
        panic!("typed Create Group Pending")
    };
    assert_eq!(typed.result().status().raw(), 2);
    assert!(typed.unique_identifier().is_none());
    assert!(typed.with_ttlv(|_| ()).is_none());
    assert!(
        !format!("{response:?} {pending:?} {}", response.outcome())
            .contains("CORRELATION_PRIVATE_SENTINEL")
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn kmip30_fluent_failure_preserves_typed_reason_and_absent_fields_without_retry() {
    use crate::execute::Kmip30OperationResponse;
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response: kmip30_response_bytes(0x42, 1, Some(1), None, None),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .decapsulate(UniqueIdentifier::Integer(42), vec![1, 2, 3])
        .with_options(RequestOptions::default().with_protocol_version(ProtocolVersion::V3_0))
        .execute(&CodecLimits::defaults())
        .unwrap();
    let Kmip30OperationResponse::Decapsulate(typed) = response.kmip30_response().unwrap() else {
        panic!("typed Decapsulate Failure")
    };
    assert_eq!(typed.result().status().raw(), 1);
    assert_eq!(typed.result().reason().unwrap().raw(), 1);
    assert!(typed.unique_identifier().is_none());
    assert!(typed.with_ttlv(|_| ()).is_none());
    assert!(
        response
            .outcome()
            .asynchronous_correlation_value()
            .is_none()
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn kmip30_fluent_transport_failure_preserves_delivery_state_and_redacts_error_sources() {
    use kmipkit_transport::RequestDeliveryState;
    use std::fmt::Write as _;
    for (script, expected) in [
        (
            ExchangeScript::FailBeforeWrite,
            RequestDeliveryState::NotSent,
        ),
        (
            ExchangeScript::FailAfterPartialWrite { written_bytes: 1 },
            RequestDeliveryState::PossiblySent,
        ),
        (
            ExchangeScript::FailAfterPartialRead {
                written_bytes: 1,
                response_bytes: b"RESPONSE_PRIVATE_SENTINEL".to_vec(),
            },
            RequestDeliveryState::ResponseStarted,
        ),
    ] {
        let (mut client, transport, _) = client_for(script);
        let error = client
            .request()
            .decapsulate(
                UniqueIdentifier::TextString("REQUEST_ID_PRIVATE_SENTINEL".to_owned()),
                b"REQUEST_BODY_PRIVATE_SENTINEL".to_vec(),
            )
            .with_options(RequestOptions::default().with_protocol_version(ProtocolVersion::V3_0))
            .execute(&CodecLimits::defaults())
            .unwrap_err();
        assert_eq!(error.delivery_state(), Some(expected));
        assert!(error.response_ttlv().is_none());
        let mut diagnostics = format!("{error:?} {error}");
        let mut source = std::error::Error::source(&error);
        while let Some(error) = source {
            write!(diagnostics, "{error:?} {error}").unwrap();
            source = error.source();
        }
        for sentinel in [
            "REQUEST_ID_PRIVATE_SENTINEL",
            "REQUEST_BODY_PRIVATE_SENTINEL",
            "RESPONSE_PRIVATE_SENTINEL",
        ] {
            assert!(!diagnostics.contains(sentinel));
        }
        assert_eq!(transport.borrow().exchange_count(), 1);
    }
}

// KMIP 3.0 WD §6.1.15, Table 297 returns only UID.
#[test]
fn kmip30_fluent_decapsulate_success_returns_only_server_managed_secret_identifier() {
    use crate::execute::Kmip30OperationResponse;
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response: kmip30_response_bytes(
            0x42,
            0,
            None,
            None,
            Some(test_structure([item(
                0x0042_0094,
                Value::text_string("SERVER_SECRET_ID_PRIVATE_SENTINEL".to_owned()),
            )])),
        ),
        request_write_chunks: Vec::new(),
    });
    let response = client
        .request()
        .decapsulate(UniqueIdentifier::Integer(42), vec![1, 2, 3])
        .with_options(RequestOptions::default().with_protocol_version(ProtocolVersion::V3_0))
        .execute(&CodecLimits::defaults())
        .unwrap();
    let Kmip30OperationResponse::Decapsulate(typed) = response.kmip30_response().unwrap() else {
        panic!("typed Decapsulate Success")
    };
    assert_eq!(
        typed.unique_identifier(),
        Some(&UniqueIdentifier::TextString(
            "SERVER_SECRET_ID_PRIVATE_SENTINEL".to_owned()
        ))
    );
    assert_eq!(typed.result().status().raw(), 0);
    assert_eq!(
        typed.with_ttlv(
            |response| crate::execute_test_support::structure_contains_tag(&response, 0x0042_00C2)
        ),
        Some(false)
    );
    assert!(
        !format!("{typed:?} {response:?} {}", response.outcome())
            .contains("SERVER_SECRET_ID_PRIVATE_SENTINEL")
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn kmip30_fluent_decapsulate_rejects_response_shared_secret_data_with_redacted_error() {
    let (mut client, transport, _) = client_for(ExchangeScript::Success {
        response: kmip30_response_bytes(
            0x42,
            0,
            None,
            None,
            Some(test_structure([
                item(
                    0x0042_0094,
                    Value::text_string("SERVER_SECRET_ID_PRIVATE_SENTINEL".to_owned()),
                ),
                item(
                    0x0042_00C2,
                    Value::byte_string(b"SHARED_SECRET_PRIVATE_SENTINEL".to_vec()),
                ),
            ])),
        ),
        request_write_chunks: Vec::new(),
    });
    let error = client
        .request()
        .decapsulate(UniqueIdentifier::Integer(42), vec![1, 2, 3])
        .with_options(RequestOptions::default().with_protocol_version(ProtocolVersion::V3_0))
        .execute(&CodecLimits::defaults())
        .unwrap_err();
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::ResponseStarted)
    );
    assert!(error.response_ttlv().is_none());
    let diagnostics = format!("{error:?} {error}");
    assert!(!diagnostics.contains("SERVER_SECRET_ID_PRIVATE_SENTINEL"));
    assert!(!diagnostics.contains("SHARED_SECRET_PRIVATE_SENTINEL"));
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn get_builder_preserves_symbolic_and_raw_selectors_and_validates_locally() {
    use kmipkit_protocol::KeyFormatType;
    use kmipkit_protocol::named_values_generated::values::enumeration::key_format_type::RAW;

    let mut client = failed_request_client();
    let builder = client
        .request()
        .get_request()
        .key_format_type_code(RAW)
        .key_wrap_type_code(0x8000_0000)
        .key_compression_type_code(1);
    assert!(builder.validate().is_valid());
    let request = builder.build();
    assert!(request.unique_identifier().is_none());
    assert_eq!(
        request.key_format_type(),
        Some(KeyFormatType::from_raw(RAW))
    );
    assert_eq!(request.key_wrap_type().unwrap().raw(), 0x8000_0000);
    assert_eq!(request.key_compression_type().unwrap().raw(), 1);

    let builder = client
        .request()
        .get_request()
        .key_wrapping_specification(Structure::new());
    assert!(!builder.validate().is_valid());
}

#[test]
fn raw_usage_mask_conveniences_preserve_ttlv_bits() {
    CreateSymmetricKeyBuilder::detached()
        .aes_128()
        .usage_mask_bits(0x0c)
        .build_request()
        .expect("raw symmetric usage bits remain available to expert callers");
}

#[test]
fn get_builder_supports_batch_items_and_exchange_options() {
    use kmipkit_protocol::{KeyCompressionType, KeyFormatType, KeyWrapType};

    let identifier = UniqueIdentifier::TextString("get-key".to_owned());
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);
    let item = client
        .request()
        .get_request()
        .unique_identifier(identifier.clone())
        .key_format_type(KeyFormatType::from(1))
        .key_wrap_type(KeyWrapType::from(0x8000_0000))
        .key_compression_type(KeyCompressionType::from(1))
        .to_batch_item();
    let ClientRequest::Get(request) = item.request() else {
        panic!("expected a Get request");
    };
    assert_eq!(request.unique_identifier(), Some(&identifier));
    assert_eq!(request.key_format_type().unwrap().raw(), 1);
    assert_eq!(request.key_wrap_type().unwrap().raw(), 0x8000_0000);
    assert_eq!(request.key_compression_type().unwrap().raw(), 1);
    assert!(request.key_wrapping_specification().is_none());

    let error = client
        .request()
        .get_request()
        .unique_identifier(identifier)
        .with_options(RequestOptions::default())
        .with_asynchronous_indicator(1)
        .execute(&CodecLimits::defaults())
        .unwrap_err();
    assert_eq!(
        error.delivery_state(),
        Some(kmipkit_transport::RequestDeliveryState::NotSent)
    );
    assert_eq!(transport.borrow().exchange_count(), 1);
}

#[test]
fn kmip30_fluent_validate_rejects_invalid_deactivation_reason_and_mismatched_credential_type() {
    let mut client = failed_request_client();
    let invalid_deactivate = client
        .request()
        .deactivate(UniqueIdentifier::Integer(7))
        .deactivation_reason(test_structure([item(0x0054_0001, Value::integer(9))]));
    assert!(matches!(
        invalid_deactivate.validate(),
        Err(crate::FluentBuildError::InvalidRequest)
    ));

    let valid_deactivate = client
        .request()
        .deactivate(UniqueIdentifier::Integer(7))
        .deactivation_reason(test_structure([item(0x0042_01B9, Value::enumeration(1))]));
    assert!(valid_deactivate.validate().is_ok());

    let cred_obj = kmip30_password_credential();
    let mismatched = client
        .request()
        .create_credential(kmipkit_protocol::AttributeSet::new(), cred_obj)
        .credential_type(kmipkit_protocol::CredentialType::Certificate);
    assert!(matches!(
        mismatched.validate(),
        Err(crate::FluentBuildError::InvalidRequest)
    ));
}

#[test]
fn kmip30_fluent_validate_checks_attributes_and_cryptographic_parameters() {
    let mut client = failed_request_client();
    let dup_attrs = || {
        AttributeSet::try_new([
            item(0x0042_0057, Value::enumeration(2)),
            item(0x0042_0057, Value::enumeration(2)),
        ])
        .unwrap()
    };

    assert!(matches!(
        client.request().create_group(dup_attrs()).validate(),
        Err(crate::FluentBuildError::InvalidRequest)
    ));
    assert!(matches!(
        client.request().create_user(dup_attrs()).validate(),
        Err(crate::FluentBuildError::InvalidRequest)
    ));
    assert!(matches!(
        client
            .request()
            .create_credential(dup_attrs(), kmip30_password_credential())
            .validate(),
        Err(crate::FluentBuildError::InvalidRequest)
    ));

    let valid_params = || {
        kmipkit_protocol::CryptographicParameters::try_from_ttlv(test_structure([item(
            0x0042_0028,
            Value::enumeration(3),
        )]))
        .unwrap()
    };
    assert!(
        client
            .request()
            .encapsulate(UniqueIdentifier::Integer(1))
            .cryptographic_parameters(valid_params())
            .validate()
            .is_ok()
    );
    assert!(matches!(
        client
            .request()
            .encapsulate(UniqueIdentifier::Integer(1))
            .cryptographic_parameters(valid_params())
            .attributes(dup_attrs())
            .validate(),
        Err(crate::FluentBuildError::InvalidRequest)
    ));
    assert!(matches!(
        client
            .request()
            .decapsulate(UniqueIdentifier::Integer(1), vec![1, 2, 3])
            .cryptographic_parameters(valid_params())
            .attributes(dup_attrs())
            .validate(),
        Err(crate::FluentBuildError::InvalidRequest)
    ));
}

#[test]
fn validation_report_for_version_enforces_kmip2_and_kmip3_payload_rules() {
    let revoke_no_reason = ClientRequest::revoke(kmipkit_protocol::RevokeRequest::without_reason());
    assert!(
        !revoke_no_reason
            .validation_report_for_version(ProtocolVersion::V2_1)
            .is_valid()
    );
    assert!(
        revoke_no_reason
            .validation_report_for_version(ProtocolVersion::V3_0)
            .is_valid()
    );

    let query_groups = ClientRequest::query(
        kmipkit_protocol::QueryRequest::new([kmipkit_protocol::QueryFunction::OPERATIONS])
            .with_object_groups(["group-a"]),
    );
    assert!(
        query_groups
            .validation_report_for_version(ProtocolVersion::V2_1)
            .is_valid()
    );
    assert!(
        !query_groups
            .validation_report_for_version(ProtocolVersion::V3_0)
            .is_valid()
    );
}
