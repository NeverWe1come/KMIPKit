//! Unit tests for multi-version client configuration, override, and `VersionGate` enforcement for multi-version support.

use kmipkit_protocol::{NewAttribute, ProtocolVersion, SetAttributeRequest};
use kmipkit_test_support::ExchangeScript;
use kmipkit_transport::{RequestDeliveryState, RequestOptions};
use kmipkit_ttlv::codec::CodecLimits;
use kmipkit_ttlv::{Item, RawTag, Value};

use crate::asynchronous_execution_test_support::client_for;
use crate::execute::decode_request_message_for_test;
use crate::extension_registry::{ClientConfiguration, client_extension_registry};
use crate::{ClientBatch, ClientBatchItem, ClientRequest};

#[test]
fn test_client_configuration_default_and_version_methods() {
    let registry = client_extension_registry(Vec::new(), kmipkit_protocol::extension::defaults())
        .expect("empty registry is valid");
    let config = ClientConfiguration::new(registry);

    // Default version is KMIP 2.1 (Zero-Breakage principle)
    assert_eq!(config.protocol_version(), ProtocolVersion::V2_1);

    // with_protocol_version changes the version
    let config_2_0 = config.with_protocol_version(ProtocolVersion::V2_0);
    assert_eq!(config_2_0.protocol_version(), ProtocolVersion::V2_0);

    // with_kmip_version alias works
    let config_3_0 = config_2_0.with_kmip_version(ProtocolVersion::V3_0);
    assert_eq!(config_3_0.protocol_version(), ProtocolVersion::V3_0);
}

#[test]
fn test_request_options_protocol_version_overrides() {
    let options = RequestOptions::default();
    assert_eq!(options.protocol_version(), None);

    let opt_2_0 = options.with_protocol_version(ProtocolVersion::V2_0);
    assert_eq!(opt_2_0.protocol_version(), Some(ProtocolVersion::V2_0));

    let opt_forced = options.force_kmip_version(ProtocolVersion::V3_0);
    assert_eq!(opt_forced.protocol_version(), Some(ProtocolVersion::V3_0));
}

#[test]
fn test_client_batch_protocol_version_overrides() {
    let batch = ClientBatch::empty();
    assert_eq!(batch.protocol_version(), None);

    let batch_2_0 = batch.with_protocol_version(ProtocolVersion::V2_0);
    assert_eq!(batch_2_0.protocol_version(), Some(ProtocolVersion::V2_0));

    let batch_forced = batch_2_0.force_kmip_version(ProtocolVersion::V3_0);
    assert_eq!(batch_forced.protocol_version(), Some(ProtocolVersion::V3_0));
}

#[test]
fn test_request_header_dynamic_protocol_version() {
    let limits = CodecLimits::defaults();

    // Default batch produces KMIP 2.1 in RequestHeader
    let batch_default = ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions()));
    let req_default =
        decode_request_message_for_test(batch_default, &limits).expect("valid request message");
    assert_eq!(
        req_default.header().protocol_version(),
        ProtocolVersion::V2_1
    );

    // Batch configured with KMIP 2.0 produces KMIP 2.0 in RequestHeader
    let batch_2_0 = ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions()))
        .with_protocol_version(ProtocolVersion::V2_0);
    let req_2_0 =
        decode_request_message_for_test(batch_2_0, &limits).expect("valid request message");
    assert_eq!(req_2_0.header().protocol_version(), ProtocolVersion::V2_0);

    // Batch configured with KMIP 3.0 produces KMIP 3.0 in RequestHeader
    let batch_3_0 = ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions()))
        .with_protocol_version(ProtocolVersion::V3_0);
    let req_3_0 =
        decode_request_message_for_test(batch_3_0, &limits).expect("valid request message");
    assert_eq!(req_3_0.header().protocol_version(), ProtocolVersion::V3_0);
}

#[test]
fn test_batch_order_option_is_rejected_under_kmip_3_0() {
    let limits = CodecLimits::defaults();
    let batch = |version| {
        let query = |id: &[u8]| {
            ClientBatchItem::new(ClientRequest::query(kmipkit_protocol::QueryRequest::new([
                kmipkit_protocol::QueryFunction::QUERY_OPERATIONS,
            ])))
            .with_unique_batch_item_id(id.to_vec())
        };
        ClientBatch::from_items([query(b"q1"), query(b"q2")])
            .with_batch_order_option(true)
            .with_protocol_version(version)
    };
    decode_request_message_for_test(batch(ProtocolVersion::V2_1), &limits)
        .expect("KMIP 2.1 defines Batch Order Option");
    assert!(decode_request_message_for_test(batch(ProtocolVersion::V3_0), &limits).is_err());
}

#[test]
fn test_version_gate_rejects_unsupported_operation_before_send() {
    // Ping was introduced in KMIP 2.1 (0x0000_003b). Attempting it under KMIP 2.0 must fail NotSent.
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);

    let opt_2_0 = RequestOptions::default().with_protocol_version(ProtocolVersion::V2_0);
    let err = client
        .ping_with_options(&CodecLimits::defaults(), &opt_2_0)
        .expect_err("Ping is not supported in KMIP 2.0");

    assert_eq!(err.delivery_state(), Some(RequestDeliveryState::NotSent));
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn test_version_gate_rejects_async_uncatalogued_version() {
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);
    let opt = RequestOptions::default().with_protocol_version(ProtocolVersion::from_raw(99, 99));
    let err = client
        .execute_poll_with_options(
            kmipkit_protocol::PollRequest::new(b"corr"),
            &CodecLimits::defaults(),
            &opt,
        )
        .expect_err("Uncatalogued version rejected in async");

    assert_eq!(err.delivery_state(), Some(RequestDeliveryState::NotSent));
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn test_version_gate_batch_rejection() {
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);
    let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions()))
        .force_kmip_version(ProtocolVersion::from_raw(1, 4));
    let err = client
        .execute_with_options(batch, &CodecLimits::defaults(), &RequestOptions::default())
        .expect_err("Uncatalogued version in batch rejected");

    assert_eq!(err.delivery_state(), Some(RequestDeliveryState::NotSent));
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn test_version_gate_rejects_uncatalogued_version_before_send() {
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);

    // KMIP 1.4 is excluded (uncatalogued in KMIPKit client)
    let opt_1_4 = RequestOptions::default().with_protocol_version(ProtocolVersion::from_raw(1, 4));
    let err = client
        .ping_with_options(&CodecLimits::defaults(), &opt_1_4)
        .expect_err("KMIP 1.4 is not supported");

    assert_eq!(err.delivery_state(), Some(RequestDeliveryState::NotSent));
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn test_version_gate_kmip30_operations_validation() {
    use kmipkit_protocol::VersionGate;

    const KMIP30_OPERATIONS: [u32; 7] = [
        0x0000_003C, // Create Group.
        0x0000_003D, // Obliterate.
        0x0000_003E, // Create User.
        0x0000_003F, // Create Credential.
        0x0000_0040, // Deactivate.
        0x0000_0041, // Encapsulate.
        0x0000_0042, // Decapsulate.
    ];

    for operation in KMIP30_OPERATIONS {
        assert!(VersionGate::validate_operation(ProtocolVersion::V3_0, operation).is_ok());
        assert!(VersionGate::validate_operation(ProtocolVersion::V2_1, operation).is_err());
        assert!(VersionGate::validate_operation(ProtocolVersion::V2_0, operation).is_err());
    }

    // Table 584 assigns no operation code after Decapsulate.
    assert!(VersionGate::validate_operation(ProtocolVersion::V3_0, 0x0000_0043).is_err());
}

#[test]
fn version_gate_rejects_kmip30_attribute_before_transport() {
    const KMIP_3_0_ONLY_TAG: u32 = 0x0042_01C2;
    let attribute_item = Item::new(
        RawTag::new(KMIP_3_0_ONLY_TAG)
            .expect("tag fits in the TTLV tag field")
            .try_checked()
            .expect("tag is allocated in a supported KMIP version"),
        Value::boolean(true),
    )
    .expect("valid item model");
    let request = ClientRequest::set_attribute(SetAttributeRequest::new(
        Some("object".to_owned()),
        NewAttribute::new(attribute_item),
    ));
    let batch = ClientBatch::new(ClientBatchItem::new(request));
    let options = RequestOptions::default().with_protocol_version(ProtocolVersion::V2_1);
    let (mut client, transport, _) = client_for(ExchangeScript::FailBeforeWrite);

    let error = client
        .execute_with_options(batch, &CodecLimits::defaults(), &options)
        .expect_err("KMIP 3.0 attribute must be rejected for a KMIP 2.1 request");

    assert_eq!(error.delivery_state(), Some(RequestDeliveryState::NotSent));
    assert_eq!(transport.borrow().exchange_count(), 0);
}

#[test]
fn kmip20_rotate_only_attribute_mutation_is_not_sent() {
    const CRYPTOGRAPHIC_ALGORITHM: u32 = 0x0042_0028;
    let attribute_item = Item::new(
        RawTag::new(CRYPTOGRAPHIC_ALGORITHM)
            .expect("tag fits in the TTLV tag field")
            .try_checked()
            .expect("tag is allocated in a supported KMIP version"),
        Value::enumeration(1),
    )
    .expect("valid item model");
    let request = ClientRequest::set_attribute(SetAttributeRequest::new(
        Some("object".to_owned()),
        NewAttribute::new(attribute_item),
    ));
    let batch = ClientBatch::new(ClientBatchItem::new(request));
    let options = RequestOptions::default().with_protocol_version(ProtocolVersion::V2_0);
    let (mut client, transport, request_bytes) = client_for(ExchangeScript::FailBeforeWrite);

    let error = client
        .execute_with_options(batch, &CodecLimits::defaults(), &options)
        .expect_err("KMIP 2.0 rotate-only mutation must be rejected locally");

    assert_eq!(error.delivery_state(), Some(RequestDeliveryState::NotSent));
    assert_eq!(transport.borrow().exchange_count(), 0);
    assert!(request_bytes.borrow().is_none());
}

// KMIP 2.1 §8.3 encodes Ephemeral as a Boolean; KMIP 3.0 §8.1.3 as the
// Ephemeral Enumeration (§11.21).
#[test]
fn test_ephemeral_is_encoded_per_protocol_version() {
    use kmipkit_protocol::EphemeralMode;
    let limits = CodecLimits::defaults();
    let item = || ClientBatchItem::new(ClientRequest::discover_versions());

    let v3 = ClientBatch::new(item().with_ephemeral(EphemeralMode::UniqueIdentifier))
        .with_protocol_version(ProtocolVersion::V3_0);
    let message = decode_request_message_for_test(v3, &limits).expect("valid 3.0 message");
    let batch_item = message.batch_items().next().unwrap();
    assert_eq!(batch_item.ephemeral_mode(), Some(3));

    let v21 = ClientBatch::new(item().with_ephemeral(EphemeralMode::Data));
    let message = decode_request_message_for_test(v21, &limits).expect("valid 2.1 message");
    assert_eq!(
        message.batch_items().next().unwrap().ephemeral(),
        Some(true)
    );

    let unsupported = ClientBatch::new(item().with_ephemeral(EphemeralMode::Empty));
    assert!(decode_request_message_for_test(unsupported, &limits).is_err());
}

// KMIP 2.1 §8.2 Request Header optional fields.
#[test]
fn test_request_header_optional_fields_are_configurable() {
    let limits = CodecLimits::defaults();
    let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions()))
        .with_maximum_response_size(4096)
        .with_server_correlation_value("server-42".to_owned())
        .with_attestation_capable_indicator(Some(false))
        .with_attestation_type(1)
        .with_attestation_type(2);
    let message = decode_request_message_for_test(batch, &limits).expect("valid request message");
    let tags = message.with_ttlv(|tree| {
        let header = tree.children()[0].as_structure().expect("Request Header");
        header
            .children()
            .iter()
            .map(|field| field.tag().raw())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        tags,
        [
            0x0042_0069, // Protocol Version
            0x0042_0050, // Maximum Response Size
            0x0042_0106, // Server Correlation Value
            0x0042_00D3, // Attestation Capable Indicator
            0x0042_00C7, // Attestation Type
            0x0042_00C7, // Attestation Type
            0x0042_000D, // Batch Count
        ]
    );
}
