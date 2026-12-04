//! Derived private-boundary tests for client error and outcome handling paths. These are
//! not official OASIS test vectors. The represented Protocol Version and
//! response mapping checks are grounded in OASIS KMIP v2.1 §9.16, Table 421,
//! and §§8.3 and 9.21, Tables 396 and 426. Generic value copying preserves the
//! KMIP 2.1 TTLV model defined by §6.1.1.
//!
//! Verifies protocol model, request/response validation, and security invariants.

use std::error::Error;

use kmipkit_protocol::ProtocolErrorKind;
use kmipkit_ttlv::{Item, RawTag, Value};

use super::{
    AsyncRequestHeader, BatchIdentity, BatchValidationError, OutcomeValidationError,
    ResponseAssociationError, ResponseLimitExceeded, ResponseValidationFailure,
    associate_batch_items, associate_batch_items_allow_missing, build_async_request_message,
    copy_value, decode_response_message, encode_message_for_test, hashed_password_digest,
    private_wire_writer,
};
use kmipkit_protocol::validate_ephemeral_response_identifiers as validate_ephemeral_identifiers;

#[test]
fn hashed_password_digest_maps_the_supported_kmip_names() {
    for algorithm in [4, 5, 6, 7, 8, 9, 12, 13, 14] {
        assert!(
            hashed_password_digest(algorithm).is_some(),
            "expected hashing algorithm {algorithm} to map to OpenSSL"
        );
    }
    assert!(hashed_password_digest(0).is_none());
}

#[test]
fn endpoint_role_reversal_rejects_non_tls_transports_before_io() {
    struct NoIoTransport;
    impl kmipkit_transport::Transport for NoIoTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            unreachable!("role reversal rejects the test transport before exchange")
        }
    }

    let client = super::Client::for_test(NoIoTransport);
    let result = client.reverse_endpoint_role(
        &kmipkit_ttlv::codec::CodecLimits::defaults(),
        &kmipkit_transport::RequestOptions::default(),
    );
    assert!(result.is_err());
}

#[test]
fn async_request_header_debug_and_builder_cover_optional_fields() {
    let header = AsyncRequestHeader::new()
        .with_client_correlation_value("client-correlation".to_owned())
        .with_server_correlation_value("server-correlation".to_owned())
        .with_maximum_response_size(4096)
        .with_attestation_capable_indicator(false)
        .with_attestation_types(vec![1, 2])
        .with_request_time_stamp(1_700_000_000);
    let debug = format!("{header:?}");
    for field in [
        "has_authentication: false",
        "client-correlation",
        "server-correlation",
        "maximum_response_size: Some(4096)",
        "attestation_capable_indicator: Some(false)",
        "attestation_types: [1, 2]",
        "request_time_stamp: Some(1700000000)",
    ] {
        assert!(debug.contains(field), "missing {field:?} in {debug}");
    }

    let request = build_async_request_message(
        0x0000_001B,
        kmipkit_ttlv::Structure::new(),
        Some(1),
        kmipkit_protocol::ProtocolVersion::V2_1,
        header,
    );
    assert!(request.is_ok());

    let invalid_size = build_async_request_message(
        0x0000_001B,
        kmipkit_ttlv::Structure::new(),
        None,
        kmipkit_protocol::ProtocolVersion::V3_0,
        AsyncRequestHeader::new().with_maximum_response_size(0),
    );
    assert_eq!(
        invalid_size.unwrap_err().kind(),
        ProtocolErrorKind::InvalidValue
    );
}

#[test]
fn ephemeral_identifier_validation_checks_operation_specific_shapes() {
    fn identifier(tag: u32, text: &str) -> Item {
        let tag = RawTag::new(tag)
            .expect("fixture tag fits the KMIP width")
            .try_checked()
            .expect("fixture tag is allocated");
        Item::new(tag, Value::identifier(text.to_owned())).expect("identifier Item is valid")
    }

    const CREATE: u32 = 0x0000_0001;
    const CREATE_KEY_PAIR: u32 = 0x0000_0002;
    const CREATE_SPLIT_KEY: u32 = 0x0000_0028;
    const LOCATE: u32 = 0x0000_0008;
    const REPROVISION: u32 = 0x0000_0035;
    const KEY_PAIR_PRIVATE: u32 = 0x0042_0066;
    const KEY_PAIR_PUBLIC: u32 = 0x0042_006F;
    const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;

    assert!(validate_ephemeral_identifiers(
        CREATE_KEY_PAIR,
        &[
            identifier(KEY_PAIR_PRIVATE, "private-id"),
            identifier(KEY_PAIR_PUBLIC, "public-id")
        ]
    ));
    assert!(!validate_ephemeral_identifiers(
        CREATE_KEY_PAIR,
        &[identifier(KEY_PAIR_PRIVATE, "private-id")]
    ));
    assert!(!validate_ephemeral_identifiers(
        CREATE_KEY_PAIR,
        &[
            identifier(KEY_PAIR_PUBLIC, "public-id"),
            identifier(KEY_PAIR_PRIVATE, "private-id")
        ]
    ));
    assert!(!validate_ephemeral_identifiers(
        CREATE_KEY_PAIR,
        &[
            identifier(KEY_PAIR_PRIVATE, ""),
            identifier(KEY_PAIR_PUBLIC, "public-id")
        ]
    ));

    assert!(validate_ephemeral_identifiers(
        CREATE,
        &[identifier(UNIQUE_IDENTIFIER, "object-id")]
    ));
    assert!(!validate_ephemeral_identifiers(CREATE, &[]));
    assert!(!validate_ephemeral_identifiers(
        CREATE,
        &[identifier(KEY_PAIR_PRIVATE, "private-id")]
    ));
    assert!(validate_ephemeral_identifiers(LOCATE, &[]));
    assert!(validate_ephemeral_identifiers(
        CREATE_SPLIT_KEY,
        &[identifier(UNIQUE_IDENTIFIER, "object-id")]
    ));
    assert!(!validate_ephemeral_identifiers(CREATE_SPLIT_KEY, &[]));
    assert!(validate_ephemeral_identifiers(REPROVISION, &[]));
    assert!(validate_ephemeral_identifiers(
        REPROVISION,
        &[identifier(UNIQUE_IDENTIFIER, "object-id")]
    ));
    assert!(!validate_ephemeral_identifiers(
        REPROVISION,
        &[
            identifier(UNIQUE_IDENTIFIER, "object-id"),
            identifier(UNIQUE_IDENTIFIER, "object-id")
        ]
    ));
    assert!(validate_ephemeral_identifiers(0xFFFF_FFFF, &[]));
    assert!(!validate_ephemeral_identifiers(
        0xFFFF_FFFF,
        &[identifier(KEY_PAIR_PUBLIC, "public-id")]
    ));
}

#[test]
fn private_validation_errors_have_safe_display_text() {
    let errors = [
        BatchValidationError::EmptyBatch,
        BatchValidationError::MissingBatchItemId,
        BatchValidationError::DuplicateBatchItemId,
        BatchValidationError::InvalidAsynchronousIndicator,
        BatchValidationError::RepeatedBatchErrorContinuation,
        BatchValidationError::SingleItemBatchErrorContinuation,
        BatchValidationError::InvalidBatchErrorContinuation,
        BatchValidationError::ExtensionRegistryMismatch,
    ];
    for error in errors {
        assert_ne!(error.to_string(), "");
        assert!(Error::source(&error).is_none());
    }

    assert_eq!(
        ResponseValidationFailure.to_string(),
        "response validation failed"
    );
    assert_eq!(
        ResponseLimitExceeded.to_string(),
        "response exceeds the configured byte limit"
    );
    assert_eq!(
        BatchValidationError::ExtensionRegistryMismatch.to_string(),
        "request extension was validated for a different client registry"
    );
}

#[test]
fn protocol_error_mappings_cover_association_and_outcome_failures() {
    let error = kmipkit_protocol::ProtocolError::from(ResponseAssociationError::DuplicateId);
    assert_eq!(error.kind(), ProtocolErrorKind::InvalidValue);

    for (failure, expected) in [
        (
            OutcomeValidationError::PendingNotPermitted,
            ProtocolErrorKind::InvalidValue,
        ),
        (
            OutcomeValidationError::PendingCorrelationMissing,
            ProtocolErrorKind::InvalidValue,
        ),
        (
            OutcomeValidationError::UnknownCriticalExtension,
            ProtocolErrorKind::UnsupportedValue,
        ),
    ] {
        assert_eq!(
            kmipkit_protocol::ProtocolError::from(failure).kind(),
            expected
        );
    }
}

#[test]
fn response_association_rejects_duplicate_request_id_matches() {
    let requests = [
        BatchIdentity {
            query_functions: Vec::new(),
            get_attributes_references: Vec::new(),
            gcm_iv_bits: None,
            gcm_random_iv_bits: None,
            gcm_tag_bytes: None,
            encrypt_multipart_init: false,
            encrypt_init_gcm_tag_bytes: None,
            encrypt_multipart_final: false,
            encrypt_correlation: None,
            locate_maximum_items: None,
            rng_retrieve_data_length: None,
            rng_seed_data_len: None,
            expected_existing_uid: None,
            get_key_format_type: None,
            get_key_compression_type: None,
            get_key_wrap_type: None,
            get_key_wrapping_spec: None,
            pkcs11_function: None,
            pkcs11_interface: None,
            create_object_type: None,
            split_key_parts: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"duplicate-request-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
            poll_correlation: None,
            poll_original_operation: None,
            poll_tracked_original: None,
        },
        BatchIdentity {
            query_functions: Vec::new(),
            get_attributes_references: Vec::new(),
            gcm_iv_bits: None,
            gcm_random_iv_bits: None,
            gcm_tag_bytes: None,
            encrypt_multipart_init: false,
            encrypt_init_gcm_tag_bytes: None,
            encrypt_multipart_final: false,
            encrypt_correlation: None,
            locate_maximum_items: None,
            rng_retrieve_data_length: None,
            rng_seed_data_len: None,
            expected_existing_uid: None,
            get_key_format_type: None,
            get_key_compression_type: None,
            get_key_wrap_type: None,
            get_key_wrapping_spec: None,
            pkcs11_function: None,
            pkcs11_interface: None,
            create_object_type: None,
            split_key_parts: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"duplicate-request-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
            poll_correlation: None,
            poll_original_operation: None,
            poll_tracked_original: None,
        },
    ];
    let responses = [
        BatchIdentity {
            query_functions: Vec::new(),
            get_attributes_references: Vec::new(),
            gcm_iv_bits: None,
            gcm_random_iv_bits: None,
            gcm_tag_bytes: None,
            encrypt_multipart_init: false,
            encrypt_init_gcm_tag_bytes: None,
            encrypt_multipart_final: false,
            encrypt_correlation: None,
            locate_maximum_items: None,
            rng_retrieve_data_length: None,
            rng_seed_data_len: None,
            expected_existing_uid: None,
            get_key_format_type: None,
            get_key_compression_type: None,
            get_key_wrap_type: None,
            get_key_wrapping_spec: None,
            pkcs11_function: None,
            pkcs11_interface: None,
            create_object_type: None,
            split_key_parts: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"duplicate-request-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
            poll_correlation: None,
            poll_original_operation: None,
            poll_tracked_original: None,
        },
        BatchIdentity {
            query_functions: Vec::new(),
            get_attributes_references: Vec::new(),
            gcm_iv_bits: None,
            gcm_random_iv_bits: None,
            gcm_tag_bytes: None,
            encrypt_multipart_init: false,
            encrypt_init_gcm_tag_bytes: None,
            encrypt_multipart_final: false,
            encrypt_correlation: None,
            locate_maximum_items: None,
            rng_retrieve_data_length: None,
            rng_seed_data_len: None,
            expected_existing_uid: None,
            get_key_format_type: None,
            get_key_compression_type: None,
            get_key_wrap_type: None,
            get_key_wrapping_spec: None,
            pkcs11_function: None,
            pkcs11_interface: None,
            create_object_type: None,
            split_key_parts: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"different-response-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
            poll_correlation: None,
            poll_original_operation: None,
            poll_tracked_original: None,
        },
    ];

    assert_eq!(
        associate_batch_items(&requests, &responses),
        Err(ResponseAssociationError::DuplicateId)
    );
}

#[test]
fn response_association_rejects_an_unmatched_batch_item_identifier() {
    let requests = [BatchIdentity {
        query_functions: Vec::new(),
        get_attributes_references: Vec::new(),
        gcm_iv_bits: None,
        gcm_random_iv_bits: None,
        gcm_tag_bytes: None,
        encrypt_multipart_init: false,
        encrypt_init_gcm_tag_bytes: None,
        encrypt_multipart_final: false,
        encrypt_correlation: None,
        locate_maximum_items: None,
        rng_retrieve_data_length: None,
        rng_seed_data_len: None,
        expected_existing_uid: None,
        get_key_format_type: None,
        get_key_compression_type: None,
        get_key_wrap_type: None,
        get_key_wrapping_spec: None,
        pkcs11_function: None,
        pkcs11_interface: None,
        create_object_type: None,
        split_key_parts: None,
        terminal_response: false,
        operation: 0x0000_001E,
        unique_batch_item_id: Some(b"requested-id".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
        poll_correlation: None,
        poll_original_operation: None,
        poll_tracked_original: None,
    }];
    let responses = [BatchIdentity {
        query_functions: Vec::new(),
        get_attributes_references: Vec::new(),
        gcm_iv_bits: None,
        gcm_random_iv_bits: None,
        gcm_tag_bytes: None,
        encrypt_multipart_init: false,
        encrypt_init_gcm_tag_bytes: None,
        encrypt_multipart_final: false,
        encrypt_correlation: None,
        locate_maximum_items: None,
        rng_retrieve_data_length: None,
        rng_seed_data_len: None,
        expected_existing_uid: None,
        get_key_format_type: None,
        get_key_compression_type: None,
        get_key_wrap_type: None,
        get_key_wrapping_spec: None,
        pkcs11_function: None,
        pkcs11_interface: None,
        create_object_type: None,
        split_key_parts: None,
        terminal_response: false,
        operation: 0x0000_001E,
        unique_batch_item_id: Some(b"returned-id".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
        poll_correlation: None,
        poll_original_operation: None,
        poll_tracked_original: None,
    }];

    assert_eq!(
        associate_batch_items(&requests, &responses),
        Err(ResponseAssociationError::UnknownId)
    );
}

fn batch_identity(operation: u32, id: &[u8]) -> BatchIdentity {
    BatchIdentity {
        query_functions: Vec::new(),
        get_attributes_references: Vec::new(),
        gcm_iv_bits: None,
        gcm_random_iv_bits: None,
        gcm_tag_bytes: None,
        encrypt_multipart_init: false,
        encrypt_init_gcm_tag_bytes: None,
        encrypt_multipart_final: false,
        encrypt_correlation: None,
        locate_maximum_items: None,
        rng_retrieve_data_length: None,
        rng_seed_data_len: None,
        expected_existing_uid: None,
        get_key_format_type: None,
        get_key_compression_type: None,
        get_key_wrap_type: None,
        get_key_wrapping_spec: None,
        pkcs11_function: None,
        pkcs11_interface: None,
        create_object_type: None,
        split_key_parts: None,
        terminal_response: false,
        operation,
        unique_batch_item_id: Some(id.to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
        poll_correlation: None,
        poll_original_operation: None,
        poll_tracked_original: None,
    }
}

#[test]
fn partial_stop_or_undo_responses_keep_request_id_associations() {
    let requests = [
        batch_identity(0x0000_001E, b"request-0"),
        batch_identity(0x0000_001E, b"request-1"),
    ];
    let first_response = [batch_identity(0x0000_001E, b"request-0")];
    let later_response = [batch_identity(0x0000_001E, b"request-1")];

    assert_eq!(
        associate_batch_items_allow_missing(&requests, &first_response, true),
        Ok(vec![Some(0), None])
    );
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &first_response, false),
        Err(ResponseAssociationError::ItemCountMismatch)
    );
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &later_response, true),
        Ok(vec![None, Some(0)])
    );
}

#[test]
fn partial_association_rejects_unknown_mismatched_and_duplicate_responses() {
    let requests = [
        batch_identity(0x0000_001E, b"request-0"),
        batch_identity(0x0000_001E, b"request-1"),
    ];
    let unknown = [batch_identity(0x0000_001E, b"unknown-id")];
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &unknown, true),
        Err(ResponseAssociationError::UnknownId)
    );

    let wrong_operation = [batch_identity(0x0000_0020, b"request-0")];
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &wrong_operation, true),
        Err(ResponseAssociationError::ItemOperationMismatch)
    );

    let duplicate = [
        batch_identity(0x0000_001E, b"request-0"),
        batch_identity(0x0000_001E, b"request-0"),
    ];
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &duplicate, true),
        Err(ResponseAssociationError::DuplicateId)
    );
}

#[test]
fn response_decoder_requires_a_structure_root_and_valid_response_message() {
    let limits = super::CodecLimits::defaults();
    let scalar_tag = RawTag::new(0x0042_0173)
        .expect("fixture tag fits the KMIP width")
        .try_checked()
        .expect("fixture tag is allocated");
    let scalar = Item::new(scalar_tag, Value::integer(1)).expect("scalar Item is valid");
    let encoded_scalar = private_wire_writer::encode_item_for_test(&scalar, &limits)
        .expect("scalar TTLV is encodable");
    let scalar_error = decode_response_message(encoded_scalar.as_bytes(), &limits)
        .expect_err("the response decoder requires a Structure root");
    assert_eq!(scalar_error.kind(), ProtocolErrorKind::MalformedMessage);

    let encoded_empty_message = encode_message_for_test(kmipkit_ttlv::Structure::new(), &limits)
        .expect("an empty generic Message Structure is encodable");
    let message_error = decode_response_message(&encoded_empty_message, &limits)
        .expect_err("a generic Structure without response fields is not a ResponseMessage");
    assert_eq!(message_error.kind(), ProtocolErrorKind::MalformedMessage);
}

#[test]
fn generic_extension_value_copy_preserves_wide_and_reference_scalar_types() {
    let tag = RawTag::new(0x0042_0173)
        .expect("fixture tag fits the KMIP width")
        .try_checked()
        .expect("fixture tag is allocated");
    let values = [
        Value::long_integer(-7),
        Value::big_integer(vec![0xA5; 8]),
        Value::interval(u32::MAX),
        Value::date_time_extended(i64::MIN),
        Value::identifier("issued-id".to_owned()),
        Value::reference("referenced-id".to_owned()),
        Value::name_reference("named-id".to_owned()),
    ];

    for value in values {
        let item = Item::new(tag, value).expect("fixture value fits a generic Item");
        let copied = item
            .with_value(copy_value)
            .expect("wide values are preserved");
        let copied_item = Item::new(tag, copied).expect("copied value remains a generic Item");
        assert_eq!(copied_item.item_type(), item.item_type());
    }
}

#[test]
fn discover_versions_outcome_requires_the_original_offer() {
    use crate::execute_test_support::{ResponseItemFixture, response_bytes};

    let wire = response_bytes((2, 1), &[ResponseItemFixture::success(None)]);
    let message = decode_response_message(&wire, &super::CodecLimits::defaults())
        .expect("the Discover Versions message has a valid envelope");
    let item = message.batch_items().next().expect("one response item");
    let request = BatchIdentity {
        query_functions: Vec::new(),
        get_attributes_references: Vec::new(),
        gcm_iv_bits: None,
        gcm_random_iv_bits: None,
        gcm_tag_bytes: None,
        encrypt_multipart_init: false,
        encrypt_init_gcm_tag_bytes: None,
        encrypt_multipart_final: false,
        encrypt_correlation: None,
        locate_maximum_items: None,
        rng_retrieve_data_length: None,
        rng_seed_data_len: None,
        expected_existing_uid: None,
        get_key_format_type: None,
        get_key_compression_type: None,
        get_key_wrap_type: None,
        get_key_wrapping_spec: None,
        pkcs11_function: None,
        pkcs11_interface: None,
        create_object_type: None,
        split_key_parts: None,
        terminal_response: false,
        operation: super::DISCOVER_VERSIONS_OPERATION,
        unique_batch_item_id: None,
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
        poll_correlation: None,
        poll_original_operation: None,
        poll_tracked_original: None,
    };
    let Err(error) = super::response_outcome(&request, item) else {
        panic!("Discover Versions must validate the response against the original offer");
    };
    assert_eq!(error.kind(), ProtocolErrorKind::MalformedMessage);
}
