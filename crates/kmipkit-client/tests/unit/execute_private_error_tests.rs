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
    BatchIdentity, BatchValidationError, OutcomeValidationError, ResponseAssociationError,
    ResponseLimitExceeded, ResponseValidationFailure, associate_batch_items,
    associate_batch_items_allow_missing, copy_value, decode_response_message,
    encode_message_for_test, private_wire_writer,
};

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
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"duplicate-request-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
        },
        BatchIdentity {
            query_functions: Vec::new(),
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"duplicate-request-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
        },
    ];
    let responses = [
        BatchIdentity {
            query_functions: Vec::new(),
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"duplicate-request-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
        },
        BatchIdentity {
            query_functions: Vec::new(),
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"different-response-id".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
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
        gcm_iv_bits: None,
        terminal_response: false,
        operation: 0x0000_001E,
        unique_batch_item_id: Some(b"requested-id".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
    }];
    let responses = [BatchIdentity {
        query_functions: Vec::new(),
        gcm_iv_bits: None,
        terminal_response: false,
        operation: 0x0000_001E,
        unique_batch_item_id: Some(b"returned-id".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
    }];

    assert_eq!(
        associate_batch_items(&requests, &responses),
        Err(ResponseAssociationError::UnknownId)
    );
}

#[test]
fn partial_stop_or_undo_responses_keep_request_id_associations() {
    let requests = [
        BatchIdentity {
            query_functions: Vec::new(),
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"request-0".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
        },
        BatchIdentity {
            query_functions: Vec::new(),
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"request-1".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
        },
    ];
    let responses = [BatchIdentity {
        query_functions: Vec::new(),
        gcm_iv_bits: None,
        terminal_response: false,
        operation: 0x0000_001E,
        unique_batch_item_id: Some(b"request-0".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
    }];

    assert_eq!(
        associate_batch_items_allow_missing(&requests, &responses, true),
        Ok(vec![Some(0), None])
    );
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &responses, false),
        Err(ResponseAssociationError::ItemCountMismatch)
    );

    let later_response = [BatchIdentity {
        query_functions: Vec::new(),
        gcm_iv_bits: None,
        terminal_response: false,
        operation: 0x0000_001E,
        unique_batch_item_id: Some(b"request-1".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
    }];
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &later_response, true),
        Ok(vec![None, Some(0)])
    );

    let unknown_response = [BatchIdentity {
        query_functions: Vec::new(),
        gcm_iv_bits: None,
        terminal_response: false,
        operation: 0x0000_001E,
        unique_batch_item_id: Some(b"unknown-id".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
    }];
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &unknown_response, true),
        Err(ResponseAssociationError::UnknownId)
    );

    let wrong_operation = [BatchIdentity {
        query_functions: Vec::new(),
        gcm_iv_bits: None,
        terminal_response: false,
        operation: 0x0000_0020,
        unique_batch_item_id: Some(b"request-0".to_vec()),
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
    }];
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &wrong_operation, true),
        Err(ResponseAssociationError::ItemOperationMismatch)
    );

    let duplicate_response = [
        BatchIdentity {
            query_functions: Vec::new(),
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"request-0".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
        },
        BatchIdentity {
            query_functions: Vec::new(),
            gcm_iv_bits: None,
            terminal_response: false,
            operation: 0x0000_001E,
            unique_batch_item_id: Some(b"request-0".to_vec()),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
        },
    ];
    assert_eq!(
        associate_batch_items_allow_missing(&requests, &duplicate_response, true),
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
        gcm_iv_bits: None,
        terminal_response: false,
        operation: super::DISCOVER_VERSIONS_OPERATION,
        unique_batch_item_id: None,
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
    };
    let Err(error) = super::response_outcome(&request, item) else {
        panic!("Discover Versions must validate the response against the original offer");
    };
    assert_eq!(error.kind(), ProtocolErrorKind::MalformedMessage);
}
