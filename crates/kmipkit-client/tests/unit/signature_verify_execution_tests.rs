//! Source-derived Signature Verify client contracts from OASIS KMIP v2.1
//! §6.1.56, Tables 337–339. These are fake-transport tests, not official
//! Test Case executions.
//!
//! Verifies protocol model, request/response validation, and security invariants
//! for client Signature Verify operation execution.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;

use kmipkit_protocol::{OperationData, SecretBytes, SignatureVerifyRequest, UniqueIdentifier};
use kmipkit_transport::{
    RequestDeliveryState, Transport, TransportCauseCategory, TransportError, TransportResponse,
};
use kmipkit_ttlv::codec::{CodecLimits, decode};
use kmipkit_ttlv::{Value, ValueView};
use zeroize::Zeroizing;

use crate::execute_test_support::{
    asynchronous_response_bytes, structure_contains_byte_string, test_item, test_structure,
};
use crate::{Client, ClientBatch, ClientBatchItem, ClientBatchOutcome, ClientRequest};

const SIGNATURE_VERIFY_OPERATION: u32 = 0x0000_0022;
const SUCCESS: u32 = 0;
const OPERATION: u32 = 0x0042_005C;
const REQUEST_PAYLOAD: u32 = 0x0042_0079;
const VALIDITY_INDICATOR: u32 = 0x0042_009B; // OASIS KMIP v2.1 §11.56, Table 487.
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const DATA: u32 = 0x0042_00C2;
const DIGESTED_DATA: u32 = 0x0042_0107;
const SIGNATURE_DATA: u32 = 0x0042_00C3;
const CORRELATION_VALUE: u32 = 0x0042_00D6;
const INIT_INDICATOR: u32 = 0x0042_00D7;
const FINAL_INDICATOR: u32 = 0x0042_00D8;
const UNIQUE_BATCH_ITEM_ID: u32 = 0x0042_0093;
const BATCH_ITEM: u32 = 0x0042_000F;
const RESPONSE_HEADER: u32 = 0x0042_007A;
const PROTOCOL_VERSION: u32 = 0x0042_0069;
const PROTOCOL_VERSION_MAJOR: u32 = 0x0042_006A;
const PROTOCOL_VERSION_MINOR: u32 = 0x0042_006B;
const TIME_STAMP: u32 = 0x0042_0092;
const BATCH_COUNT: u32 = 0x0042_000D;
const RESULT_STATUS: u32 = 0x0042_007F;
const RESPONSE_PAYLOAD: u32 = 0x0042_007C;
const RESPONSE_SHAPE_SENTINEL_TAG: u32 = 0x0042_00D6;
const RESPONSE_SHAPE_SENTINEL: &[u8] = b"response-shape-ttlv-sentinel";

#[derive(Default)]
struct ExchangeState {
    requests: Vec<Zeroizing<Vec<u8>>>,
    responses: VecDeque<Vec<u8>>,
    calls: usize,
    failure: Option<RequestDeliveryState>,
}

struct SignatureVerifyTransport(Rc<RefCell<ExchangeState>>);

impl Transport for SignatureVerifyTransport {
    fn exchange(
        &mut self,
        request: &[u8],
        _max_response_bytes: usize,
    ) -> Result<TransportResponse, TransportError> {
        let mut state = self.0.borrow_mut();
        state.calls += 1;
        state.requests.push(Zeroizing::new(request.to_vec()));
        if let Some(delivery_state) = state.failure {
            return Err(TransportError::new(
                delivery_state,
                TransportCauseCategory::Io,
                io::Error::other("test transport failure"),
            ));
        }
        let response = state.responses.pop_front().ok_or_else(|| {
            TransportError::new(
                RequestDeliveryState::NotSent,
                TransportCauseCategory::Other,
                io::Error::other("unexpected additional exchange"),
            )
        })?;
        Ok(TransportResponse::new(response))
    }
}

fn client(response: Vec<u8>) -> (Client, Rc<RefCell<ExchangeState>>) {
    let state = Rc::new(RefCell::new(ExchangeState {
        responses: VecDeque::from([response]),
        ..ExchangeState::default()
    }));
    (
        Client::for_test(SignatureVerifyTransport(Rc::clone(&state))),
        state,
    )
}

fn request() -> ClientRequest {
    ClientRequest::signature_verify(
        SignatureVerifyRequest::new()
            .with_unique_identifier(UniqueIdentifier::TextString("verification-key".to_owned()))
            .with_signature_data(SecretBytes::new(b"opaque-signature".to_vec())),
    )
}

fn response(indicator: u32) -> Vec<u8> {
    let payload = test_structure([
        test_item(
            UNIQUE_IDENTIFIER,
            Value::text_string("verification-key".to_owned()),
        ),
        test_item(VALIDITY_INDICATOR, Value::enumeration(indicator)),
        test_item(
            RESPONSE_SHAPE_SENTINEL_TAG,
            Value::byte_string(RESPONSE_SHAPE_SENTINEL.to_vec()),
        ),
    ]);
    asynchronous_response_bytes(
        SIGNATURE_VERIFY_OPERATION,
        SUCCESS,
        None,
        None,
        Some(payload),
    )
}

fn multipart_response() -> Vec<u8> {
    let payload = test_structure([
        test_item(
            UNIQUE_IDENTIFIER,
            Value::text_string("verification-key".to_owned()),
        ),
        test_item(
            CORRELATION_VALUE,
            Value::byte_string(b"verify-corr".to_vec()),
        ),
    ]);
    asynchronous_response_bytes(
        SIGNATURE_VERIFY_OPERATION,
        SUCCESS,
        None,
        None,
        Some(payload),
    )
}

fn response_with_payload(payload: kmipkit_ttlv::Structure) -> Vec<u8> {
    asynchronous_response_bytes(
        SIGNATURE_VERIFY_OPERATION,
        SUCCESS,
        None,
        None,
        Some(payload),
    )
}

#[derive(Debug, Eq, PartialEq)]
enum CapturedSignatureVerifyField {
    Text(String),
    Bytes(Vec<u8>),
    Boolean(bool),
    Other,
}

fn request_payload_fields(bytes: &[u8]) -> (Option<u32>, Vec<(u32, CapturedSignatureVerifyField)>) {
    let message = decode(bytes).expect("the captured Signature Verify request is valid TTLV");
    message.with_value(|value| {
        let ValueView::Structure(message) = value else {
            panic!("the KMIP request message is a Structure");
        };
        let batch_item = message
            .children()
            .iter()
            .find(|field| field.tag().raw() == BATCH_ITEM)
            .expect("the Signature Verify request contains a Batch Item");
        batch_item.with_value(|value| {
            let ValueView::Structure(batch) = value else {
                panic!("the Batch Item is a Structure");
            };
            let operation = batch
                .children()
                .iter()
                .find(|field| field.tag().raw() == OPERATION)
                .and_then(|field| {
                    field.with_value(|value| match value {
                        ValueView::Enumeration(value) => Some(*value),
                        _ => None,
                    })
                });
            let request_payload = batch
                .children()
                .iter()
                .find(|field| field.tag().raw() == REQUEST_PAYLOAD)
                .expect("the Signature Verify Batch Item contains a Request Payload");
            let fields = request_payload.with_value(|value| {
                let ValueView::Structure(payload) = value else {
                    panic!("the Request Payload is a Structure");
                };
                payload
                    .children()
                    .iter()
                    .map(|field| {
                        let snapshot = field.with_value(|value| match value {
                            ValueView::TextString(value) => {
                                CapturedSignatureVerifyField::Text(value.to_owned())
                            }
                            ValueView::ByteString(value) => {
                                CapturedSignatureVerifyField::Bytes(value.to_vec())
                            }
                            ValueView::Boolean(value) => {
                                CapturedSignatureVerifyField::Boolean(*value)
                            }
                            _ => CapturedSignatureVerifyField::Other,
                        });
                        (field.tag().raw(), snapshot)
                    })
                    .collect()
            });
            (operation, fields)
        })
    })
}

fn contains_response_sentinel(tree: &kmipkit_ttlv::StructureView<'_>) -> bool {
    tree.children().iter().any(|item| {
        item.with_value(|value| match value {
            kmipkit_ttlv::ValueView::ByteString(bytes) => {
                item.tag().raw() == RESPONSE_SHAPE_SENTINEL_TAG && bytes == RESPONSE_SHAPE_SENTINEL
            }
            kmipkit_ttlv::ValueView::Structure(nested) => contains_response_sentinel(&nested),
            _ => false,
        })
    })
}

#[test]
fn request_table_337_single_part_fields_reach_the_fake_transport_unchanged() {
    let data = [0x02, 0x82, 0xFD];
    let digest = [0x01, 0x81, 0xFE];
    let signature = [0x00, 0x80, 0xFF];
    let (mut client, state) = client(response(1));
    client
        .execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::signature_verify(
                SignatureVerifyRequest::new()
                    .with_unique_identifier(UniqueIdentifier::TextString(
                        "verification-key".to_owned(),
                    ))
                    .with_data(OperationData::ByteString(SecretBytes::new(data.to_vec())))
                    .with_digested_data(SecretBytes::new(digest.to_vec()))
                    .with_signature_data(SecretBytes::new(signature.to_vec()))
                    .with_init_indicator(true)
                    .with_final_indicator(true),
            ))),
            &CodecLimits::defaults(),
        )
        .expect("single-part Table 337 fields form a valid Signature Verify request");

    let captured = state.borrow();
    assert_eq!(captured.calls, 1);
    assert_eq!(captured.requests.len(), 1);
    let (operation, fields) = request_payload_fields(captured.requests[0].as_slice());
    assert_eq!(operation, Some(SIGNATURE_VERIFY_OPERATION));
    assert_eq!(
        fields,
        [
            (
                UNIQUE_IDENTIFIER,
                CapturedSignatureVerifyField::Text("verification-key".to_owned()),
            ),
            (DATA, CapturedSignatureVerifyField::Bytes(data.to_vec())),
            (
                DIGESTED_DATA,
                CapturedSignatureVerifyField::Bytes(digest.to_vec()),
            ),
            (
                SIGNATURE_DATA,
                CapturedSignatureVerifyField::Bytes(signature.to_vec()),
            ),
            (INIT_INDICATOR, CapturedSignatureVerifyField::Boolean(true),),
            (FINAL_INDICATOR, CapturedSignatureVerifyField::Boolean(true),),
        ]
    );
}

#[test]
fn request_table_337_multipart_fields_reach_the_fake_transport_unchanged() {
    let correlation = [0x02, 0x82, 0xFD];
    let (mut client, state) = client(multipart_response());
    client
        .execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::signature_verify(
                SignatureVerifyRequest::new()
                    .with_unique_identifier(UniqueIdentifier::TextString(
                        "verification-key".to_owned(),
                    ))
                    .with_correlation_value(SecretBytes::new(correlation.to_vec()))
                    .with_init_indicator(true)
                    .with_final_indicator(false),
            ))),
            &CodecLimits::defaults(),
        )
        .expect("multipart Table 337 fields form a valid Signature Verify request");

    let captured = state.borrow();
    assert_eq!(captured.calls, 1);
    assert_eq!(captured.requests.len(), 1);
    let (operation, fields) = request_payload_fields(captured.requests[0].as_slice());
    assert_eq!(operation, Some(SIGNATURE_VERIFY_OPERATION));
    assert_eq!(
        fields,
        [
            (
                UNIQUE_IDENTIFIER,
                CapturedSignatureVerifyField::Text("verification-key".to_owned()),
            ),
            (
                CORRELATION_VALUE,
                CapturedSignatureVerifyField::Bytes(correlation.to_vec()),
            ),
            (INIT_INDICATOR, CapturedSignatureVerifyField::Boolean(true),),
            (
                FINAL_INDICATOR,
                CapturedSignatureVerifyField::Boolean(false),
            ),
        ]
    );
}

#[test]
fn client_errors_retain_generic_ttlv_for_malformed_success_payloads() {
    let invalid_payloads = [
        test_structure([
            test_item(VALIDITY_INDICATOR, Value::enumeration(1)),
            test_item(
                RESPONSE_SHAPE_SENTINEL_TAG,
                Value::byte_string(RESPONSE_SHAPE_SENTINEL.to_vec()),
            ),
        ]),
        test_structure([
            test_item(
                UNIQUE_IDENTIFIER,
                Value::text_string("first-key".to_owned()),
            ),
            test_item(
                UNIQUE_IDENTIFIER,
                Value::text_string("second-key".to_owned()),
            ),
            test_item(
                RESPONSE_SHAPE_SENTINEL_TAG,
                Value::byte_string(RESPONSE_SHAPE_SENTINEL.to_vec()),
            ),
        ]),
        test_structure([
            test_item(
                UNIQUE_IDENTIFIER,
                Value::byte_string(b"invalid-id-kind".to_vec()),
            ),
            test_item(
                RESPONSE_SHAPE_SENTINEL_TAG,
                Value::byte_string(RESPONSE_SHAPE_SENTINEL.to_vec()),
            ),
        ]),
    ];

    for (index, payload) in invalid_payloads.into_iter().enumerate() {
        let (mut client, _) = client(response_with_payload(payload));
        let error = client
            .execute(
                ClientBatch::new(ClientBatchItem::new(request())),
                &CodecLimits::defaults(),
            )
            .expect_err("invalid typed response shape is reported as a client error");

        assert_eq!(error.category(), crate::ClientErrorCategory::Protocol);
        assert_eq!(
            error.delivery_state(),
            Some(RequestDeliveryState::ResponseStarted)
        );
        assert!(error.response_ttlv().is_some(), "payload case {index}");
        let sentinel_is_retained = error
            .response_ttlv()
            .expect("Unique Identifier response-shape errors retain the generic response")
            .with_ttlv(|tree| contains_response_sentinel(&tree));
        assert!(sentinel_is_retained);

        let diagnostics = format!("{error:?}{error}");
        assert!(!diagnostics.contains("response-shape-ttlv-sentinel"));
    }
}

#[test]
fn client_errors_retain_nonfinal_validity_indicator_response_ttlv() {
    let payload = test_structure([
        test_item(
            UNIQUE_IDENTIFIER,
            Value::text_string("verification-key".to_owned()),
        ),
        test_item(VALIDITY_INDICATOR, Value::enumeration(1)),
        test_item(
            RESPONSE_SHAPE_SENTINEL_TAG,
            Value::byte_string(RESPONSE_SHAPE_SENTINEL.to_vec()),
        ),
    ]);
    let (mut client, _) = client(response_with_payload(payload));
    let request = SignatureVerifyRequest::new()
        .with_unique_identifier(UniqueIdentifier::TextString("verification-key".to_owned()))
        .with_correlation_value(SecretBytes::new(b"previous-part".to_vec()))
        .with_init_indicator(false)
        .with_final_indicator(false);
    let error = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::signature_verify(
                request,
            ))),
            &CodecLimits::defaults(),
        )
        .expect_err("a non-final verification response cannot contain Validity Indicator");

    assert_eq!(error.category(), crate::ClientErrorCategory::Protocol);
    assert!(error.response_ttlv().is_none());
}

fn operation_failure_response() -> Vec<u8> {
    asynchronous_response_bytes(SIGNATURE_VERIFY_OPERATION, 1, Some(0x0000_0100), None, None)
}

fn response_for_id(id: &[u8], indicator: Option<u32>) -> kmipkit_ttlv::Item {
    let mut payload = vec![test_item(
        UNIQUE_IDENTIFIER,
        Value::text_string("verification-key".to_owned()),
    )];
    if let Some(indicator) = indicator {
        payload.push(test_item(VALIDITY_INDICATOR, Value::enumeration(indicator)));
    }
    if indicator.is_none() {
        payload.push(test_item(
            0x0042_00D6,
            Value::byte_string(b"next-part".to_vec()),
        ));
    }
    test_item(
        BATCH_ITEM,
        Value::structure(test_structure([
            test_item(0x0042_005C, Value::enumeration(SIGNATURE_VERIFY_OPERATION)),
            test_item(UNIQUE_BATCH_ITEM_ID, Value::byte_string(id.to_vec())),
            test_item(RESULT_STATUS, Value::enumeration(SUCCESS)),
            test_item(RESPONSE_PAYLOAD, Value::structure(test_structure(payload))),
        ])),
    )
}

fn reordered_batch_response_bytes() -> Vec<u8> {
    let version = test_structure([
        test_item(PROTOCOL_VERSION_MAJOR, Value::integer(2)),
        test_item(PROTOCOL_VERSION_MINOR, Value::integer(1)),
    ]);
    let header = test_structure([
        test_item(PROTOCOL_VERSION, Value::structure(version)),
        test_item(TIME_STAMP, Value::date_time(1)),
        test_item(BATCH_COUNT, Value::integer(2)),
    ]);
    let tree = test_structure([
        test_item(RESPONSE_HEADER, Value::structure(header)),
        response_for_id(b"multipart", None),
        response_for_id(b"single", Some(1)),
    ]);
    crate::execute::encode_message_for_test(tree, &CodecLimits::defaults())
        .expect("the reordered verification responses form a valid message")
}

#[test]
fn invalid_and_unknown_indicators_remain_operation_results_with_one_exchange() {
    for indicator in [2, 3] {
        let (mut client, state) = client(response(indicator));
        let response = client
            .execute(
                ClientBatch::new(ClientBatchItem::new(request())),
                &CodecLimits::defaults(),
            )
            .expect("Invalid and Unknown are server operation results, not client errors");
        let outcome = response
            .items
            .first()
            .expect("one Signature Verify result is associated")
            .outcome();
        let typed = outcome
            .signature_verify_response()
            .expect("the operation remains a typed Signature Verify outcome");

        assert_eq!(outcome.operation(), crate::ClientOperation::SignatureVerify);
        assert_eq!(
            typed
                .validity_indicator()
                .map(kmipkit_protocol::ValidityIndicator::raw),
            Some(indicator)
        );
        assert!(
            outcome
                .response()
                .signature_verify()
                .expect("the common client response view exposes Signature Verify")
                .with_ttlv(|tree| {
                    structure_contains_byte_string(
                        &tree,
                        RESPONSE_SHAPE_SENTINEL_TAG,
                        RESPONSE_SHAPE_SENTINEL,
                    )
                })
        );
        assert_eq!(
            state.borrow().calls,
            1,
            "one explicit Verify call exchanges once"
        );
        assert_eq!(state.borrow().requests.len(), 1);
    }
}

#[test]
fn server_operation_failure_remains_typed_and_is_not_retried() {
    let (mut client, state) = client(operation_failure_response());
    let response = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(request())),
            &CodecLimits::defaults(),
        )
        .expect("server Operation Failed remains a typed operation result");
    let outcome = response
        .items
        .first()
        .expect("one failed result is associated")
        .outcome();

    assert!(matches!(outcome, ClientBatchOutcome::SignatureVerify(_)));
    assert_eq!(outcome.result().status().raw(), 1);
    assert_eq!(
        outcome
            .result()
            .reason()
            .map(kmipkit_protocol::ResultReason::raw),
        Some(0x0000_0100)
    );
    assert_eq!(state.borrow().calls, 1);
}

#[test]
fn possibly_sent_verify_transport_failure_preserves_delivery_and_is_not_retried() {
    let state = Rc::new(RefCell::new(ExchangeState {
        failure: Some(RequestDeliveryState::PossiblySent),
        ..ExchangeState::default()
    }));
    let mut client = Client::for_test(SignatureVerifyTransport(Rc::clone(&state)));
    let error = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(request())),
            &CodecLimits::defaults(),
        )
        .expect_err("transport failure keeps the request delivery evidence");

    assert_eq!(
        error.delivery_state(),
        Some(RequestDeliveryState::PossiblySent)
    );
    assert_eq!(state.borrow().calls, 1, "Signature Verify is never retried");
    assert_eq!(state.borrow().requests.len(), 1);
}

#[test]
fn reordered_batch_responses_keep_each_requests_multipart_indicator_context() {
    let (mut client, state) = client(reordered_batch_response_bytes());
    let multipart = ClientRequest::signature_verify(
        SignatureVerifyRequest::new()
            .with_unique_identifier(UniqueIdentifier::TextString("verification-key".to_owned()))
            .with_correlation_value(SecretBytes::new(b"previous-part".to_vec()))
            .with_init_indicator(false)
            .with_final_indicator(false),
    );
    let batch = ClientBatch::from_items([
        ClientBatchItem::new(request()).with_unique_batch_item_id(b"single".to_vec()),
        ClientBatchItem::new(multipart).with_unique_batch_item_id(b"multipart".to_vec()),
    ]);
    let response = client
        .execute(batch, &CodecLimits::defaults())
        .expect("response part context follows the matched request IDs");

    let single = response.items[0]
        .outcome()
        .signature_verify_response()
        .expect("the first request is the single-part operation");
    let multipart = response.items[1]
        .outcome()
        .signature_verify_response()
        .expect("the second request is the non-final multipart operation");
    assert_eq!(
        single
            .validity_indicator()
            .map(kmipkit_protocol::ValidityIndicator::raw),
        Some(1)
    );
    assert_eq!(multipart.validity_indicator(), None);
    assert_eq!(
        state.borrow().calls,
        1,
        "a verification batch uses one exchange"
    );
}
