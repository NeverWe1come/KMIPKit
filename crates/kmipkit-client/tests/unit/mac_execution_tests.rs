//! Source-derived MAC client contracts from OASIS KMIP v2.1 §6.1.32,
//! Tables 259–261. These tests are not official Test Case executions.
//! Verifies protocol model, request/response validation, and security invariants
//! for client MAC operation execution.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;

use kmipkit_protocol::{MacRequest, OperationData, SecretBytes, UniqueIdentifier};
use kmipkit_transport::{
    RequestDeliveryState, Transport, TransportCauseCategory, TransportError, TransportResponse,
};
use kmipkit_ttlv::Value;
use kmipkit_ttlv::codec::CodecLimits;
use zeroize::Zeroizing;

use crate::execute_test_support::{
    asynchronous_response_bytes, structure_contains_byte_string, test_item, test_structure,
};
use crate::{Client, ClientBatch, ClientBatchItem, ClientBatchOutcome, ClientRequest};

const MAC_OPERATION: u32 = 0x0000_0023;
const SUCCESS: u32 = 0;
const OPERATION_FAILED: u32 = 1;
const GENERAL_FAILURE: u32 = 0x0000_0100;
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const MAC_DATA: u32 = 0x0042_00C6; // OASIS KMIP v2.1 §11.56, Table 487.
const GENERIC_RESPONSE_TAG: u32 = 0x0054_0001;
const GENERIC_RESPONSE_BYTES: &[u8] = b"mac-client-generic-ttlv";
const RESPONSE_HEADER: u32 = 0x0042_007A;
const PROTOCOL_VERSION: u32 = 0x0042_0069;
const PROTOCOL_VERSION_MAJOR: u32 = 0x0042_006A;
const PROTOCOL_VERSION_MINOR: u32 = 0x0042_006B;
const TIME_STAMP: u32 = 0x0042_0092;
const BATCH_COUNT: u32 = 0x0042_000D;
const BATCH_ITEM: u32 = 0x0042_000F;
const UNIQUE_BATCH_ITEM_ID: u32 = 0x0042_0093;
const RESULT_STATUS: u32 = 0x0042_007F;
const RESPONSE_PAYLOAD: u32 = 0x0042_007C;

#[derive(Default)]
struct ExchangeState {
    requests: Vec<Zeroizing<Vec<u8>>>,
    responses: VecDeque<Vec<u8>>,
    calls: usize,
    failure: Option<RequestDeliveryState>,
}

struct MacTransport(Rc<RefCell<ExchangeState>>);

impl Transport for MacTransport {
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
    (Client::for_test(MacTransport(Rc::clone(&state))), state)
}

fn request() -> ClientRequest {
    ClientRequest::mac(
        MacRequest::new()
            .with_unique_identifier(UniqueIdentifier::TextString("mac-test-key".to_owned()))
            .with_data(OperationData::ByteString(SecretBytes::new(
                b"input-to-mac".to_vec(),
            ))),
    )
}

fn response(status: u32, reason: Option<u32>) -> Vec<u8> {
    let payload = (status == SUCCESS).then(|| {
        test_structure([
            test_item(
                UNIQUE_IDENTIFIER,
                Value::text_string("mac-test-key".to_owned()),
            ),
            test_item(MAC_DATA, Value::byte_string(vec![0x00, 0x80, 0xFF])),
            test_item(
                GENERIC_RESPONSE_TAG,
                Value::byte_string(GENERIC_RESPONSE_BYTES.to_vec()),
            ),
        ])
    });
    asynchronous_response_bytes(MAC_OPERATION, status, reason, None, payload)
}

fn batch_response_bytes() -> Vec<u8> {
    let version = test_structure([
        test_item(PROTOCOL_VERSION_MAJOR, Value::integer(2)),
        test_item(PROTOCOL_VERSION_MINOR, Value::integer(1)),
    ]);
    let header = test_structure([
        test_item(PROTOCOL_VERSION, Value::structure(version)),
        test_item(TIME_STAMP, Value::date_time(1)),
        test_item(BATCH_COUNT, Value::integer(2)),
    ]);
    let response_item = |id: &[u8], key: &str, output: &[u8]| {
        let payload = test_structure([
            test_item(UNIQUE_IDENTIFIER, Value::text_string(key.to_owned())),
            test_item(MAC_DATA, Value::byte_string(output.to_vec())),
        ]);
        test_item(
            BATCH_ITEM,
            Value::structure(test_structure([
                test_item(0x0042_005C, Value::enumeration(MAC_OPERATION)),
                test_item(UNIQUE_BATCH_ITEM_ID, Value::byte_string(id.to_vec())),
                test_item(RESULT_STATUS, Value::enumeration(SUCCESS)),
                test_item(RESPONSE_PAYLOAD, Value::structure(payload)),
            ])),
        )
    };
    let tree = test_structure([
        test_item(RESPONSE_HEADER, Value::structure(header)),
        response_item(b"mac-1", "mac-test-key", b"one"),
        response_item(b"mac-2", "mac-test-key", b"two"),
    ]);
    crate::execute::encode_message_for_test(tree, &CodecLimits::defaults())
        .expect("two MAC batch responses form a valid message")
}

#[test]
fn explicit_mac_executes_once_and_exposes_server_output() {
    let (mut client, state) = client(response(SUCCESS, None));
    let response = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(request())),
            &CodecLimits::defaults(),
        )
        .expect("the server MAC result is valid");
    let item = response
        .items
        .first()
        .expect("one MAC result is associated");
    let typed = item
        .outcome()
        .mac_response()
        .expect("the result is a typed MAC response");

    assert_eq!(item.outcome().operation(), crate::ClientOperation::Mac);
    typed
        .unique_identifier()
        .expect("the server returned its managed key identifier");
    typed
        .mac_data()
        .expect("the server produced MAC Data")
        .with_bytes(|actual| assert_eq!(actual, [0x00, 0x80, 0xFF]));
    assert!(
        item.outcome()
            .response()
            .mac()
            .expect("the common client response view exposes MAC")
            .with_ttlv(|tree| {
                structure_contains_byte_string(&tree, GENERIC_RESPONSE_TAG, GENERIC_RESPONSE_BYTES)
            })
    );
    assert_eq!(
        state.borrow().calls,
        1,
        "an explicit MAC makes one exchange"
    );
    assert_eq!(state.borrow().requests.len(), 1);
}

#[test]
fn mac_response_shape_error_retains_the_generic_ttlv_item() {
    let payload = test_structure([
        test_item(MAC_DATA, Value::byte_string(vec![0x00, 0x80, 0xFF])),
        test_item(
            GENERIC_RESPONSE_TAG,
            Value::byte_string(GENERIC_RESPONSE_BYTES.to_vec()),
        ),
    ]);
    let response = asynchronous_response_bytes(MAC_OPERATION, SUCCESS, None, None, Some(payload));
    let (mut client, _) = client(response);
    let error = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(request())),
            &CodecLimits::defaults(),
        )
        .expect_err("MAC success requires exactly one well-formed Unique Identifier");

    assert_eq!(error.category(), crate::ClientErrorCategory::Protocol);
    assert!(
        error
            .response_ttlv()
            .expect("typed response shape errors retain the generic response")
            .with_ttlv(|tree| {
                structure_contains_byte_string(&tree, GENERIC_RESPONSE_TAG, GENERIC_RESPONSE_BYTES)
            })
    );
}

#[test]
fn server_operation_failure_remains_an_operation_result() {
    let (mut client, state) = client(response(OPERATION_FAILED, Some(GENERAL_FAILURE)));
    let response = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(request())),
            &CodecLimits::defaults(),
        )
        .expect("a server Operation Failed result is not a transport error");
    let outcome = response
        .items
        .first()
        .expect("one failed MAC result is associated")
        .outcome();

    assert_eq!(outcome.result().status().raw(), OPERATION_FAILED);
    assert_eq!(
        outcome
            .result()
            .reason()
            .map(kmipkit_protocol::ResultReason::raw),
        Some(GENERAL_FAILURE)
    );
    assert!(matches!(outcome, ClientBatchOutcome::Mac(_)));
    assert_eq!(state.borrow().calls, 1);
}

#[test]
fn mac_batch_results_preserve_each_unique_batch_item_id() {
    let (mut client, state) = client(batch_response_bytes());
    let batch = ClientBatch::from_items([
        ClientBatchItem::new(request()).with_unique_batch_item_id(b"mac-1".to_vec()),
        ClientBatchItem::new(request()).with_unique_batch_item_id(b"mac-2".to_vec()),
    ]);
    let response = client
        .execute(batch, &CodecLimits::defaults())
        .expect("MAC responses are associated with their explicit batch identifiers");

    assert_eq!(response.items.len(), 2);
    assert_eq!(
        response.items[0].unique_batch_item_id(),
        Some(&b"mac-1"[..])
    );
    assert_eq!(
        response.items[1].unique_batch_item_id(),
        Some(&b"mac-2"[..])
    );
    assert_eq!(
        response.items[0].outcome().operation(),
        crate::ClientOperation::Mac
    );
    assert_eq!(
        response.items[1].outcome().operation(),
        crate::ClientOperation::Mac
    );
    assert_eq!(state.borrow().calls, 1, "a MAC batch is one exchange");
}

#[test]
fn possibly_sent_mac_transport_failure_reports_delivery_and_is_not_retried() {
    let state = Rc::new(RefCell::new(ExchangeState {
        failure: Some(RequestDeliveryState::PossiblySent),
        ..ExchangeState::default()
    }));
    let mut client = Client::for_test(MacTransport(Rc::clone(&state)));
    let error = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(request())),
            &CodecLimits::defaults(),
        )
        .expect_err("transport failure preserves delivery evidence");

    assert_eq!(
        error.delivery_state(),
        Some(RequestDeliveryState::PossiblySent)
    );
    assert_eq!(
        state.borrow().calls,
        1,
        "MAC is never retried automatically"
    );
    assert_eq!(state.borrow().requests.len(), 1);
}
