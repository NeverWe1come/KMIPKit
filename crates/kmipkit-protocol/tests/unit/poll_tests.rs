//! Derived KMIP 2.1 Poll tests; not official conformance vectors.
//!
//! Verifies protocol model, request/response validation, and security invariants.
//! §§6.1.38, 8.6, 9.1, and 9.19, Tables 276, 399, 400, and 424.

use kmipkit_ttlv::{Value, ValueView};
use quickcheck::{Arbitrary, Gen, QuickCheck};

use crate::async_operation_fixtures::{
    ASYNCHRONOUS_CORRELATION_VALUE, POLL, item, response_message, structure,
};
use crate::{AsynchronousOperationError, PollRequest, PollResponse};

const PROPERTY_SEED: u64 = 0x4b4d_4950_4b49_5439;

#[derive(Clone, Debug)]
struct CorrelationCase(Vec<u8>);

impl Arbitrary for CorrelationCase {
    fn arbitrary(generator: &mut Gen) -> Self {
        Self(Vec::<u8>::arbitrary(generator))
    }

    fn shrink(&self) -> Box<dyn Iterator<Item = Self>> {
        Box::new(self.0.shrink().map(Self))
    }
}

#[allow(clippy::needless_pass_by_value)]
fn poll_payload_preserves_arbitrary_correlation_bytes(case: CorrelationCase) -> bool {
    let request = PollRequest::new(&case.0);
    let Ok(payload) = request.to_ttlv_payload() else {
        return false;
    };
    let view = payload.view();
    let Some(field) = view.children().first() else {
        return false;
    };
    field.with_value(|value| match value {
        ValueView::ByteString(bytes) => bytes == case.0.as_slice(),
        _ => false,
    })
}

#[test]
fn poll_request_preserves_arbitrary_correlation_bytes_in_table_order() {
    let correlation = [0x00, 0xff, b'P', 0x80, 0x01];
    let request = PollRequest::new(&correlation);
    let payload = request
        .to_ttlv_payload()
        .expect("the Poll payload uses allocated KMIP 2.1 fields");

    let view = payload.view();
    let fields = view.children();
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].tag().raw(), ASYNCHRONOUS_CORRELATION_VALUE);
    let actual = fields[0].with_value(|value| match value {
        ValueView::ByteString(bytes) => Some(bytes.to_vec()),
        _ => None,
    });
    assert_eq!(actual, Some(correlation.to_vec()));
    assert_eq!(request.asynchronous_correlation_value(), correlation);
    assert!(!format!("{request:?}").contains("255"));
}

#[test]
fn poll_payload_round_trips_arbitrary_binary_correlation_values() {
    QuickCheck::new()
        .rng(Gen::from_size_and_seed(32, PROPERTY_SEED))
        .tests(256)
        .quickcheck(
            poll_payload_preserves_arbitrary_correlation_bytes as fn(CorrelationCase) -> bool,
        );
}

#[test]
fn poll_pending_response_has_no_payload_and_lends_exact_correlation() {
    let correlation = [0x00, 0xff, 0x80, 0x01];
    let response = response_message(POLL, 2, None, Some(&correlation), None);
    let item = response
        .batch_items()
        .next()
        .expect("one response item exists");
    let poll = PollResponse::try_from_response_item(item)
        .expect("§6.1.38 permits Pending without a Poll response payload");

    assert!(poll.is_pending());
    assert_eq!(poll.result().status().raw(), 2);
    assert_eq!(
        poll.with_asynchronous_correlation_value(<[u8]>::to_vec),
        Some(correlation.to_vec())
    );
    assert_eq!(
        poll.with_response_payload(|payload| payload.children().len()),
        None
    );
    assert!(!format!("{poll:?}").contains("255"));
}

#[test]
fn poll_pending_rejects_an_unexpected_response_payload() {
    let response = response_message(POLL, 2, None, Some(b"corr"), Some(structure([])));
    let item = response
        .batch_items()
        .next()
        .expect("one response item exists");

    assert!(PollResponse::try_from_response_item(item).is_err());
}

#[test]
fn poll_success_keeps_the_original_operation_payload_generic() {
    let payload = structure([
        item(
            ASYNCHRONOUS_CORRELATION_VALUE,
            Value::enumeration(0xdead_beef),
        ),
        item(
            ASYNCHRONOUS_CORRELATION_VALUE,
            Value::byte_string(vec![0x00, 0xff]),
        ),
    ]);
    let response = response_message(POLL, 0, None, None, Some(payload));
    let item = response
        .batch_items()
        .next()
        .expect("one response item exists");
    let poll = PollResponse::try_from_response_item(item)
        .expect("successful Poll retains the original operation payload");

    assert!(!poll.is_pending());
    assert_eq!(poll.result().status().raw(), 0);
    assert_eq!(
        poll.with_response_payload(|payload| payload.children().len()),
        Some(2)
    );
}

#[test]
fn poll_failure_exposes_reason_without_an_operation_payload() {
    let response = response_message(POLL, 1, Some(1), None, None);
    let item = response
        .batch_items()
        .next()
        .expect("one response item exists");
    let poll = PollResponse::try_from_response_item(item)
        .expect("terminal Poll Failure uses the general response shape");

    assert!(!poll.is_pending());
    assert_eq!(poll.result().status().raw(), 1);
    assert_eq!(
        poll.result().reason().map(crate::ResultReason::raw),
        Some(1)
    );
    assert_eq!(poll.with_response_payload(|_| ()), None);
}

#[test]
fn poll_rejects_a_response_for_a_different_operation() {
    use crate::async_operation_fixtures::{PROCESS, response_message};

    let message = response_message(PROCESS, 1, Some(1), None, None);
    let item = message
        .batch_items()
        .next()
        .expect("one response item exists");

    assert!(matches!(
        PollResponse::try_from_response_item(item),
        Err(AsynchronousOperationError::UnexpectedOperation)
    ));
}

#[test]
fn poll_terminal_validates_all_kmip30_ephemeral_modes() {
    use crate::EphemeralMode;

    const HASH_OP: u32 = 0x27;
    const GET_OP: u32 = 0x0A;
    const UID_TAG: u32 = 0x0042_0094;
    const DATA_TAG: u32 = 0x0042_00C2;

    for op in [HASH_OP, POLL] {
        let valid_hash = response_message(op, 0, None, None, Some(structure([])));
        let valid_item = valid_hash.batch_items().next().expect("response item");
        assert!(
            PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                valid_item,
                Some(HASH_OP),
                Some(EphemeralMode::Data),
            )
            .is_ok()
        );

        let invalid_hash = response_message(
            op,
            0,
            None,
            None,
            Some(structure([item(DATA_TAG, Value::byte_string(vec![1, 2]))])),
        );
        let invalid_item = invalid_hash.batch_items().next().expect("response item");
        assert!(matches!(
            PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                invalid_item,
                Some(HASH_OP),
                Some(EphemeralMode::Data),
            ),
            Err(AsynchronousOperationError::MalformedResponsePayload)
        ));
    }

    for op in [GET_OP, POLL] {
        let empty_get = response_message(op, 0, None, None, Some(structure([])));
        assert!(
            PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                empty_get.batch_items().next().expect("item"),
                Some(GET_OP),
                Some(EphemeralMode::Empty),
            )
            .is_ok()
        );

        let non_empty_get = response_message(
            op,
            0,
            None,
            None,
            Some(structure([item(
                UID_TAG,
                Value::text_string("obj-1".into()),
            )])),
        );
        assert!(matches!(
            PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                non_empty_get.batch_items().next().expect("item"),
                Some(GET_OP),
                Some(EphemeralMode::Empty),
            ),
            Err(AsynchronousOperationError::MalformedResponsePayload)
        ));

        assert!(
            PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                non_empty_get.batch_items().next().expect("item"),
                Some(GET_OP),
                Some(EphemeralMode::UniqueIdentifier),
            )
            .is_ok()
        );
        assert!(matches!(
            PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                empty_get.batch_items().next().expect("item"),
                Some(GET_OP),
                Some(EphemeralMode::UniqueIdentifier),
            ),
            Err(AsynchronousOperationError::MalformedResponsePayload)
        ));
    }
}

#[test]
fn poll_ephemeral_unique_identifier_enforces_exact_cardinality_for_activate_and_lifecycle_ops() {
    use crate::EphemeralMode;
    const ACTIVATE_OP: u32 = 0x0000_0012;
    const REVOKE_OP: u32 = 0x0000_0013;
    const DESTROY_OP: u32 = 0x0000_0014;
    const REKEY_OP: u32 = 0x0000_0004;

    for op in [ACTIVATE_OP, REVOKE_OP, DESTROY_OP, REKEY_OP] {
        for returned_op in [0x0000_001A, op] {
            let zero_uids = response_message(returned_op, 0, None, None, Some(structure([])));
            assert!(matches!(
                PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                    zero_uids.batch_items().next().expect("item"),
                    Some(op),
                    Some(EphemeralMode::UniqueIdentifier),
                ),
                Err(AsynchronousOperationError::MalformedResponsePayload)
            ));

            let two_uids = response_message(
                returned_op,
                0,
                None,
                None,
                Some(structure([
                    item(0x0042_0094, Value::text_string("id-1".to_owned())),
                    item(0x0042_0094, Value::text_string("id-2".to_owned())),
                ])),
            );
            assert!(matches!(
                PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                    two_uids.batch_items().next().expect("item"),
                    Some(op),
                    Some(EphemeralMode::UniqueIdentifier),
                ),
                Err(AsynchronousOperationError::MalformedResponsePayload)
            ));

            let one_uid = response_message(
                returned_op,
                0,
                None,
                None,
                Some(structure([item(
                    0x0042_0094,
                    Value::text_string("id-1".to_owned()),
                )])),
            );
            assert!(
                PollResponse::try_from_polled_operation_item_for_operation_with_ephemeral(
                    one_uid.batch_items().next().expect("item"),
                    Some(op),
                    Some(EphemeralMode::UniqueIdentifier),
                )
                .is_ok()
            );
        }
    }
}
