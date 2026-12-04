//! Regression tests for request-conditioned response validation.

use kmipkit_protocol::{
    AttributeSet, Authentication, EncryptRequest, EphemeralMode, GetRequest, LocateRequest,
    OperationData, PollRequest, ProtocolVersion, QueryFunction, QueryRequest, SecretBytes,
    UniqueIdentifier,
};
use kmipkit_test_support::{ExchangeScript, ScriptedTransport};
use kmipkit_transport::RequestDeliveryState;
use kmipkit_ttlv::codec::CodecLimits;
use kmipkit_ttlv::{Structure, Value};

use crate::asynchronous_execution_test_support::client_for;
use crate::execute::{Client, ClientBatch, ClientBatchItem, ClientRequest};
use crate::execute_test_support::{
    asynchronous_response_bytes_with_version as response, response_with_server_hashed_password,
    test_item, test_structure,
};

const VERSIONS: [ProtocolVersion; 3] = [
    ProtocolVersion::V2_0,
    ProtocolVersion::V2_1,
    ProtocolVersion::V3_0,
];
const UID: u32 = 0x0042_0094;
const OBJECT_ID: &str = "local-object";

fn identifier(version: ProtocolVersion) -> UniqueIdentifier {
    UniqueIdentifier::TextString(OBJECT_ID.into()).for_major_version(version.major())
}

fn encoded_identifier(version: ProtocolVersion) -> Value {
    if version == ProtocolVersion::V3_0 {
        Value::identifier(OBJECT_ID.into())
    } else {
        Value::text_string(OBJECT_ID.into())
    }
}

fn fixture(response: Vec<u8>) -> ExchangeScript {
    ExchangeScript::Success {
        response,
        request_write_chunks: Vec::new(),
    }
}

fn hashed_password_authentication() -> Authentication {
    let credential_value = test_structure([
        test_item(0x0042_0099, Value::text_string("proof-user".to_owned())),
        test_item(0x0042_0092, Value::date_time(123)),
        test_item(0x0042_0038, Value::enumeration(6)),
        test_item(0x0042_0157, Value::byte_string(vec![0xA5; 32])),
    ]);
    let credential = test_structure([
        test_item(0x0042_0024, Value::enumeration(5)),
        test_item(0x0042_0025, Value::structure(credential_value)),
    ]);
    Authentication::try_from_ttlv(test_structure([test_item(
        0x0042_0023,
        Value::structure(credential),
    )]))
    .expect("hashed-password Authentication is structurally valid")
}

#[test]
fn kmip30_hashed_password_response_proof_is_required_and_verified() {
    let timestamp = 456_i64;
    let secrets = (
        SecretBytes::new(vec![0x21; 32]),
        SecretBytes::new(vec![0x42; 32]),
    );
    let digest = crate::execute::hashed_password_digest(6).expect("SHA-256 is supported");
    let proof = crate::execute::server_hashed_password(digest, &secrets, timestamp)
        .expect("proof is computed");
    let configuration = crate::execute::empty_test_configuration()
        .with_protocol_version(ProtocolVersion::V3_0)
        .with_server_hashed_password_secrets(
            SecretBytes::new(vec![0x21; 32]),
            SecretBytes::new(vec![0x42; 32]),
        );
    let batch = || {
        ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions()))
            .with_authentication(hashed_password_authentication())
    };

    let response = response_with_server_hashed_password(timestamp, &proof);
    let mut client = Client::for_test_with_configuration(
        ScriptedTransport::new(fixture(response)),
        configuration.clone(),
    );
    assert!(client.execute(batch(), &CodecLimits::defaults()).is_ok());

    let invalid_proof = vec![0; proof.len()];
    let mut client = Client::for_test_with_configuration(
        ScriptedTransport::new(fixture(response_with_server_hashed_password(
            timestamp,
            &invalid_proof,
        ))),
        configuration,
    );
    assert!(client.execute(batch(), &CodecLimits::defaults()).is_err());

    let mut client = Client::for_test_with_configuration(
        ScriptedTransport::new(fixture(response_with_server_hashed_password(
            timestamp, &proof,
        ))),
        crate::execute::empty_test_configuration().with_protocol_version(ProtocolVersion::V3_0),
    );
    let error = client
        .execute(batch(), &CodecLimits::defaults())
        .unwrap_err();
    assert_eq!(error.delivery_state(), Some(RequestDeliveryState::NotSent));
}

#[test]
fn query_rejects_missing_requested_information_in_all_versions() {
    for version in VERSIONS {
        for function in [
            QueryFunction::OPERATIONS,
            QueryFunction::RNGS,
            QueryFunction::SERVER_INFORMATION,
        ] {
            let payload = if function == QueryFunction::OPERATIONS {
                test_structure([test_item(0x0042_009D, Value::text_string("fixture".into()))])
            } else {
                Structure::new()
            };
            let bytes = response(version, 0x18, 0, None, None, Some(payload));
            let (mut client, _, _) = client_for(fixture(bytes));
            let item = ClientBatchItem::query(QueryRequest::new([function]));
            assert!(
                client
                    .execute(
                        ClientBatch::new(item).with_protocol_version(version),
                        &CodecLimits::defaults()
                    )
                    .is_err()
            );
        }
    }
}

#[test]
fn encrypt_materializes_default_random_gcm_iv_and_validates_returned_length() {
    for version in VERSIONS {
        for (declared, actual_octets) in [(None, 8), (None, 12), (Some(96), 8), (Some(96), 12)] {
            let mut fields = vec![
                test_item(0x0042_0011, Value::enumeration(9)),
                test_item(0x0042_00C5, Value::boolean(true)),
            ];
            fields.extend(declared.map(|bits| test_item(0x0042_00CD, Value::integer(bits))));
            fields.push(test_item(0x0042_00CE, Value::integer(16)));
            let request = EncryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(vec![1]))),
            )
            .with_cryptographic_parameters(test_structure(fields));
            let payload = test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![0])),
                test_item(0x0042_003D, Value::byte_string(vec![0; actual_octets])),
                test_item(0x0042_00FF, Value::byte_string(vec![0; 16])),
            ]);
            let (mut client, _, captured) = client_for(fixture(response(
                version,
                0x1F,
                0,
                None,
                None,
                Some(payload),
            )));
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(request)))
                .with_protocol_version(version);
            assert_eq!(
                client.execute(batch, &CodecLimits::defaults()).is_ok(),
                actual_octets == 12
            );
            let binding = captured.borrow();
            let bytes = binding.as_ref().unwrap();
            assert!(
                bytes
                    .windows(12)
                    .any(|window| window == [0x42, 0, 0xCD, 2, 0, 0, 0, 4, 0, 0, 0, 96])
            );
        }
    }
}

#[test]
fn ephemeral_get_requires_one_identifier_and_exposes_it() {
    let version = ProtocolVersion::V3_0;
    for count in 0..=2 {
        let payload =
            test_structure((0..count).map(|_| test_item(UID, encoded_identifier(version))));
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x0A,
            0,
            None,
            None,
            Some(payload),
        )));
        let request =
            ClientRequest::get(GetRequest::new().with_unique_identifier(identifier(version)));
        let item = ClientBatchItem::new(request).with_ephemeral(EphemeralMode::UniqueIdentifier);
        let result = client.execute(
            ClientBatch::new(item).with_protocol_version(version),
            &CodecLimits::defaults(),
        );
        if count == 1 {
            let response = result.unwrap();
            assert!(
                matches!(response.get(0).unwrap().ephemeral_unique_identifiers(),
                [UniqueIdentifier::Identifier(value)] if value == OBJECT_ID)
            );
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn terminal_poll_accepts_poll_and_original_opcodes_in_batch_and_dedicated_routes() {
    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        for operation in [0x1A, 0x12] {
            let payload = test_structure([test_item(UID, encoded_identifier(version))]);
            let bytes = response(version, operation, 0, None, None, Some(payload));
            let (mut client, _, _) = client_for(fixture(bytes.clone()));
            let item = ClientBatchItem::poll(PollRequest::new(b"local-correlation"));
            let batch = client
                .execute(
                    ClientBatch::new(item).with_protocol_version(version),
                    &limits,
                )
                .unwrap();
            assert_eq!(
                batch
                    .get(0)
                    .unwrap()
                    .poll_response()
                    .unwrap()
                    .received_operation(),
                operation
            );

            let config = crate::execute::empty_test_configuration().with_protocol_version(version);
            let mut client =
                Client::for_test_with_configuration(ScriptedTransport::new(fixture(bytes)), config);
            let result = client
                .execute_poll(PollRequest::new(b"local-correlation"), &limits)
                .unwrap();
            assert_eq!(
                result.poll_response().unwrap().received_operation(),
                operation
            );
        }
    }
}

#[test]
fn rekey_key_pair_v3_checks_all_three_protection_mask_tags() {
    let version = ProtocolVersion::V3_0;
    let valid = |operation, payload: Structure| {
        kmipkit_protocol::validate_operation_payload_for_version(
            operation,
            &payload.view(),
            version,
        )
        .is_valid()
    };
    let masks = |tag| test_item(tag, Value::structure(Structure::new()));
    for tag in 0x0042_0163..=0x0042_0165 {
        let id = || test_item(UID, Value::reference(OBJECT_ID.into()));
        assert!(valid(0x1D, test_structure([id(), masks(tag)])));
        assert!(!valid(0x1D, test_structure([id(), masks(tag), masks(tag)])));
        assert!(!valid(
            0x1D,
            test_structure([id(), test_item(tag, Value::integer(1))])
        ));
    }
    for tag in 0x0042_0160..=0x0042_0162 {
        assert!(!valid(
            0x1D,
            test_structure([
                test_item(UID, Value::reference(OBJECT_ID.into())),
                masks(tag)
            ])
        ));
    }
}

#[test]
fn locate_v3_schema_rejects_object_group_member_and_accepts_class_mask() {
    let valid = |operation, payload: Structure| {
        kmipkit_protocol::validate_operation_payload_for_version(
            operation,
            &payload.view(),
            ProtocolVersion::V3_0,
        )
        .is_valid()
    };
    let old = LocateRequest::new(AttributeSet::new())
        .with_object_group_member(kmipkit_protocol::ObjectGroupMember::from_raw(1));
    let new = LocateRequest::new(AttributeSet::new())
        .with_object_class_mask(kmipkit_protocol::ObjectClassMask::from_raw(1));
    assert!(!valid(0x08, old.to_ttlv_payload().unwrap()));
    assert!(valid(0x08, new.to_ttlv_payload().unwrap()));
}

fn payload_item(owner: &Structure, tag: u32) -> &kmipkit_ttlv::Item {
    owner
        .view()
        .children()
        .iter()
        .find(|field| field.tag().raw() == tag)
        .unwrap()
}

#[test]
fn fluent_conformance_variants_encode_semantic_payloads() {
    let (mut client, _, _) = client_for(fixture(vec![]));

    let locate = client
        .request()
        .locate(AttributeSet::new())
        .object_class_mask(kmipkit_protocol::ObjectClassMask::from_raw(1))
        .to_batch_item()
        .unwrap()
        .request
        .payload()
        .unwrap();
    assert!(
        payload_item(&locate, 0x0042_019F)
            .with_value(|v| matches!(v, kmipkit_ttlv::ValueView::Integer(1)))
    );

    let pair = client
        .request()
        .create_key_pair()
        .algorithm(kmipkit_protocol::CryptographicAlgorithm::from_raw(3))
        .length(2048)
        .seed(SecretBytes::new(vec![1, 2, 3]))
        .to_batch_item()
        .unwrap()
        .request
        .payload()
        .unwrap();
    assert!(payload_item(&pair, 0x0042_01C6).with_value(
        |v| matches!(v, kmipkit_ttlv::ValueView::ByteString(data) if data == [1, 2, 3])
    ));

    let revoke = client
        .request()
        .revoke_without_reason()
        .unique_identifier(UniqueIdentifier::Reference(OBJECT_ID.into()))
        .to_batch_item()
        .unwrap()
        .request
        .payload()
        .unwrap();
    assert_eq!(revoke.view().children().len(), 1);
    assert_eq!(revoke.view().children()[0].tag().raw(), UID);

    let destroy = client
        .request()
        .destroy_without_identifier()
        .to_batch_item()
        .request
        .payload()
        .unwrap();
    assert!(destroy.view().children().is_empty());
}

#[test]
fn fluent_builder_applies_batch_envelope_and_zeroizes_unconsumed_secrets() {
    let (mut client, _, _) = client_for(fixture(Vec::new()));
    let batch = client
        .request()
        .ping()
        .with_ephemeral(EphemeralMode::UniqueIdentifier)
        .with_unique_batch_item_id(SecretBytes::new(b"fluent-batch-id".to_vec()))
        .with_authentication(hashed_password_authentication())
        .with_client_correlation_value("client-correlation".to_owned())
        .with_server_correlation_value("server-correlation".to_owned())
        .with_maximum_response_size(4096)
        .with_attestation_capable_indicator(Some(false))
        .with_attestation_type(7)
        .with_protocol_version(ProtocolVersion::V3_0)
        .with_request_time_stamp(1_700_000_000)
        .with_batch_order_option(true)
        .with_batch_error_continuation_option(1)
        .with_asynchronous_indicator(2)
        .with_options(kmipkit_transport::RequestOptions::default())
        .to_batch();

    assert_eq!(batch.items().len(), 1);
    assert_eq!(batch.items()[0].extension_count(), 0);
    assert_eq!(batch.request_time_stamp(), Some(1_700_000_000));

    let abandoned = client
        .request()
        .ping()
        .with_unique_batch_item_id(SecretBytes::new(b"discarded-id".to_vec()))
        .with_client_correlation_value("discarded-client".to_owned())
        .with_server_correlation_value("discarded-server".to_owned());
    drop(abandoned);
}

#[test]
fn fluent_conformance_policy_and_pkcs11_payloads_encode_semantically() {
    let (mut client, _, _) = client_for(fixture(vec![]));
    let function = client
        .request()
        .pkcs11_code(1)
        .build()
        .unwrap()
        .request
        .payload()
        .unwrap();
    assert!(
        payload_item(&function, 0x0042_015A)
            .with_value(|value| matches!(value, kmipkit_ttlv::ValueView::Enumeration(1)))
    );
    let vendor = client
        .request()
        .pkcs11_vendor(-42)
        .build()
        .unwrap()
        .request
        .payload()
        .unwrap();
    assert!(
        payload_item(&vendor, 0x0042_015A)
            .with_value(|value| matches!(value, kmipkit_ttlv::ValueView::Integer(-42)))
    );

    let constraints = client
        .request()
        .set_constraints_with_entries()
        .add_constraint(&[2, 3], &["example-group"], Some(AttributeSet::new()))
        .unwrap()
        .build()
        .unwrap()
        .request
        .payload()
        .unwrap();
    let entries = payload_item(&constraints, 0x0042_0168)
        .as_structure()
        .unwrap();
    let entry = entries.children()[0].as_structure().unwrap();
    let types = entry.children()[0].as_structure().unwrap();
    assert_eq!(types.children().len(), 2);
    assert_eq!(entry.children().len(), 3);

    let delegated = client
        .request()
        .delegated_login_with_rights()
        .add_right(
            &[0x0A, 0x12],
            &[UniqueIdentifier::TextString(OBJECT_ID.into())],
            &["example-group"],
            Some(crate::fluent::RightUsageLimits {
                total: 5,
                count: 3,
                unit: 1,
            }),
        )
        .unwrap()
        .build()
        .unwrap()
        .request
        .payload()
        .unwrap();
    let entries = payload_item(&delegated, 0x0042_014D)
        .as_structure()
        .unwrap();
    let entry = entries.children()[0].as_structure().unwrap();
    let operations = entry.children()[1].as_structure().unwrap();
    assert_eq!(entry.children().len(), 4);
    assert_eq!(operations.children().len(), 2);
}

#[test]
fn encrypt_gcm_requires_random_iv_and_exact_tag_length_in_all_versions() {
    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        let make_request = |random_iv: bool, iv_bits: Option<i32>, explicit_iv: Option<&[u8]>| {
            let mut fields = vec![
                test_item(0x0042_0011, Value::enumeration(9)),
                test_item(0x0042_00C5, Value::boolean(random_iv)),
            ];
            if let Some(bits) = iv_bits {
                fields.push(test_item(0x0042_00CD, Value::integer(bits)));
            }
            fields.push(test_item(0x0042_00CE, Value::integer(16)));
            let mut req = EncryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(vec![
                    1, 2, 3, 4,
                ]))),
            )
            .with_cryptographic_parameters(test_structure(fields));
            if let Some(iv) = explicit_iv {
                req = req.with_iv_counter_nonce(SecretBytes::new(iv.to_vec()));
            }
            req
        };

        // (a) Random IV = true and IV omitted or empty -> reject in 2.0, 2.1, 3.0
        for bad_iv in [None, Some(&[][..])] {
            let mut fields = vec![
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![0; 4])),
                test_item(0x0042_00FF, Value::byte_string(vec![0; 16])),
            ];
            if let Some(iv) = bad_iv {
                fields.push(test_item(0x0042_003D, Value::byte_string(iv.to_vec())));
            }
            let bytes = response(version, 0x1F, 0, None, None, Some(test_structure(fields)));
            let (mut client, _, _) = client_for(fixture(bytes));
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(
                make_request(true, None, None),
            )))
            .with_protocol_version(version);
            assert!(
                client.execute(batch, &limits).is_err(),
                "{version:?} must reject Random IV = true without valid IV"
            );
        }

        // (b) Tag Length = 16 and tag missing -> reject in 2.0, 2.1, 3.0
        {
            let payload = test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![0; 4])),
                test_item(0x0042_003D, Value::byte_string(vec![0; 12])),
            ]);
            let bytes = response(version, 0x1F, 0, None, None, Some(payload));
            let (mut client, _, _) = client_for(fixture(bytes));
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(
                make_request(true, None, None),
            )))
            .with_protocol_version(version);
            assert!(
                client.execute(batch, &limits).is_err(),
                "{version:?} must reject GCM Encrypt missing Authenticated Encryption Tag"
            );
        }

        // (c) Tag Length = 16 and tag has wrong length (1 byte or 0 bytes) -> reject
        for tag_len in [0, 1, 15, 17] {
            let payload = test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![0; 4])),
                test_item(0x0042_003D, Value::byte_string(vec![0; 12])),
                test_item(0x0042_00FF, Value::byte_string(vec![0xAA; tag_len])),
            ]);
            let bytes = response(version, 0x1F, 0, None, None, Some(payload));
            let (mut client, _, _) = client_for(fixture(bytes));
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(
                make_request(true, None, None),
            )))
            .with_protocol_version(version);
            assert!(
                client.execute(batch, &limits).is_err(),
                "{version:?} must reject GCM tag of length {tag_len} when Tag Length = 16"
            );
        }

        // (d) Exact 96-bit Random IV + 16-byte Tag succeeds, and explicit 128-bit IV Length requires 16-byte IV
        {
            let payload = test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![0; 4])),
                test_item(0x0042_003D, Value::byte_string(vec![0x11; 12])),
                test_item(0x0042_00FF, Value::byte_string(vec![0x22; 16])),
            ]);
            let bytes = response(version, 0x1F, 0, None, None, Some(payload));
            let (mut client, _, _) = client_for(fixture(bytes));
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(
                make_request(true, None, None),
            )))
            .with_protocol_version(version);
            assert!(
                client.execute(batch, &limits).is_ok(),
                "{version:?} must accept matching 96-bit GCM IV and 16-byte Tag"
            );

            // Caller-supplied 12-byte IV with Random IV = false also enforces exact 16-byte tag
            let payload_explicit = test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![0; 4])),
                test_item(0x0042_00FF, Value::byte_string(vec![0x33; 16])),
            ]);
            let bytes = response(version, 0x1F, 0, None, None, Some(payload_explicit));
            let (mut client, _, _) = client_for(fixture(bytes));
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(
                make_request(false, Some(96), Some(&[0x44; 12])),
            )))
            .with_protocol_version(version);
            assert!(
                client.execute(batch, &limits).is_ok(),
                "{version:?} must accept explicit-IV GCM with exact 16-byte Tag"
            );
        }
    }
}

#[test]
fn terminal_poll_validates_original_operation_payload_in_all_versions() {
    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            let bytes = self.responses.pop_front().expect("response queued");
            Ok(kmipkit_transport::TransportResponse::new(bytes))
        }
    }

    let limits = CodecLimits::defaults();
    let correlation = b"poll-activate-correlation";
    for version in VERSIONS {
        // Activate terminal response without Unique Identifier is rejected under BOTH
        // Operation = Activate (0x12) and Operation = Poll (0x1A), and accepted when UID is present.
        for returned_op in [0x12_u32, 0x1A_u32] {
            let empty_payload = || Structure::new();
            let valid_payload = || test_structure([test_item(UID, encoded_identifier(version))]);

            // Direct Poll via with_original_operation(0x12) in both batch & execute_poll routes
            let invalid_bytes =
                response(version, returned_op, 0, None, None, Some(empty_payload()));
            let valid_bytes = response(version, returned_op, 0, None, None, Some(valid_payload()));

            let (mut client, _, _) = client_for(fixture(invalid_bytes.clone()));
            let item =
                ClientBatchItem::poll(PollRequest::new(correlation).with_original_operation(0x12));
            assert!(
                client
                    .execute(
                        ClientBatch::new(item).with_protocol_version(version),
                        &limits
                    )
                    .is_err(),
                "{version:?} op={returned_op:#x}: batch Poll Activate without Unique Identifier must fail"
            );

            let (mut client, _, _) = client_for(fixture(invalid_bytes));
            assert!(
                client
                    .execute_poll_with_options(
                        PollRequest::new(correlation).with_original_operation(0x12),
                        &limits,
                        &crate::execute::RequestOptions::default().with_protocol_version(version),
                    )
                    .is_err(),
                "{version:?} op={returned_op:#x}: execute_poll Activate without Unique Identifier must fail"
            );

            let (mut client, _, _) = client_for(fixture(valid_bytes.clone()));
            let item =
                ClientBatchItem::poll(PollRequest::new(correlation).with_original_operation(0x12));
            assert!(
                client
                    .execute(
                        ClientBatch::new(item).with_protocol_version(version),
                        &limits
                    )
                    .is_ok(),
                "{version:?} op={returned_op:#x}: batch Poll Activate with Unique Identifier must succeed"
            );

            // Tracked Pending Activate -> Poll (even WITHOUT PollRequest::with_original_operation)
            let pending_activate = response(version, 0x12, 2, None, Some(correlation), None);
            let terminal_missing_uid =
                response(version, returned_op, 0, None, None, Some(empty_payload()));
            let transport = MultiExchangeTransport {
                responses: [pending_activate.clone(), terminal_missing_uid.clone()].into(),
            };
            let mut client = Client::for_test_with_configuration(
                transport,
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            let activate_req = ClientBatchItem::new(ClientRequest::Activate(
                kmipkit_protocol::ActivateRequest::new(Some(identifier(version))),
            ));
            let pending_resp = client
                .execute(
                    ClientBatch::new(activate_req).with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(matches!(
                pending_resp.get(0).unwrap().outcome(),
                crate::execute::ClientBatchOutcome::Pending(_)
            ));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(correlation))),
                        &limits,
                    )
                    .is_err(),
                "{version:?} op={returned_op:#x}: tracked Pending->Poll Activate without UID must fail"
            );

            let transport = MultiExchangeTransport {
                responses: [pending_activate.clone(), terminal_missing_uid.clone()].into(),
            };
            let mut client = Client::for_test_with_configuration(
                transport,
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            let activate_req = ClientBatchItem::new(ClientRequest::Activate(
                kmipkit_protocol::ActivateRequest::new(Some(identifier(version))),
            ));
            client
                .execute(
                    ClientBatch::new(activate_req).with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(
                client
                    .execute_poll(PollRequest::new(correlation), &limits)
                    .is_err(),
                "{version:?} op={returned_op:#x}: tracked Pending->execute_poll Activate without UID must fail"
            );

            let transport = MultiExchangeTransport {
                responses: [pending_activate, valid_bytes].into(),
            };
            let mut client = Client::for_test_with_configuration(
                transport,
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            let activate_req = ClientBatchItem::new(ClientRequest::Activate(
                kmipkit_protocol::ActivateRequest::new(Some(identifier(version))),
            ));
            client
                .execute(
                    ClientBatch::new(activate_req).with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(
                client
                    .execute_poll(PollRequest::new(correlation), &limits)
                    .is_ok(),
                "{version:?} op={returned_op:#x}: tracked Pending->execute_poll Activate with UID must succeed"
            );
        }
    }
}

#[test]
fn query_c2s_and_s2c_enforce_internal_required_fields_and_non_empty_capabilities() {
    use kmipkit_protocol::server_to_client::query::{
        ServerCapabilities, ServerQueryRequest, ServerQueryResponse,
    };

    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        // C2S: Query Server Information rejects missing top-level VendorIdentification
        // even when ServerInformation is present
        let missing_top_vendor = test_structure([test_item(
            0x0042_0088,
            Value::structure(test_structure([test_item(
                0x0042_009D,
                Value::text_string("NestedOnlyVendor".to_owned()),
            )])),
        )]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x18,
            0,
            None,
            None,
            Some(missing_top_vendor),
        )));
        let batch = ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
            QueryFunction::SERVER_INFORMATION,
        ])))
        .with_protocol_version(version);
        assert!(
            client.execute(batch, &limits).is_err(),
            "{version:?}: C2S Query Server Information without top-level VendorIdentification must fail"
        );

        // C2S: Query Server Information rejects empty top-level VendorIdentification
        let empty_top_vendor =
            test_structure([test_item(0x0042_009D, Value::text_string(String::new()))]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x18,
            0,
            None,
            None,
            Some(empty_top_vendor),
        )));
        let batch = ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
            QueryFunction::SERVER_INFORMATION,
        ])))
        .with_protocol_version(version);
        assert!(
            client.execute(batch, &limits).is_err(),
            "{version:?}: C2S Query Server Information with empty VendorIdentification must fail"
        );

        // C2S: Query Server Information accepts top-level VendorIdentification alone
        // and with empty or extension-only ServerInformation (SASED-M-1 / TL-M-1 shape)
        for payload in [
            test_structure([test_item(
                0x0042_009D,
                Value::text_string("VendorA".to_owned()),
            )]),
            test_structure([
                test_item(0x0042_009D, Value::text_string("VendorA".to_owned())),
                test_item(0x0042_0088, Value::structure(test_structure([]))),
            ]),
            test_structure([
                test_item(0x0042_009D, Value::text_string("VendorA".to_owned())),
                test_item(
                    0x0042_0088,
                    Value::structure(test_structure([test_item(
                        0x0042_0012,
                        Value::text_string("build-1".to_owned()),
                    )])),
                ),
            ]),
        ] {
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x18,
                0,
                None,
                None,
                Some(payload),
            )));
            let batch = ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                QueryFunction::SERVER_INFORMATION,
            ])))
            .with_protocol_version(version);
            assert!(
                client.execute(batch, &limits).is_ok(),
                "{version:?}: C2S Query Server Information with top-level VendorIdentification must succeed"
            );
        }

        // C2S: Query RNGs rejects RNGParameters without RNGAlgorithm
        let bad_rng = test_structure([test_item(
            0x0042_00D9,
            Value::structure(test_structure([test_item(
                0x0042_0085,
                Value::integer(128),
            )])),
        )]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x18,
            0,
            None,
            None,
            Some(bad_rng),
        )));
        let batch = ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
            QueryFunction::RNGS,
        ])))
        .with_protocol_version(version);
        assert!(
            client.execute(batch, &limits).is_err(),
            "{version:?}: C2S Query RNGs without RNGAlgorithm must fail"
        );

        let good_rng = test_structure([test_item(
            0x0042_00D9,
            Value::structure(test_structure([test_item(
                0x0042_00DA,
                Value::enumeration(1),
            )])),
        )]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x18,
            0,
            None,
            None,
            Some(good_rng),
        )));
        let batch = ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
            QueryFunction::RNGS,
        ])))
        .with_protocol_version(version);
        assert!(
            client.execute(batch, &limits).is_ok(),
            "{version:?}: C2S Query RNGs with RNGAlgorithm must succeed"
        );

        // S2C: Query Operations / Query Objects / Query Server Information never emit incomplete Success
        let empty_caps = ServerCapabilities::new();
        for func in [
            QueryFunction::OPERATIONS,
            QueryFunction::OBJECTS,
            QueryFunction::SERVER_INFORMATION,
        ] {
            let req = ServerQueryRequest::new(vec![func]);
            let resp = ServerQueryResponse::respond(&req, &empty_caps);
            assert!(
                resp.to_ttlv_payload_for_version(version).is_err(),
                "{version:?}: S2C {func:?} with empty capabilities must not encode Success"
            );
            assert!(ServerQueryResponse::try_respond(&req, &empty_caps).is_err());
        }

        // S2C: ServerInformation present without top-level VendorIdentification must fail too
        let mut partial_caps = ServerCapabilities::new();
        partial_caps.set_server_information(test_structure([test_item(
            0x0042_0012,
            Value::text_string("build-only".to_owned()),
        )]));
        let req_si = ServerQueryRequest::new(vec![QueryFunction::SERVER_INFORMATION]);
        assert!(
            ServerQueryResponse::respond(&req_si, &partial_caps)
                .to_ttlv_payload_for_version(version)
                .is_err(),
            "{version:?}: S2C Server Information without top-level VendorIdentification must fail"
        );
        assert!(ServerQueryResponse::try_respond(&req_si, &partial_caps).is_err());

        // S2C: Populated top-level VendorIdentification succeeds with and without ServerInformation
        let mut vendor_only_caps = ServerCapabilities::new();
        vendor_only_caps.set_vendor_identification("VendorA");
        let vendor_only_resp = ServerQueryResponse::try_respond(&req_si, &vendor_only_caps)
            .expect("S2C VendorIdentification alone succeeds");
        assert!(
            vendor_only_resp
                .to_ttlv_payload_for_version(version)
                .is_ok()
        );

        let mut full_caps = ServerCapabilities::new();
        full_caps.set_operations(vec![0x18]);
        full_caps.set_object_types(vec![1]);
        full_caps.set_vendor_identification("VendorA");
        full_caps.set_server_information(test_structure([]));
        let req_all = ServerQueryRequest::new(vec![
            QueryFunction::OPERATIONS,
            QueryFunction::OBJECTS,
            QueryFunction::SERVER_INFORMATION,
        ]);
        let resp = ServerQueryResponse::try_respond(&req_all, &full_caps)
            .expect("populated S2C capabilities pass");
        let payload = resp.to_ttlv_payload_for_version(version).unwrap();
        assert!(
            payload
                .view()
                .children()
                .iter()
                .any(|item| item.tag().raw() == 0x0042_009D)
        );
    }
}

#[test]
fn kmip30_set_constraints_and_delegated_login_encode_group_links_as_reference_and_name_reference() {
    let (mut client, _, _) = client_for(fixture(Vec::new()));
    let ref_link = UniqueIdentifier::Reference("group-uid-ref".into());
    let name_link = UniqueIdentifier::NameReference("group-display-name".into());

    // Invalid (non-Reference / non-NameReference) Group Link is rejected before wire encoding
    assert!(
        client
            .request()
            .set_constraints_with_entries()
            .add_group_link_constraint(&[2], &[UniqueIdentifier::TextString("bad".into())], None)
            .is_err()
    );
    assert!(
        client
            .request()
            .delegated_login_with_rights()
            .add_group_link_right(
                &[0x0A],
                &[UniqueIdentifier::Reference("obj-ref".into())],
                &[UniqueIdentifier::Identifier("bad".into())],
                None,
            )
            .is_err()
    );

    let constraints_builder = client
        .request()
        .set_constraints_with_entries()
        .add_group_link_constraint(&[2], &[ref_link.clone(), name_link.clone()], None)
        .unwrap()
        .with_protocol_version(ProtocolVersion::V3_0);
    constraints_builder.validate().unwrap();
    let constraints_item = constraints_builder.build().unwrap();
    let constraints_payload = constraints_item.request.payload().unwrap();
    let constraints = constraints_payload
        .view()
        .children()
        .iter()
        .find(|item| item.tag().raw() == 0x0042_0168)
        .and_then(kmipkit_ttlv::Item::as_structure)
        .unwrap();
    let constraint = constraints.children()[0].as_structure().unwrap();
    let object_groups = constraint
        .children()
        .iter()
        .find(|item| item.tag().raw() == 0x0042_0166)
        .and_then(kmipkit_ttlv::Item::as_structure)
        .unwrap();
    assert_eq!(object_groups.children().len(), 2);
    assert_eq!(object_groups.children()[0].tag().raw(), 0x0042_01B3);
    assert!(object_groups.children()[0].with_value(|v| matches!(
        v,
        kmipkit_ttlv::ValueView::Reference(value) if value == "group-uid-ref"
    )));
    assert_eq!(object_groups.children()[1].tag().raw(), 0x0042_01B3);
    assert!(object_groups.children()[1].with_value(|v| matches!(
        v,
        kmipkit_ttlv::ValueView::NameReference(value) if value == "group-display-name"
    )));

    let delegated_builder = client
        .request()
        .delegated_login_with_rights()
        .add_group_link_right(
            &[0x0A],
            &[UniqueIdentifier::Reference("obj-ref".into())],
            &[ref_link, name_link],
            Some(crate::fluent::RightUsageLimits {
                total: 5,
                count: 3,
                unit: 1,
            }),
        )
        .unwrap()
        .with_protocol_version(ProtocolVersion::V3_0);
    delegated_builder.validate().unwrap();
    let delegated_item = delegated_builder.build().unwrap();
    let delegated_payload = delegated_item.request.payload().unwrap();
    let rights = delegated_payload
        .view()
        .children()
        .iter()
        .find(|item| item.tag().raw() == 0x0042_014D)
        .and_then(kmipkit_ttlv::Item::as_structure)
        .unwrap();
    let right = rights.children()[0].as_structure().unwrap();
    let object_groups = right
        .children()
        .iter()
        .find(|item| item.tag().raw() == 0x0042_0166)
        .and_then(kmipkit_ttlv::Item::as_structure)
        .unwrap();
    assert_eq!(object_groups.children().len(), 2);
    assert!(object_groups.children()[0].with_value(|v| matches!(
        v,
        kmipkit_ttlv::ValueView::Reference(value) if value == "group-uid-ref"
    )));
    assert!(object_groups.children()[1].with_value(|v| matches!(
        v,
        kmipkit_ttlv::ValueView::NameReference(value) if value == "group-display-name"
    )));
}

#[test]
fn encrypt_gcm_multipart_preserves_tag_context_and_explicit_iv_with_random_iv_allows_omitted_response_iv()
 {
    struct QueueTransport(std::collections::VecDeque<Vec<u8>>);
    impl kmipkit_transport::Transport for QueueTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            let bytes = self.0.pop_front().expect("queued response");
            Ok(kmipkit_transport::TransportResponse::new(bytes))
        }
    }

    let limits = CodecLimits::defaults();
    let corr = b"gcm-multipart-corr";
    for version in VERSIONS {
        // (b) Random IV = true combined with explicit IV/Counter/Nonce accepts omitted IV in response
        {
            let params = test_structure([
                test_item(0x0042_0011, Value::enumeration(9)),
                test_item(0x0042_00C5, Value::boolean(true)),
                test_item(0x0042_00CD, Value::integer(96)),
                test_item(0x0042_00CE, Value::integer(16)),
            ]);
            let req = EncryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(vec![1, 2, 3]))),
            )
            .with_cryptographic_parameters(params)
            .with_iv_counter_nonce(SecretBytes::new(vec![0x55; 12]));

            let resp_without_iv = test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![9; 3])),
                test_item(0x0042_00FF, Value::byte_string(vec![0x77; 16])),
            ]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x1F,
                0,
                None,
                None,
                Some(resp_without_iv),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(req)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                "{version:?}: explicit IV + Random IV = true must accept omitted response IV"
            );
        }

        // (a) Multipart Encrypt GCM: Init (Tag Length = 16) -> Final (only Correlation Value + Final Indicator = true)
        for (final_tag, expect_ok) in [
            (None, false),
            (Some(vec![0xAA; 1]), false),
            (Some(vec![0xBB; 16]), true),
        ] {
            let init_params = test_structure([
                test_item(0x0042_0011, Value::enumeration(9)),
                test_item(0x0042_00C5, Value::boolean(true)),
                test_item(0x0042_00CE, Value::integer(16)),
            ]);
            let init_req = EncryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(vec![1, 2]))),
            )
            .with_cryptographic_parameters(init_params)
            .with_init_indicator(true);

            let init_resp = response(
                version,
                0x1F,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(UID, encoded_identifier(version)),
                    test_item(0x0042_00C2, Value::byte_string(vec![1, 2])),
                    test_item(0x0042_003D, Value::byte_string(vec![0x11; 12])),
                    test_item(0x0042_00D6, Value::byte_string(corr.to_vec())),
                ])),
            );

            let mut final_fields = vec![
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_00C2, Value::byte_string(vec![3, 4])),
            ];
            if let Some(tag) = final_tag {
                final_fields.push(test_item(0x0042_00FF, Value::byte_string(tag)));
            }
            let final_resp = response(
                version,
                0x1F,
                0,
                None,
                None,
                Some(test_structure(final_fields)),
            );

            let mut client = Client::for_test_with_configuration(
                QueueTransport([init_resp, final_resp].into()),
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            // Init succeeds WITHOUT Authenticated Encryption Tag
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(init_req))),
                    &limits,
                )
                .expect("multipart Init without Tag must succeed");

            // Final carries Unique Identifier + Correlation Value + Final Indicator = true (no CryptographicParameters)
            let final_req = EncryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(vec![3, 4]))),
            )
            .with_correlation_value(SecretBytes::new(corr.to_vec()))
            .with_final_indicator(true);
            let final_res = client.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(final_req))),
                &limits,
            );
            if final_res.is_ok() != expect_ok {
                panic!(
                    "{version:?}: multipart Final GCM tag validation mismatch (expect_ok={expect_ok}): {:?}",
                    final_res.err()
                );
            }
        }
    }
}

#[test]
fn kmip30_terminal_poll_propagates_ephemeral_context_for_get() {
    struct QueueTransport(std::collections::VecDeque<Vec<u8>>);
    impl kmipkit_transport::Transport for QueueTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            let bytes = self.0.pop_front().expect("queued response");
            Ok(kmipkit_transport::TransportResponse::new(bytes))
        }
    }

    let version = ProtocolVersion::V3_0;
    let limits = CodecLimits::defaults();
    let corr = b"ephemeral-get-poll-corr";
    let pending_get = response(version, 0x0A, 2, None, Some(corr), None);

    for returned_op in [0x1A_u32, 0x0A_u32] {
        // (1) EphemeralMode::Empty -> terminal Poll with empty payload succeeds (both Operation=Poll and Operation=Get)
        for use_execute_poll in [false, true] {
            let terminal_empty =
                response(version, returned_op, 0, None, None, Some(Structure::new()));
            let mut client = Client::for_test_with_configuration(
                QueueTransport([pending_get.clone(), terminal_empty].into()),
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            let get_item = ClientBatchItem::new(ClientRequest::get(
                GetRequest::new().with_unique_identifier(identifier(version)),
            ))
            .with_ephemeral(EphemeralMode::Empty);
            client
                .execute(
                    ClientBatch::new(get_item).with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            let poll_res = if use_execute_poll {
                client
                    .execute_poll(PollRequest::new(corr), &limits)
                    .map(|_| ())
            } else {
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(corr))),
                        &limits,
                    )
                    .map(|_| ())
            };
            assert!(
                poll_res.is_ok(),
                "op={returned_op:#x} exec_poll={use_execute_poll}: Ephemeral::Empty Poll Get must succeed"
            );
        }

        // (2) EphemeralMode::UniqueIdentifier -> 1 identifier accepted, 0 or 2 rejected
        for uid_count in [0_usize, 1, 2] {
            let payload =
                test_structure((0..uid_count).map(|_| test_item(UID, encoded_identifier(version))));
            let terminal_uid = response(version, returned_op, 0, None, None, Some(payload));
            let mut client = Client::for_test_with_configuration(
                QueueTransport([pending_get.clone(), terminal_uid].into()),
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            let get_item = ClientBatchItem::new(ClientRequest::get(
                GetRequest::new().with_unique_identifier(identifier(version)),
            ))
            .with_ephemeral(EphemeralMode::UniqueIdentifier);
            client
                .execute(
                    ClientBatch::new(get_item).with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            let poll_res = client.execute(
                ClientBatch::new(ClientBatchItem::poll(PollRequest::new(corr))),
                &limits,
            );
            if uid_count == 1 {
                let batch_resp = poll_res.expect("1 UID must succeed");
                assert_eq!(
                    batch_resp.get(0).unwrap().ephemeral_unique_identifiers(),
                    &[UniqueIdentifier::Identifier(OBJECT_ID.into())]
                );
            } else {
                assert!(
                    poll_res.is_err(),
                    "terminal Poll with invalid UID cardinality must fail"
                );
            }
        }

        // (3) Non-ephemeral Get without Managed Object must still be rejected on terminal Poll
        let terminal_missing_obj = response(
            version,
            returned_op,
            0,
            None,
            None,
            Some(test_structure([test_item(
                UID,
                encoded_identifier(version),
            )])),
        );
        let mut client = Client::for_test_with_configuration(
            QueueTransport([pending_get.clone(), terminal_missing_obj].into()),
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        let get_item = ClientBatchItem::new(ClientRequest::get(
            GetRequest::new().with_unique_identifier(identifier(version)),
        ));
        client
            .execute(
                ClientBatch::new(get_item).with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            client
                .execute_poll(PollRequest::new(corr), &limits)
                .is_err(),
            "op={returned_op:#x}: non-ephemeral Get without ManagedObject must fail"
        );
    }
}

#[test]
fn encrypt_multipart_init_requires_correlation_value_sync_and_poll() {
    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr = b"enc-init-async-corr";
    let gcm_params = || {
        test_structure([
            test_item(0x0042_0011, Value::enumeration(9)),
            test_item(0x0042_00C5, Value::boolean(true)),
            test_item(0x0042_00CD, Value::integer(96)),
            test_item(0x0042_00CE, Value::integer(16)),
        ])
    };
    let make_init = |version| {
        EncryptRequest::new(
            Some(identifier(version)),
            Some(OperationData::ByteString(SecretBytes::new(
                b"part1".to_vec(),
            ))),
        )
        .with_cryptographic_parameters(gcm_params())
        .with_init_indicator(true)
    };

    for version in VERSIONS {
        // 1. Synchronous Init Success missing Correlation Value -> rejected
        let payload_no_cv = || {
            test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_003D, Value::byte_string(vec![0x11; 12])),
                test_item(0x0042_00C2, Value::byte_string(b"ct1".to_vec())),
            ])
        };
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x1F,
            0,
            None,
            None,
            Some(payload_no_cv()),
        )));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(make_init(
                        version
                    ))))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_err(),
            "{version:?}: sync Encrypt Init Success without Correlation Value must fail"
        );

        // 2. Synchronous Init Success empty Correlation Value -> rejected
        let payload_empty_cv = test_structure([
            test_item(UID, encoded_identifier(version)),
            test_item(0x0042_003D, Value::byte_string(vec![0x11; 12])),
            test_item(0x0042_00C2, Value::byte_string(b"ct1".to_vec())),
            test_item(0x0042_00D6, Value::byte_string(Vec::new())),
        ]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x1F,
            0,
            None,
            None,
            Some(payload_empty_cv),
        )));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(make_init(
                        version
                    ))))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_err(),
            "{version:?}: sync Encrypt Init Success with empty Correlation Value must fail"
        );

        // 3. Pending Init -> batch Poll and individual execute_poll missing Correlation Value -> rejected
        for returned_op in [0x1F_u32, 0x1A_u32] {
            let pending_resp = response(version, 0x1F, 2, None, Some(async_corr), None);
            let terminal_no_cv =
                response(version, returned_op, 0, None, None, Some(payload_no_cv()));

            // Batch Poll path
            let transport = MultiExchangeTransport {
                responses: [pending_resp.clone(), terminal_no_cv.clone()].into(),
            };
            let mut client = Client::for_test_with_configuration(
                transport,
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(make_init(
                        version,
                    ))))
                    .with_asynchronous_indicator(1),
                    &limits,
                )
                .expect("Pending Encrypt Init succeeds");
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr))),
                        &limits,
                    )
                    .is_err(),
                "{version:?} op={returned_op:#x}: batch Poll for Encrypt Init without Correlation Value must fail"
            );

            // Individual execute_poll path
            let transport = MultiExchangeTransport {
                responses: [pending_resp, terminal_no_cv].into(),
            };
            let mut client = Client::for_test_with_configuration(
                transport,
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(make_init(
                        version,
                    ))))
                    .with_asynchronous_indicator(1),
                    &limits,
                )
                .expect("Pending Encrypt Init succeeds");
            assert!(
                client
                    .execute_poll(PollRequest::new(async_corr), &limits)
                    .is_err(),
                "{version:?} op={returned_op:#x}: execute_poll for Encrypt Init without Correlation Value must fail"
            );
        }
    }
}

#[test]
fn encrypt_gcm_multipart_init_pending_poll_in_batch_enforces_tag_on_final() {
    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr = b"enc-gcm-async";
    let enc_corr = b"enc-gcm-stream";

    for version in VERSIONS {
        for returned_op in [0x1F_u32, 0x1A_u32] {
            let make_init = || {
                EncryptRequest::new(
                    Some(identifier(version)),
                    Some(OperationData::ByteString(SecretBytes::new(
                        b"chunk1".to_vec(),
                    ))),
                )
                .with_cryptographic_parameters(test_structure([
                    test_item(0x0042_0011, Value::enumeration(9)),
                    test_item(0x0042_00C5, Value::boolean(true)),
                    test_item(0x0042_00CD, Value::integer(96)),
                    test_item(0x0042_00CE, Value::integer(16)),
                ]))
                .with_init_indicator(true)
            };
            let make_final = || {
                EncryptRequest::new(
                    Some(identifier(version)),
                    Some(OperationData::ByteString(SecretBytes::new(
                        b"chunk2".to_vec(),
                    ))),
                )
                .with_correlation_value(SecretBytes::new(enc_corr.to_vec()))
                .with_final_indicator(true)
            };

            let pending_init = response(version, 0x1F, 2, None, Some(async_corr), None);
            let terminal_init = response(
                version,
                returned_op,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(UID, encoded_identifier(version)),
                    test_item(0x0042_00C2, Value::byte_string(b"ct1".to_vec())),
                    test_item(0x0042_003D, Value::byte_string(vec![0x11; 12])),
                    test_item(0x0042_00D6, Value::byte_string(enc_corr.to_vec())),
                ])),
            );
            let final_missing_tag = response(
                version,
                0x1F,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(UID, encoded_identifier(version)),
                    test_item(0x0042_00C2, Value::byte_string(b"ct2".to_vec())),
                ])),
            );
            let final_wrong_tag = response(
                version,
                0x1F,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(UID, encoded_identifier(version)),
                    test_item(0x0042_00C2, Value::byte_string(b"ct2".to_vec())),
                    test_item(0x0042_00FF, Value::byte_string(vec![0xAA; 12])),
                ])),
            );
            let final_valid_tag = response(
                version,
                0x1F,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(UID, encoded_identifier(version)),
                    test_item(0x0042_00C2, Value::byte_string(b"ct2".to_vec())),
                    test_item(0x0042_00FF, Value::byte_string(vec![0xBB; 16])),
                ])),
            );

            let transport = MultiExchangeTransport {
                responses: [
                    pending_init,
                    terminal_init,
                    final_missing_tag,
                    final_wrong_tag,
                    final_valid_tag,
                ]
                .into(),
            };
            let mut client = Client::for_test_with_configuration(
                transport,
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );

            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(make_init())))
                        .with_asynchronous_indicator(1),
                    &limits,
                )
                .expect("Pending Encrypt Init accepted");

            // Resolve Init via batch Poll
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr))),
                    &limits,
                )
                .expect("batch Poll resolves multipart GCM Encrypt Init");

            // Encrypt Final missing tag -> rejected
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(
                            ClientRequest::encrypt(make_final())
                        )),
                        &limits,
                    )
                    .is_err(),
                "{version:?} op={returned_op:#x}: Encrypt Final without tag after Poll must fail"
            );

            // Encrypt Final wrong tag length -> rejected
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(
                            ClientRequest::encrypt(make_final())
                        )),
                        &limits,
                    )
                    .is_err(),
                "{version:?} op={returned_op:#x}: Encrypt Final with wrong tag length after Poll must fail"
            );

            // Encrypt Final valid 16-byte tag -> succeeds
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(
                            ClientRequest::encrypt(make_final())
                        )),
                        &limits,
                    )
                    .is_ok(),
                "{version:?} op={returned_op:#x}: Encrypt Final with exact 16-byte tag after Poll must succeed"
            );
        }
    }
}

#[test]
fn kmip30_poll_supports_all_ephemeral_modes_including_hash_data() {
    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let version = ProtocolVersion::V3_0;
    let limits = CodecLimits::defaults();
    let hash_corr = b"kmip30-hash-ephem";
    let get_corr = b"kmip30-get-ephem";

    let make_hash_item = || {
        let params = test_structure([test_item(0x0042_0038, Value::enumeration(4))]);
        let req = kmipkit_protocol::HashRequest::new(params)
            .with_data(OperationData::ByteString(SecretBytes::new(b"abc".to_vec())));
        ClientBatchItem::new(ClientRequest::hash(req)).with_ephemeral(EphemeralMode::Data)
    };
    let make_get_item = |mode| {
        ClientBatchItem::new(ClientRequest::get(
            GetRequest::new().with_unique_identifier(identifier(version)),
        ))
        .with_ephemeral(mode)
    };

    // 1. Async Hash with Ephemeral = Data -> Poll with both Operation = Hash (0x27) and Poll (0x1A)
    for returned_op in [0x27_u32, 0x1A_u32] {
        let pending_hash = response(version, 0x27, 2, None, Some(hash_corr), None);
        let valid_terminal = response(version, returned_op, 0, None, None, Some(Structure::new()));
        let invalid_terminal_with_data = response(
            version,
            returned_op,
            0,
            None,
            None,
            Some(test_structure([test_item(
                0x0042_00C2,
                Value::byte_string(vec![0xDE, 0xAD]),
            )])),
        );

        // Batch Poll accepts empty Data-omitted Hash payload
        let transport = MultiExchangeTransport {
            responses: [pending_hash.clone(), valid_terminal.clone()].into(),
        };
        let mut client = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        client
            .execute(
                ClientBatch::new(make_hash_item()).with_asynchronous_indicator(1),
                &limits,
            )
            .expect("Pending Hash with Ephemeral=Data accepted");
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(hash_corr))),
                    &limits,
                )
                .is_ok(),
            "op={returned_op:#x}: batch Poll for Hash(Ephemeral=Data) must accept omitted Data"
        );

        // Dedicated execute_poll also accepts omitted Data
        let transport = MultiExchangeTransport {
            responses: [pending_hash.clone(), valid_terminal].into(),
        };
        let mut client = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        client
            .execute(
                ClientBatch::new(make_hash_item()).with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            client
                .execute_poll(PollRequest::new(hash_corr), &limits)
                .is_ok(),
            "op={returned_op:#x}: execute_poll for Hash(Ephemeral=Data) must accept omitted Data"
        );

        // Unexpected Data tag under Ephemeral = Data is rejected
        let transport = MultiExchangeTransport {
            responses: [pending_hash, invalid_terminal_with_data].into(),
        };
        let mut client = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        client
            .execute(
                ClientBatch::new(make_hash_item()).with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(hash_corr))),
                    &limits,
                )
                .is_err(),
            "op={returned_op:#x}: Poll for Hash(Ephemeral=Data) must reject present Data"
        );
    }

    // 2. Async Get with Ephemeral = Empty and UniqueIdentifier via Poll (both 0x0A and 0x1A)
    for returned_op in [0x0A_u32, 0x1A_u32] {
        let pending_get = response(version, 0x0A, 2, None, Some(get_corr), None);
        let empty_payload =
            || response(version, returned_op, 0, None, None, Some(Structure::new()));
        let uid_payload = || {
            response(
                version,
                returned_op,
                0,
                None,
                None,
                Some(test_structure([test_item(
                    UID,
                    encoded_identifier(version),
                )])),
            )
        };

        // Ephemeral = Empty accepts empty payload, rejects UID payload
        let transport = MultiExchangeTransport {
            responses: [pending_get.clone(), empty_payload()].into(),
        };
        let mut client = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        client
            .execute(
                ClientBatch::new(make_get_item(EphemeralMode::Empty))
                    .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(get_corr))),
                    &limits,
                )
                .is_ok(),
            "op={returned_op:#x}: Poll Get(Ephemeral=Empty) succeeds with empty payload"
        );

        let transport = MultiExchangeTransport {
            responses: [pending_get.clone(), uid_payload()].into(),
        };
        let mut client = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        client
            .execute(
                ClientBatch::new(make_get_item(EphemeralMode::Empty))
                    .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            client
                .execute_poll(PollRequest::new(get_corr), &limits)
                .is_err(),
            "op={returned_op:#x}: Poll Get(Ephemeral=Empty) rejects non-empty payload"
        );

        // Ephemeral = UniqueIdentifier accepts single UID and populates accessors; rejects empty
        let transport = MultiExchangeTransport {
            responses: [pending_get.clone(), uid_payload()].into(),
        };
        let mut client = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        client
            .execute(
                ClientBatch::new(make_get_item(EphemeralMode::UniqueIdentifier))
                    .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        let batch = client
            .execute(
                ClientBatch::new(ClientBatchItem::poll(PollRequest::new(get_corr))),
                &limits,
            )
            .expect("Poll Get(Ephemeral=UniqueIdentifier) succeeds");
        assert!(matches!(
            batch.get(0).unwrap().ephemeral_unique_identifiers(),
            [UniqueIdentifier::Identifier(value)] if value == OBJECT_ID
        ));

        let transport = MultiExchangeTransport {
            responses: [pending_get, empty_payload()].into(),
        };
        let mut client = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        client
            .execute(
                ClientBatch::new(make_get_item(EphemeralMode::UniqueIdentifier))
                    .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            client
                .execute_poll(PollRequest::new(get_corr), &limits)
                .is_err(),
            "op={returned_op:#x}: Poll Get(Ephemeral=UniqueIdentifier) rejects empty payload"
        );
    }
}

fn client_for_version(
    script: ExchangeScript,
    version: ProtocolVersion,
) -> (Client, impl Fn() -> Vec<u8>) {
    let (mut client, _, captured) = client_for(script);
    client.configuration = client.configuration.with_protocol_version(version);
    (client, move || {
        captured
            .borrow()
            .as_ref()
            .expect("captured request wire")
            .to_vec()
    })
}

#[test]
fn fluent_poll_original_operation_validates_external_correlation() {
    let limits = CodecLimits::defaults();
    let ext_corr = b"external-revoke-corr";

    let build_poll_response = |version: ProtocolVersion, with_uid: bool| -> Vec<u8> {
        let mut payload = Structure::new();
        if with_uid {
            payload
                .try_push(test_item(UID, encoded_identifier(version)))
                .unwrap();
        }
        response(version, 0x1A, 0, None, None, Some(payload))
    };

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // Missing UniqueIdentifier for Activate (0x12) must be rejected when original_operation(0x12) is set
        let (mut bad_client, _) =
            client_for_version(fixture(build_poll_response(version, false)), version);
        assert!(
            bad_client
                .request()
                .poll(SecretBytes::new(ext_corr.to_vec()))
                .original_operation(0x12)
                .execute(&limits)
                .is_err(),
            "version={version:?}: fluent Poll.original_operation(Activate) rejects missing UID"
        );

        // Valid Activate payload is accepted and builds the expected original_operation
        let (mut ok_client, _) =
            client_for_version(fixture(build_poll_response(version, true)), version);
        let built = ok_client
            .request()
            .poll(SecretBytes::new(ext_corr.to_vec()))
            .original_operation(0x12)
            .build()
            .unwrap();
        assert_eq!(built.request.operation(), 0x1A);

        let item = ok_client
            .request()
            .poll(SecretBytes::new(ext_corr.to_vec()))
            .original_operation(0x12)
            .execute(&limits)
            .expect("fluent Poll.original_operation(Activate) accepts valid terminal payload");
        assert!(matches!(
            item.outcome(),
            crate::execute::ClientBatchOutcome::Poll(result) if result.status().raw() == 0
        ));
    }
}

#[test]
fn kmip30_set_constraints_rejects_legacy_object_group_by_default() {
    fn has_tag(structure: &kmipkit_ttlv::StructureView<'_>, tag: u32) -> bool {
        structure.children().iter().any(|item| {
            item.tag().raw() == tag
                || item
                    .as_structure()
                    .is_some_and(|inner| has_tag(&inner, tag))
        })
    }

    let limits = CodecLimits::defaults();
    let ok_response = fixture(response(
        ProtocolVersion::V3_0,
        0x37,
        0,
        None,
        None,
        Some(Structure::new()),
    ));
    let (mut client, seen_constraints) =
        client_for_version(ok_response.clone(), ProtocolVersion::V3_0);

    assert!(
        client
            .request()
            .set_constraints_with_entries()
            .add_constraint(&[2], &["legacy-group"], None)
            .unwrap()
            .validate()
            .is_err()
    );
    assert!(
        client
            .request()
            .set_constraints_with_entries()
            .add_constraint(&[2], &["legacy-group"], None)
            .unwrap()
            .build()
            .is_err()
    );
    assert!(
        client
            .request()
            .set_constraints_with_entries()
            .add_constraint(&[2], &["legacy-group"], None)
            .unwrap()
            .to_batch()
            .is_err()
    );
    assert!(
        client
            .request()
            .set_constraints_with_entries()
            .add_constraint(&[2], &["legacy-group"], None)
            .unwrap()
            .execute(&limits)
            .is_err()
    );

    client
        .request()
        .set_constraints_with_entries()
        .add_constraint(&[2], &["legacy-group"], None)
        .unwrap()
        .allow_legacy_object_groups(true)
        .execute(&limits)
        .expect("explicit compat mode allows legacy Object Group in Set Constraints");
    let wire = seen_constraints();
    let msg = crate::execute::decode_with_limits(&wire, &limits).unwrap();
    assert!(has_tag(&msg.as_structure().unwrap(), 0x0042_0056));

    let (mut link_client, seen_links) = client_for_version(ok_response, ProtocolVersion::V3_0);
    link_client
        .request()
        .set_constraints_with_entries()
        .add_group_link_constraint(
            &[2],
            &[
                UniqueIdentifier::Reference("ref-group".to_owned()),
                UniqueIdentifier::NameReference("name-group".to_owned()),
            ],
            None,
        )
        .unwrap()
        .execute(&limits)
        .expect("Group Link succeeds by default in KMIP 3.0");
    let link_wire = crate::execute::decode_with_limits(&seen_links(), &limits).unwrap();
    assert!(!has_tag(&link_wire.as_structure().unwrap(), 0x0042_0056));
    assert!(has_tag(&link_wire.as_structure().unwrap(), 0x0042_01B3));
}

#[test]
fn kmip30_delegated_login_and_set_defaults_enforce_group_link_unless_compat() {
    let limits = CodecLimits::defaults();
    let ok_response = |op| {
        let payload = if op == 0x2F {
            test_structure([test_item(
                0x0042_0149,
                Value::structure(test_structure([
                    test_item(0x0042_014A, Value::enumeration(1)),
                    test_item(0x0042_014B, Value::byte_string(vec![1, 2, 3, 4])),
                ])),
            )])
        } else {
            Structure::new()
        };
        fixture(response(
            ProtocolVersion::V3_0,
            op,
            0,
            None,
            None,
            Some(payload),
        ))
    };

    let (mut login_client, _) = client_for_version(ok_response(0x2F), ProtocolVersion::V3_0);
    assert!(
        login_client
            .request()
            .delegated_login_with_rights()
            .add_right(&[0x0A], &[], &["legacy-group"], None)
            .unwrap()
            .build()
            .is_err()
    );
    login_client
        .request()
        .delegated_login_with_rights()
        .add_right(&[0x0A], &[], &["legacy-group"], None)
        .unwrap()
        .allow_legacy_object_groups(true)
        .execute(&limits)
        .expect("Delegated Login allows legacy Object Group under explicit compat");
    let (mut login_link_client, _) = client_for_version(ok_response(0x2F), ProtocolVersion::V3_0);
    login_link_client
        .request()
        .delegated_login_with_rights()
        .add_group_link_right(
            &[0x0A],
            &[],
            &[UniqueIdentifier::Reference("ref-group".to_owned())],
            None,
        )
        .unwrap()
        .execute(&limits)
        .expect("Delegated Login accepts Group Link by default in KMIP 3.0");

    let wrap_defaults = |child| {
        test_structure([test_item(
            0x0042_0153,
            Value::structure(test_structure([
                test_item(0x0042_0057, Value::enumeration(2)),
                test_item(0x0042_0125, Value::structure(Structure::new())),
                test_item(0x0042_0166, Value::structure(test_structure([child]))),
            ])),
        )])
    };
    let legacy_defaults = wrap_defaults(test_item(
        0x0042_0056,
        Value::text_string("legacy-group".to_owned()),
    ));
    let link_defaults = wrap_defaults(test_item(
        0x0042_01B3,
        Value::name_reference("name-group".to_owned()),
    ));
    let (mut defaults_client, _) = client_for_version(ok_response(0x36), ProtocolVersion::V3_0);
    assert!(
        defaults_client
            .request()
            .set_defaults()
            .defaults_information(legacy_defaults.view().try_clone().unwrap())
            .build()
            .is_err()
    );
    defaults_client
        .request()
        .set_defaults()
        .defaults_information(legacy_defaults)
        .allow_legacy_object_groups(true)
        .execute(&limits)
        .expect("Set Defaults allows legacy Object Group under explicit compat");
    let (mut defaults_link_client, _) =
        client_for_version(ok_response(0x36), ProtocolVersion::V3_0);
    defaults_link_client
        .request()
        .set_defaults()
        .defaults_information(link_defaults)
        .execute(&limits)
        .expect("Set Defaults accepts Group Link by default in KMIP 3.0");
}

#[test]
fn encrypt_gcm_non_final_chunks_reject_authenticated_encryption_tag() {
    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let gcm_params = || {
        test_structure([
            test_item(0x0042_0011, Value::enumeration(9)),
            test_item(0x0042_00C5, Value::boolean(true)),
            test_item(0x0042_00CE, Value::integer(16)),
        ])
    };
    let corr = b"gcm-nonfinal-corr";
    let async_corr = b"gcm-nonfinal-async";

    for version in VERSIONS {
        let non_final_with_tag = || {
            test_structure([
                test_item(0x0042_0094, encoded_identifier(version)),
                test_item(0x0042_003D, Value::byte_string(vec![0xAA; 12])),
                test_item(0x0042_00D6, Value::byte_string(corr.to_vec())),
                test_item(0x0042_00FF, Value::byte_string(vec![0xBB; 16])),
            ])
        };

        // 1. Sync Init with Authenticated Encryption Tag -> rejected
        let init_req = EncryptRequest::new(
            Some(identifier(version)),
            Some(OperationData::ByteString(SecretBytes::new(
                b"part1".to_vec(),
            ))),
        )
        .with_cryptographic_parameters(gcm_params())
        .with_init_indicator(true);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x1F,
            0,
            None,
            None,
            Some(non_final_with_tag()),
        )));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(init_req)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err(),
            "{version:?}: GCM Init response must reject Authenticated Encryption Tag"
        );

        // 2. Sync Update (Correlation Value, Final = false) with Authenticated Encryption Tag -> rejected
        let update_req = EncryptRequest::new(
            Some(identifier(version)),
            Some(OperationData::ByteString(SecretBytes::new(
                b"part2".to_vec(),
            ))),
        )
        .with_cryptographic_parameters(gcm_params())
        .with_correlation_value(SecretBytes::new(corr.to_vec()))
        .with_final_indicator(false);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x1F,
            0,
            None,
            None,
            Some(non_final_with_tag()),
        )));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(update_req)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err(),
            "{version:?}: GCM Update response must reject Authenticated Encryption Tag"
        );

        // 3. Pending Init completed via Poll with Authenticated Encryption Tag -> rejected
        let pending_init = response(version, 0x1F, 2, None, Some(async_corr), None);
        let terminal_with_tag = response(version, 0x1A, 0, None, None, Some(non_final_with_tag()));
        let transport = MultiExchangeTransport {
            responses: std::collections::VecDeque::from([pending_init, terminal_with_tag]),
        };
        let mut poll_client = Client::for_test(transport);
        let init_req = EncryptRequest::new(
            Some(identifier(version)),
            Some(OperationData::ByteString(SecretBytes::new(
                b"part1".to_vec(),
            ))),
        )
        .with_cryptographic_parameters(gcm_params())
        .with_init_indicator(true);
        poll_client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(init_req)))
                    .with_protocol_version(version)
                    .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        let poll_req = PollRequest::new(async_corr);
        assert!(
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(poll_req))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err(),
            "{version:?}: Poll resolving GCM Init with Authenticated Encryption Tag must fail"
        );
    }
}

#[test]
fn multipart_crypto_init_requires_correlation_value_across_all_operations() {
    use kmipkit_protocol::{
        DecryptRequest, HashRequest, MacRequest, MacVerifyRequest, SignRequest,
        SignatureVerifyRequest,
    };

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr = b"crypto-init-async";
    let corr = b"crypto-init-corr";

    for version in VERSIONS {
        let make_cases = || -> [(u32, ClientRequest, Structure); 6] {
            [
                (
                    0x20,
                    ClientRequest::decrypt(
                        DecryptRequest::new(
                            Some(identifier(version)),
                            Some(OperationData::ByteString(SecretBytes::new(b"c1".to_vec()))),
                        )
                        .with_init_indicator(true),
                    ),
                    test_structure([test_item(0x0042_0094, encoded_identifier(version))]),
                ),
                (
                    0x27,
                    ClientRequest::hash(
                        HashRequest::new(test_structure([test_item(
                            0x0042_0038,
                            Value::enumeration(4),
                        )]))
                        .with_data(OperationData::ByteString(SecretBytes::new(b"h1".to_vec())))
                        .with_init_indicator(true),
                    ),
                    test_structure([]),
                ),
                (
                    0x21,
                    ClientRequest::sign(
                        SignRequest::new()
                            .with_unique_identifier(identifier(version))
                            .with_data(OperationData::ByteString(SecretBytes::new(b"s1".to_vec())))
                            .with_init_indicator(true),
                    ),
                    test_structure([test_item(0x0042_0094, encoded_identifier(version))]),
                ),
                (
                    0x22,
                    ClientRequest::signature_verify(
                        SignatureVerifyRequest::new()
                            .with_unique_identifier(identifier(version))
                            .with_data(OperationData::ByteString(SecretBytes::new(b"v1".to_vec())))
                            .with_init_indicator(true),
                    ),
                    test_structure([test_item(0x0042_0094, encoded_identifier(version))]),
                ),
                (
                    0x23,
                    ClientRequest::mac(
                        MacRequest::new()
                            .with_unique_identifier(identifier(version))
                            .with_data(OperationData::ByteString(SecretBytes::new(b"m1".to_vec())))
                            .with_init_indicator(true),
                    ),
                    test_structure([test_item(0x0042_0094, encoded_identifier(version))]),
                ),
                (
                    0x24,
                    ClientRequest::mac_verify(
                        MacVerifyRequest::new()
                            .with_unique_identifier(identifier(version))
                            .with_data(OperationData::ByteString(SecretBytes::new(b"mv1".to_vec())))
                            .with_init_indicator(true),
                    ),
                    test_structure([test_item(0x0042_0094, encoded_identifier(version))]),
                ),
            ]
        };

        // 1. Sync Init without Correlation Value -> rejected; with Correlation Value -> accepted
        for (op, req, payload_no_cv) in make_cases() {
            let (mut client, _, _) = client_for(fixture(response(
                version,
                op,
                0,
                None,
                None,
                Some(payload_no_cv),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                        &limits,
                    )
                    .is_err(),
                "{version:?} op {op:#x}: sync multipart Init without Correlation Value must fail"
            );
        }

        for (op, req, mut payload_with_cv) in make_cases() {
            payload_with_cv
                .try_push(test_item(0x0042_00D6, Value::byte_string(corr.to_vec())))
                .unwrap();
            let (mut client, _, _) = client_for(fixture(response(
                version,
                op,
                0,
                None,
                None,
                Some(payload_with_cv),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                "{version:?} op {op:#x}: sync multipart Init with Correlation Value must pass"
            );
        }

        // 2. Pending Init completed via Poll (batch & dedicated) without Correlation Value -> rejected
        for returned_op in [0x1A_u32, 0x20, 0x27, 0x21, 0x22, 0x23, 0x24] {
            let _ = returned_op;
        }
        for case_idx in 0..6 {
            for returned_op_kind in [false, true] {
                let (op, req, payload_no_cv) = make_cases().into_iter().nth(case_idx).unwrap();
                let returned_op = if returned_op_kind { op } else { 0x1A_u32 };
                let pending = response(version, op, 2, None, Some(async_corr), None);
                let terminal = response(version, returned_op, 0, None, None, Some(payload_no_cv));
                let transport = MultiExchangeTransport {
                    responses: std::collections::VecDeque::from([pending, terminal]),
                };
                let mut client = Client::for_test(transport);
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(req))
                            .with_protocol_version(version)
                            .with_asynchronous_indicator(1),
                        &limits,
                    )
                    .unwrap();
                let poll = PollRequest::new(async_corr);
                assert!(
                    client
                        .execute(
                            ClientBatch::new(ClientBatchItem::poll(poll))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_err(),
                    "{version:?} op {op:#x} ({returned_op:#x}): Poll Init without Correlation Value must fail"
                );
            }
        }
    }
}

#[test]
fn query_extension_information_validates_name_and_map_fields_in_c2s_and_s2c() {
    use kmipkit_protocol::extension;
    use kmipkit_protocol::server_to_client::{
        ServerCapabilities, ServerQueryRequest, ServerQueryResponse,
    };
    use kmipkit_ttlv::ItemType;

    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        // C2S: empty Extension Information rejected in Query Extension List and Query Extension Map
        for func in [QueryFunction::EXTENSION_LIST, QueryFunction::EXTENSION_MAP] {
            let empty_ext =
                test_structure([test_item(0x0042_00A4, Value::structure(Structure::new()))]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x18,
                0,
                None,
                None,
                Some(empty_ext),
            )));
            let batch = ClientBatch::new(ClientBatchItem::query(QueryRequest::new([func])))
                .with_protocol_version(version);
            assert!(
                client.execute(batch, &limits).is_err(),
                "{version:?}: empty Extension Information must be rejected for {func:?}"
            );
        }

        // C2S: Query Extension Map rejects missing Extension Tag or Extension Type
        let name_only = test_structure([test_item(
            0x0042_00A4,
            Value::structure(test_structure([test_item(
                0x0042_00A5,
                Value::text_string("com.example:only-name".to_owned()),
            )])),
        )]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x18,
            0,
            None,
            None,
            Some(name_only),
        )));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                        QueryFunction::EXTENSION_MAP,
                    ])))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_err(),
            "{version:?}: Query Extension Map must reject missing Extension Tag / Type"
        );

        // C2S: Query Extension Map accepts complete Extension Information and empty list
        let complete = test_structure([test_item(
            0x0042_00A4,
            Value::structure(test_structure([
                test_item(
                    0x0042_00A5,
                    Value::text_string("com.example:full".to_owned()),
                ),
                test_item(0x0042_00A6, Value::integer(0x0054_0001)),
                test_item(0x0042_00A7, Value::enumeration(2)),
            ])),
        )]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x18,
            0,
            None,
            None,
            Some(complete),
        )));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                        QueryFunction::EXTENSION_MAP,
                    ])))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
        );
        let (mut empty_client, _, _) = client_for(fixture(response(
            version,
            0x18,
            0,
            None,
            None,
            Some(Structure::new()),
        )));
        assert!(
            empty_client
                .execute(
                    ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                        QueryFunction::EXTENSION_MAP,
                    ])))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
        );

        // S2C: Query Extension Map rejects missing tag/type and accepts complete metadata
        let mut incomplete_caps = ServerCapabilities::new();
        incomplete_caps.set_extension_information(vec![
            extension::extension_information("com.example:incomplete").unwrap(),
        ]);
        let map_req = ServerQueryRequest::new(vec![QueryFunction::EXTENSION_MAP]);
        assert!(ServerQueryResponse::try_respond(&map_req, &incomplete_caps).is_err());

        let full_info = extension::with_type(
            extension::with_tag(
                extension::extension_information("com.example:full").unwrap(),
                0x0054_0001,
            )
            .unwrap(),
            ItemType::TextString,
        )
        .unwrap();
        let mut full_caps = ServerCapabilities::new();
        full_caps.set_extension_information(vec![full_info]);
        assert!(
            ServerQueryResponse::try_respond(&map_req, &full_caps)
                .unwrap()
                .to_ttlv_payload_for_version(version)
                .is_ok()
        );

        // S2C Query Server Information always emits both Vendor Identification and Server Information
        let mut vendor_only_caps = ServerCapabilities::new();
        vendor_only_caps.set_vendor_identification("VendorA");
        let si_req = ServerQueryRequest::new(vec![QueryFunction::SERVER_INFORMATION]);
        let s2c_payload = ServerQueryResponse::try_respond(&si_req, &vendor_only_caps)
            .unwrap()
            .to_ttlv_payload_for_version(version)
            .unwrap();
        let s2c_view = s2c_payload.view();
        assert!(
            s2c_view
                .children()
                .iter()
                .any(|item| item.tag().raw() == 0x0042_009D)
        );
        assert!(
            s2c_view
                .children()
                .iter()
                .any(|item| item.tag().raw() == 0x0042_0088)
        );
    }
}

#[test]
fn kmip30_client_ephemeral_activate_enforces_single_unique_identifier() {
    use kmipkit_protocol::EphemeralMode;

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let version = ProtocolVersion::V3_0;
    let limits = CodecLimits::defaults();
    let async_corr = b"activate-ephemeral-corr";

    for returned_op in [0x1A_u32, 0x12_u32] {
        // 0 identifiers -> rejected; 2 identifiers -> rejected; 1 identifier -> accepted
        for (uid_count, should_pass) in [(0, false), (2, false), (1, true)] {
            let pending = response(version, 0x12, 2, None, Some(async_corr), None);
            let mut items = Vec::new();
            for i in 0..uid_count {
                let uid = if i == 0 {
                    "target-id".to_owned()
                } else {
                    format!("activated-id-{i}")
                };
                items.push(test_item(0x0042_0094, Value::identifier(uid)));
            }
            let terminal = response(
                version,
                returned_op,
                0,
                None,
                None,
                Some(test_structure(items)),
            );
            let transport = MultiExchangeTransport {
                responses: std::collections::VecDeque::from([pending, terminal]),
            };
            let mut client = Client::for_test_with_configuration(
                transport,
                crate::execute::empty_test_configuration().with_protocol_version(version),
            );
            client
                .execute(
                    ClientBatch::new(
                        ClientBatchItem::new(ClientRequest::activate(
                            kmipkit_protocol::ActivateRequest::new(Some(
                                UniqueIdentifier::Identifier("target-id".to_owned()),
                            )),
                        ))
                        .with_ephemeral(EphemeralMode::UniqueIdentifier),
                    )
                    .with_protocol_version(version)
                    .with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            let poll_res = client.execute(
                ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                    .with_protocol_version(version),
                &limits,
            );
            assert_eq!(
                poll_res.is_ok(),
                should_pass,
                "client Poll result for returned_op={returned_op:#x} did not match expectation"
            );
        }
    }
}

#[test]
fn locate_enforces_maximum_items_and_located_items_coherence() {
    use kmipkit_protocol::{AttributeSet, LocateRequest};

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr = b"locate-async-corr";

    for version in VERSIONS {
        // Request validation rejects negative Maximum Items and negative Offset Items
        assert!(
            LocateRequest::new(AttributeSet::new())
                .with_maximum_items(-1)
                .to_ttlv_payload()
                .is_err()
        );
        assert!(
            LocateRequest::new(AttributeSet::new())
                .with_offset_items(-1)
                .to_ttlv_payload()
                .is_err()
        );
        let (mut fluent_client, _, _) = client_for(fixture(Vec::new()));
        assert!(
            fluent_client
                .request()
                .locate(AttributeSet::new())
                .maximum_items(-1)
                .build()
                .is_err()
        );
        assert!(
            fluent_client
                .request()
                .locate(AttributeSet::new())
                .offset_items(-1)
                .build()
                .is_err()
        );

        let uid = || test_item(0x0042_0094, encoded_identifier(version));
        let located = |n: i32| test_item(0x0042_00D5, Value::integer(n));

        let invalid_cases = [
            // Maximum Items = 1 with 2 returned UIDs
            test_structure([located(2), uid(), uid()]),
            // Located Items = -1
            test_structure([located(-1)]),
            // Located Items = 0 with 1 returned UID
            test_structure([located(0), uid()]),
            // Duplicated Located Items
            test_structure([located(1), located(1), uid()]),
        ];
        for bad_payload in invalid_cases {
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x08,
                0,
                None,
                None,
                Some(bad_payload.view().try_clone().unwrap()),
            )));
            let req = LocateRequest::new(AttributeSet::new()).with_maximum_items(1);
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::locate(req)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err(),
                "{version:?}: invalid Locate response must be rejected synchronously"
            );

            for returned_op in [0x1A_u32, 0x08_u32] {
                let pending = response(version, 0x08, 2, None, Some(async_corr), None);
                let terminal = response(
                    version,
                    returned_op,
                    0,
                    None,
                    None,
                    Some(bad_payload.view().try_clone().unwrap()),
                );
                let transport = MultiExchangeTransport {
                    responses: std::collections::VecDeque::from([pending, terminal]),
                };
                let mut poll_client = Client::for_test(transport);
                let req = LocateRequest::new(AttributeSet::new()).with_maximum_items(1);
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::locate(req)))
                            .with_protocol_version(version)
                            .with_asynchronous_indicator(1),
                        &limits,
                    )
                    .unwrap();
                assert!(
                    poll_client
                        .execute(
                            ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_err(),
                    "{version:?} ({returned_op:#x}): invalid Locate response must be rejected via Poll"
                );
            }
        }

        // Valid cases: 0 UIDs, 1 UID, omitted Located Items, or Located Items > Maximum Items (pagination)
        let valid_cases = [
            test_structure([located(0)]),
            test_structure([located(1), uid()]),
            test_structure([uid()]),
            test_structure([located(5), uid()]),
        ];
        for ok_payload in valid_cases {
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x08,
                0,
                None,
                None,
                Some(ok_payload.view().try_clone().unwrap()),
            )));
            let req = LocateRequest::new(AttributeSet::new()).with_maximum_items(1);
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::locate(req)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok()
            );

            let pending = response(version, 0x08, 2, None, Some(async_corr), None);
            let terminal = response(version, 0x1A, 0, None, None, Some(ok_payload));
            let transport = MultiExchangeTransport {
                responses: std::collections::VecDeque::from([pending, terminal]),
            };
            let mut poll_client = Client::for_test(transport);
            let req = LocateRequest::new(AttributeSet::new()).with_maximum_items(1);
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::locate(req)))
                        .with_protocol_version(version)
                        .with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok()
            );
        }
    }
}

#[test]
fn rng_retrieve_requires_exact_data_length() {
    use kmipkit_protocol::RngRetrieveRequest;

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr = b"rng-retrieve-async";

    for version in VERSIONS {
        assert!(RngRetrieveRequest::new(-1).to_ttlv_payload().is_err());
        let (mut fluent_client, _, _) = client_for(fixture(Vec::new()));
        assert!(
            fluent_client
                .request()
                .rng_retrieve()
                .data_length(-1)
                .build()
                .is_err()
        );

        for bad_len in [2usize, 20usize] {
            let bad_payload = test_structure([test_item(
                0x0042_00C2,
                Value::byte_string(vec![0xAA; bad_len]),
            )]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x25,
                0,
                None,
                None,
                Some(bad_payload.view().try_clone().unwrap()),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_retrieve(
                            RngRetrieveRequest::new(16),
                        )))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err(),
                "{version:?}: RNG Retrieve with {bad_len} bytes for requested 16 must fail"
            );

            for returned_op in [0x1A_u32, 0x25_u32] {
                let pending = response(version, 0x25, 2, None, Some(async_corr), None);
                let terminal = response(
                    version,
                    returned_op,
                    0,
                    None,
                    None,
                    Some(bad_payload.view().try_clone().unwrap()),
                );
                let transport = MultiExchangeTransport {
                    responses: std::collections::VecDeque::from([pending, terminal]),
                };
                let mut poll_client = Client::for_test(transport);
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_retrieve(
                            RngRetrieveRequest::new(16),
                        )))
                        .with_protocol_version(version)
                        .with_asynchronous_indicator(1),
                        &limits,
                    )
                    .unwrap();
                assert!(
                    poll_client
                        .execute(
                            ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_err()
                );
            }
        }

        // Exact 16 bytes succeeds (sync & Poll)
        let ok_payload =
            test_structure([test_item(0x0042_00C2, Value::byte_string(vec![0x55; 16]))]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x25,
            0,
            None,
            None,
            Some(ok_payload.view().try_clone().unwrap()),
        )));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_retrieve(
                        RngRetrieveRequest::new(16),
                    )))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
        );
        let pending = response(version, 0x25, 2, None, Some(async_corr), None);
        let terminal = response(version, 0x1A, 0, None, None, Some(ok_payload));
        let transport = MultiExchangeTransport {
            responses: std::collections::VecDeque::from([pending, terminal]),
        };
        let mut poll_client = Client::for_test(transport);
        poll_client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_retrieve(
                    RngRetrieveRequest::new(16),
                )))
                .with_protocol_version(version)
                .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
        );
    }
}

#[test]
fn rng_seed_bounds_consumed_data_length() {
    use kmipkit_protocol::RngSeedRequest;

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr = b"rng-seed-async";
    let make_req = || RngSeedRequest::new(SecretBytes::new(vec![1, 2, 3, 4]));

    for version in VERSIONS {
        for bad_len in [-1_i32, 8_i32] {
            let bad_payload = test_structure([test_item(0x0042_00C4, Value::integer(bad_len))]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x26,
                0,
                None,
                None,
                Some(bad_payload.view().try_clone().unwrap()),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_seed(make_req())))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err(),
                "{version:?}: RNG Seed Data Length={bad_len} for 4-byte seed must fail"
            );

            for returned_op in [0x1A_u32, 0x26_u32] {
                let pending = response(version, 0x26, 2, None, Some(async_corr), None);
                let terminal = response(
                    version,
                    returned_op,
                    0,
                    None,
                    None,
                    Some(bad_payload.view().try_clone().unwrap()),
                );
                let transport = MultiExchangeTransport {
                    responses: std::collections::VecDeque::from([pending, terminal]),
                };
                let mut poll_client = Client::for_test(transport);
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_seed(make_req())))
                            .with_protocol_version(version)
                            .with_asynchronous_indicator(1),
                        &limits,
                    )
                    .unwrap();
                assert!(
                    poll_client
                        .execute(
                            ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_err()
                );
            }
        }

        for ok_len in [0_i32, 2_i32, 4_i32] {
            let ok_payload = test_structure([test_item(0x0042_00C4, Value::integer(ok_len))]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x26,
                0,
                None,
                None,
                Some(ok_payload.view().try_clone().unwrap()),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_seed(make_req())))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok()
            );

            let pending = response(version, 0x26, 2, None, Some(async_corr), None);
            let terminal = response(version, 0x1A, 0, None, None, Some(ok_payload));
            let transport = MultiExchangeTransport {
                responses: std::collections::VecDeque::from([pending, terminal]),
            };
            let mut poll_client = Client::for_test(transport);
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::rng_seed(make_req())))
                        .with_protocol_version(version)
                        .with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok()
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn query_extension_information_enforces_tag_type_cardinality_and_ttlv_types() {
    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr = b"query-ext-async";
    let ext_name = || {
        test_item(
            0x0042_00A5,
            Value::text_string("com.example:ext".to_owned()),
        )
    };
    let ext_tag = |tag: i32| test_item(0x0042_00A6, Value::integer(tag));
    let ext_type = |ty: u32| test_item(0x0042_00A7, Value::enumeration(ty));
    let wrap_ext = |fields: Vec<kmipkit_ttlv::Item>| {
        test_structure([test_item(
            0x0042_00A4,
            Value::structure(test_structure(fields)),
        )])
    };

    for version in VERSIONS {
        // (#5) Extension Tag out of 0x540000..=0x54FFFF rejected
        for bad_tag in [0x42_0000_i32, 0x42_0001_i32, 0x53_FFFF_i32, -1_i32] {
            let payload = wrap_ext(vec![ext_name(), ext_tag(bad_tag), ext_type(7)]);
            for func in [QueryFunction::EXTENSION_MAP, QueryFunction::EXTENSION_LIST] {
                let (mut client, _, _) = client_for(fixture(response(
                    version,
                    0x18,
                    0,
                    None,
                    None,
                    Some(payload.view().try_clone().unwrap()),
                )));
                assert!(
                    client
                        .execute(
                            ClientBatch::new(ClientBatchItem::query(QueryRequest::new([func])))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_err(),
                    "{version:?}: bad Extension Tag {bad_tag:#x} must fail for {func:?}"
                );
            }
        }

        // (#6) Extension Type outside versioned range rejected (0x00, 0x0F, 0x7F, 0x80000001;
        // 0x0C..=0x0E rejected in 2.x and accepted in 3.0)
        let bad_types: Vec<u32> = if version.major() >= 3 {
            vec![0x00, 0x0F, 0x7F, 0x8000_0001]
        } else {
            vec![0x00, 0x0C, 0x0D, 0x0E, 0x0F, 0x7F, 0x8000_0001]
        };
        for bad_type in bad_types {
            let payload = wrap_ext(vec![ext_name(), ext_tag(0x0054_0001), ext_type(bad_type)]);
            for func in [QueryFunction::EXTENSION_MAP, QueryFunction::EXTENSION_LIST] {
                let (mut client, _, _) = client_for(fixture(response(
                    version,
                    0x18,
                    0,
                    None,
                    None,
                    Some(payload.view().try_clone().unwrap()),
                )));
                assert!(
                    client
                        .execute(
                            ClientBatch::new(ClientBatchItem::query(QueryRequest::new([func])))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_err(),
                    "{version:?}: bad Extension Type {bad_type:#x} must fail for {func:?}"
                );
            }
        }

        // (#7) Duplicate subfields inside Extension Information rejected
        let duplicate_cases = [
            vec![
                ext_name(),
                test_item(
                    0x0042_00A5,
                    Value::text_string("com.example:other".to_owned()),
                ),
                ext_tag(0x0054_0001),
                ext_type(7),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_tag(0x0054_0002),
                ext_type(7),
            ],
            vec![ext_name(), ext_tag(0x0054_0001), ext_type(7), ext_type(2)],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(5),
                test_item(0x0042_0129, Value::integer(1)),
                test_item(0x0042_0129, Value::integer(2)),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(7),
                test_item(0x0042_012A, Value::boolean(true)),
                test_item(0x0042_012A, Value::boolean(false)),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(7),
                test_item(0x0042_012B, Value::integer(0x0042_0008)),
                test_item(0x0042_012B, Value::integer(0x0042_0009)),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(7),
                test_item(0x0042_012C, Value::text_string("a".to_owned())),
                test_item(0x0042_012C, Value::text_string("b".to_owned())),
            ],
        ];
        for fields in duplicate_cases {
            let payload = wrap_ext(fields);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x18,
                0,
                None,
                None,
                Some(payload),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                            QueryFunction::EXTENSION_MAP,
                        ])))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );
        }

        // (#8) Wrong TTLV Item Types rejected (e.g. Extension Attribute as Integer)
        let wrong_type_cases = [
            vec![
                test_item(0x0042_00A5, Value::integer(1)),
                ext_tag(0x0054_0001),
                ext_type(7),
            ],
            vec![
                ext_name(),
                test_item(0x0042_00A6, Value::text_string("0x540001".to_owned())),
                ext_type(7),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                test_item(0x0042_00A7, Value::integer(7)),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(5),
                test_item(0x0042_0129, Value::text_string("1".to_owned())),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(7),
                test_item(0x0042_012A, Value::integer(1)),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(7),
                test_item(0x0042_012B, Value::text_string("parent".to_owned())),
            ],
            vec![
                ext_name(),
                ext_tag(0x0054_0001),
                ext_type(7),
                test_item(0x0042_012C, Value::integer(42)),
            ],
        ];
        for fields in wrong_type_cases {
            let payload = wrap_ext(fields);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x18,
                0,
                None,
                None,
                Some(payload.view().try_clone().unwrap()),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                            QueryFunction::EXTENSION_MAP,
                        ])))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );

            // Also rejected when resolved via Poll
            let pending = response(version, 0x18, 2, None, Some(async_corr), None);
            let terminal = response(version, 0x1A, 0, None, None, Some(payload));
            let transport = MultiExchangeTransport {
                responses: std::collections::VecDeque::from([pending, terminal]),
            };
            let mut poll_client = Client::for_test(transport);
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                        QueryFunction::EXTENSION_MAP,
                    ])))
                    .with_protocol_version(version)
                    .with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );
        }

        // Positive control: all valid Extension Type 0x01..=0x0B, standard Extension Parent Structure Tag, Boolean Extension Attribute
        for ty in 0x01_u32..=0x0B_u32 {
            let payload = wrap_ext(vec![
                ext_name(),
                ext_tag(0x0054_0000),
                ext_type(ty),
                test_item(0x0042_0129, Value::integer(1)),
                test_item(0x0042_012A, Value::boolean(ty % 2 == 0)),
                test_item(0x0042_012B, Value::integer(0x0042_0008)),
                test_item(0x0042_012C, Value::text_string("desc".to_owned())),
            ]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x18,
                0,
                None,
                None,
                Some(payload),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::query(QueryRequest::new([
                            QueryFunction::EXTENSION_MAP,
                        ])))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok()
            );
        }
    }
}

#[test]
fn existing_object_uid_and_key_format_and_object_type_match_enforced_sync_and_poll() {
    use kmipkit_protocol::{
        ActivateRequest, CreateRequest, ExportRequest, GetAttributesRequest, KeyFormatType,
        ObjectType,
    };

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let async_corr: &[u8] = b"corr-9-11";
    let key_block_with_format = |fmt: u32| {
        let mut fields = vec![
            test_item(0x0042_0042, Value::enumeration(fmt)),
            test_item(
                0x0042_0045,
                Value::structure(test_structure([test_item(
                    0x0042_0043,
                    Value::byte_string(vec![0xAA; 16]),
                )])),
            ),
        ];
        if fmt == 1 {
            fields.push(test_item(0x0042_0028, Value::enumeration(3)));
            fields.push(test_item(0x0042_002A, Value::integer(128)));
        }
        test_item(0x0042_0040, Value::structure(test_structure(fields)))
    };
    let symmetric_key_object = |fmt: u32| {
        test_item(
            0x0042_008F,
            Value::structure(test_structure([key_block_with_format(fmt)])),
        )
    };
    let uid_item = |version: ProtocolVersion, text: &str| {
        let val = if version == ProtocolVersion::V3_0 {
            Value::identifier(text.to_owned())
        } else {
            Value::text_string(text.to_owned())
        };
        test_item(UID, val)
    };

    for version in VERSIONS {
        let req_uid = identifier(version);

        // #9: Mismatched UID on Get, GetAttributes, Activate (sync & Poll) rejected; matching UID accepted
        let mismatched_uid = uid_item(version, "wrong-object");
        let matching_uid = uid_item(version, OBJECT_ID);
        let get_payload = |obj_type: u32, fmt: u32, uid: kmipkit_ttlv::Item| {
            test_structure([
                test_item(0x0042_0057, Value::enumeration(obj_type)),
                uid,
                symmetric_key_object(fmt),
            ])
        };

        // Sync mismatched Get UID rejected
        let bad_get_bytes = response(
            version,
            0x0A,
            0,
            None,
            None,
            Some(get_payload(2, 1, mismatched_uid.try_clone().unwrap())),
        );
        let (mut c, _, _) = client_for(fixture(bad_get_bytes));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new().with_unique_identifier(req_uid.clone())
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );

        // Poll mismatched GetAttributes UID rejected
        let pending_ga = response(version, 0x0B, 2, None, Some(async_corr), None);
        let terminal_ga = response(
            version,
            0x1A,
            0,
            None,
            None,
            Some(test_structure([mismatched_uid.try_clone().unwrap()])),
        );
        let mut poll_client = Client::for_test(MultiExchangeTransport {
            responses: std::collections::VecDeque::from([pending_ga, terminal_ga]),
        });
        poll_client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::get_attributes(
                    GetAttributesRequest::try_new(Some(OBJECT_ID.to_owned()), std::iter::empty())
                        .unwrap(),
                )))
                .with_protocol_version(version)
                .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
        );

        // Sync mismatched Activate UID rejected; matching accepted
        let (mut c, _, _) = client_for(fixture(response(
            version,
            0x12,
            0,
            None,
            None,
            Some(test_structure([mismatched_uid])),
        )));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::activate(
                    ActivateRequest::new(Some(req_uid.clone())),
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );
        let (mut c, _, _) = client_for(fixture(response(
            version,
            0x12,
            0,
            None,
            None,
            Some(test_structure([matching_uid.try_clone().unwrap()])),
        )));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::activate(
                    ActivateRequest::new(Some(req_uid.clone())),
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_ok()
        );

        // Indirect UID (ID Placeholder in 2.0/2.1, Name Reference in 3.0) on Get accepts server-assigned literal UID;
        // Reference in 3.0 is an explicit direct identifier that must match.
        if version == ProtocolVersion::V3_0 {
            let (mut c, _, _) = client_for(fixture(response(
                version,
                0x0A,
                0,
                None,
                None,
                Some(get_payload(2, 1, uid_item(version, "server-assigned"))),
            )));
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new()
                        .with_unique_identifier(UniqueIdentifier::NameReference("ref".to_owned())),
                )))
                .with_protocol_version(version),
                &limits,
            )
            .expect("NameReference UID Get should succeed for V3_0");
        } else {
            let batch_resp = {
                let version_struct = test_structure([
                    test_item(0x0042_006A, Value::integer(version.major() as i32)),
                    test_item(0x0042_006B, Value::integer(version.minor() as i32)),
                ]);
                let header = test_structure([
                    test_item(0x0042_0069, Value::structure(version_struct)),
                    test_item(0x0042_0092, Value::date_time(1)),
                    test_item(0x0042_000D, Value::integer(2)),
                ]);
                let bi1 = test_structure([
                    test_item(0x0042_005C, Value::enumeration(0x01)),
                    test_item(0x0042_0093, Value::byte_string(b"b1".to_vec())),
                    test_item(0x0042_007F, Value::enumeration(0)),
                    test_item(
                        0x0042_007C,
                        Value::structure(test_structure([
                            test_item(0x0042_0057, Value::enumeration(7)),
                            uid_item(version, "server-assigned"),
                        ])),
                    ),
                ]);
                let bi2 = test_structure([
                    test_item(0x0042_005C, Value::enumeration(0x0A)),
                    test_item(0x0042_0093, Value::byte_string(b"b2".to_vec())),
                    test_item(0x0042_007F, Value::enumeration(0)),
                    test_item(
                        0x0042_007C,
                        Value::structure(get_payload(2, 1, uid_item(version, "server-assigned"))),
                    ),
                ]);
                super::encode_message_for_test(
                    test_structure([
                        test_item(0x0042_007A, Value::structure(header)),
                        test_item(0x0042_000F, Value::structure(bi1)),
                        test_item(0x0042_000F, Value::structure(bi2)),
                    ]),
                    &limits,
                )
                .unwrap()
            };
            let (mut c, _, _) = client_for(fixture(batch_resp));
            c.execute(
                ClientBatch::from_items([
                    ClientBatchItem::new(ClientRequest::Create(CreateRequest::new(
                        ObjectType::from_raw(7),
                        AttributeSet::new(),
                    )))
                    .with_unique_batch_item_id(b"b1".to_vec()),
                    ClientBatchItem::new(ClientRequest::get(GetRequest::new()))
                        .with_unique_batch_item_id(b"b2".to_vec()),
                ])
                .with_batch_order_option(true)
                .with_batch_error_continuation_option(2)
                .with_protocol_version(version),
                &limits,
            )
            .unwrap_or_else(|e| {
                panic!("Create + Get placeholder batch should succeed for {version:?}: {e:?}")
            });
        }

        // #10: Get & Export Key Format Type mismatch rejected (sync & Poll); matching accepted
        let bad_fmt_get = get_payload(2, 1, matching_uid.try_clone().unwrap());
        let (mut c, _, _) = client_for(fixture(response(
            version,
            0x0A,
            0,
            None,
            None,
            Some(bad_fmt_get),
        )));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new()
                        .with_unique_identifier(req_uid.clone())
                        .with_key_format_type(KeyFormatType::from_raw(2))
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );

        let export_payload = |obj_type: u32, fmt: u32| {
            test_structure([
                test_item(0x0042_0057, Value::enumeration(obj_type)),
                matching_uid.try_clone().unwrap(),
                test_item(0x0042_0125, Value::structure(Structure::new())),
                symmetric_key_object(fmt),
            ])
        };
        let pending_exp = response(version, 0x2B, 2, None, Some(async_corr), None);
        let terminal_exp = response(version, 0x1A, 0, None, None, Some(export_payload(2, 1)));
        let mut poll_client = Client::for_test(MultiExchangeTransport {
            responses: std::collections::VecDeque::from([pending_exp, terminal_exp]),
        });
        poll_client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::export(
                    ExportRequest::new()
                        .with_unique_identifier(req_uid.clone())
                        .with_key_format_type(KeyFormatType::from_raw(2)),
                )))
                .with_protocol_version(version)
                .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
        );

        let (mut c, _, _) = client_for(fixture(response(
            version,
            0x0A,
            0,
            None,
            None,
            Some(get_payload(2, 2, matching_uid.try_clone().unwrap())),
        )));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new()
                        .with_unique_identifier(req_uid.clone())
                        .with_key_format_type(KeyFormatType::from_raw(2))
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_ok()
        );

        // #11: Create Object Type mismatch rejected (sync & Poll), and Get/Export Object Type vs tag mismatch rejected
        let bad_create_payload = test_structure([
            test_item(0x0042_0057, Value::enumeration(7)),
            matching_uid.try_clone().unwrap(),
        ]);
        let (mut c, _, _) = client_for(fixture(response(
            version,
            0x01,
            0,
            None,
            None,
            Some(bad_create_payload.view().try_clone().unwrap()),
        )));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::Create(
                    CreateRequest::new(ObjectType::from_raw(2), AttributeSet::new())
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );

        let pending_create = response(version, 0x01, 2, None, Some(async_corr), None);
        let terminal_create = response(version, 0x1A, 0, None, None, Some(bad_create_payload));
        let mut poll_client = Client::for_test(MultiExchangeTransport {
            responses: std::collections::VecDeque::from([pending_create, terminal_create]),
        });
        poll_client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::Create(
                    CreateRequest::new(ObjectType::from_raw(2), AttributeSet::new()),
                )))
                .with_protocol_version(version)
                .with_asynchronous_indicator(1),
                &limits,
            )
            .unwrap();
        assert!(
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
        );

        // Get response Object Type = Certificate (1) with Symmetric Key tag rejected
        let (mut c, _, _) = client_for(fixture(response(
            version,
            0x0A,
            0,
            None,
            None,
            Some(get_payload(1, 1, matching_uid.try_clone().unwrap())),
        )));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new().with_unique_identifier(req_uid.clone())
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );

        // Export response Object Type = Certificate (1) with Symmetric Key tag rejected
        let (mut c, _, _) = client_for(fixture(response(
            version,
            0x2B,
            0,
            None,
            None,
            Some(export_payload(1, 1)),
        )));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::export(
                    ExportRequest::new().with_unique_identifier(req_uid)
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );
    }
}

#[test]
fn crypto_ops_enforce_explicit_uid_match_single_part_and_multipart_across_versions() {
    use kmipkit_protocol::{
        DecryptRequest, EncryptRequest, MacRequest, MacVerifyRequest, OperationData, SecretBytes,
        SignRequest, SignatureVerifyRequest,
    };

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    let uid_val = |version: ProtocolVersion, text: &str| {
        if version.major() >= 3 {
            Value::identifier(text.to_owned())
        } else {
            Value::text_string(text.to_owned())
        }
    };
    let req_uid = |version: ProtocolVersion, text: &str| {
        if version.major() >= 3 {
            UniqueIdentifier::Identifier(text.to_owned())
        } else {
            UniqueIdentifier::TextString(text.to_owned())
        }
    };

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        let expected_id = "expected-crypto-key";
        let wrong_id = "wrong-crypto-key";
        let payload_with = |uid: &str, extra_tag: u32, extra_val: Value| {
            test_structure([
                test_item(0x0042_0094, uid_val(version, uid)),
                test_item(extra_tag, extra_val),
            ])
        };

        // 1. Single-part mismatch vs match for all 6 crypto ops
        let make_case = |idx: usize| -> (u32, ClientRequest, u32, Value) {
            match idx {
                0 => (
                    0x1F,
                    ClientRequest::encrypt(EncryptRequest::new(
                        Some(req_uid(version, expected_id)),
                        Some(OperationData::ByteString(SecretBytes::new(b"pt".to_vec()))),
                    )),
                    0x0042_00C2,
                    Value::byte_string(b"ct".to_vec()),
                ),
                1 => (
                    0x20,
                    ClientRequest::decrypt(DecryptRequest::new(
                        Some(req_uid(version, expected_id)),
                        Some(OperationData::ByteString(SecretBytes::new(b"ct".to_vec()))),
                    )),
                    0x0042_00C2,
                    Value::byte_string(b"pt".to_vec()),
                ),
                2 => (
                    0x21,
                    ClientRequest::sign(
                        SignRequest::new()
                            .with_unique_identifier(req_uid(version, expected_id))
                            .with_data(OperationData::ByteString(SecretBytes::new(
                                b"msg".to_vec(),
                            ))),
                    ),
                    0x0042_00C3,
                    Value::byte_string(b"sig".to_vec()),
                ),
                3 => (
                    0x22,
                    ClientRequest::signature_verify(
                        SignatureVerifyRequest::new()
                            .with_unique_identifier(req_uid(version, expected_id))
                            .with_data(OperationData::ByteString(SecretBytes::new(b"msg".to_vec())))
                            .with_signature_data(SecretBytes::new(b"sig".to_vec())),
                    ),
                    0x0042_009B,
                    Value::enumeration(1),
                ),
                4 => (
                    0x23,
                    ClientRequest::mac(
                        MacRequest::new()
                            .with_unique_identifier(req_uid(version, expected_id))
                            .with_data(OperationData::ByteString(SecretBytes::new(
                                b"msg".to_vec(),
                            ))),
                    ),
                    0x0042_00C6,
                    Value::byte_string(b"mac".to_vec()),
                ),
                _ => (
                    0x24,
                    ClientRequest::mac_verify(
                        MacVerifyRequest::new()
                            .with_unique_identifier(req_uid(version, expected_id))
                            .with_data(OperationData::ByteString(SecretBytes::new(b"msg".to_vec())))
                            .with_mac_data(SecretBytes::new(b"mac".to_vec())),
                    ),
                    0x0042_009B,
                    Value::enumeration(1),
                ),
            }
        };

        for idx in 0..6 {
            let (op, req, extra_tag, extra_val) = make_case(idx);
            let bad_bytes = response(
                version,
                op,
                0,
                None,
                None,
                Some(payload_with(wrong_id, extra_tag, extra_val)),
            );
            let (mut c, _, _) = client_for(fixture(bad_bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                    &limits,
                )
                .is_err(),
                "op {op:#x} must reject mismatched UID in {version:?}"
            );

            let (op, req, extra_tag, extra_val) = make_case(idx);
            let good_bytes = response(
                version,
                op,
                0,
                None,
                None,
                Some(payload_with(expected_id, extra_tag, extra_val)),
            );
            let (mut c, _, _) = client_for(fixture(good_bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                    &limits,
                )
                .is_ok(),
                "op {op:#x} must accept matching UID in {version:?}"
            );
        }

        // 2. Multipart Init (explicit UID) -> Update (omitted UID) -> Final (omitted UID)
        let corr = b"mp-uid-corr";
        let init_resp = response(
            version,
            0x1F,
            0,
            None,
            None,
            Some(test_structure([
                test_item(0x0042_0094, uid_val(version, expected_id)),
                test_item(0x0042_00D6, Value::byte_string(corr.to_vec())),
            ])),
        );
        let update_bad_resp = response(
            version,
            0x1F,
            0,
            None,
            None,
            Some(test_structure([
                test_item(0x0042_0094, uid_val(version, wrong_id)),
                test_item(0x0042_00D6, Value::byte_string(corr.to_vec())),
            ])),
        );
        let transport = MultiExchangeTransport {
            responses: std::collections::VecDeque::from([init_resp, update_bad_resp]),
        };
        let mut c = Client::for_test_with_configuration(
            transport,
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        c.execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(
                EncryptRequest::new(
                    Some(req_uid(version, expected_id)),
                    Some(OperationData::ByteString(SecretBytes::new(b"a".to_vec()))),
                )
                .with_init_indicator(true)
                .with_final_indicator(false),
            )))
            .with_protocol_version(version),
            &limits,
        )
        .unwrap();
        // Update omits UID -> inherits expected_id from Init -> rejects wrong_id
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::encrypt(
                    EncryptRequest::new(
                        None,
                        Some(OperationData::ByteString(SecretBytes::new(b"b".to_vec()))),
                    )
                    .with_correlation_value(SecretBytes::new(corr.to_vec()))
                    .with_init_indicator(false)
                    .with_final_indicator(true),
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );
    }
}

#[test]
fn get_and_export_enforce_key_wrap_type_not_wrapped_and_wrapping_spec() {
    use kmipkit_protocol::{ExportRequest, GetRequest, KeyWrapType};

    let limits = CodecLimits::defaults();
    let wrapped_obj = |version: ProtocolVersion, with_wrapping_data: bool, byte_key_value: bool| {
        let kv = if byte_key_value {
            test_item(0x0042_0045, Value::byte_string(vec![0xAA; 16]))
        } else {
            test_item(
                0x0042_0045,
                Value::structure(test_structure([test_item(
                    0x0042_0043,
                    Value::byte_string(vec![0xBB; 16]),
                )])),
            )
        };
        let mut kb_fields = vec![
            test_item(0x0042_0042, Value::enumeration(1)),
            kv,
            test_item(0x0042_0028, Value::enumeration(3)),
            test_item(0x0042_002A, Value::integer(128)),
        ];
        if with_wrapping_data {
            let wrap_uid = if version.major() >= 3 {
                Value::identifier("k-wrap".to_owned())
            } else {
                Value::text_string("k-wrap".to_owned())
            };
            kb_fields.push(test_item(
                0x0042_0046,
                Value::structure(test_structure([
                    test_item(0x0042_009E, Value::enumeration(1)),
                    test_item(
                        0x0042_0036,
                        Value::structure(test_structure([test_item(0x0042_0094, wrap_uid)])),
                    ),
                ])),
            ));
        }
        test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure(kb_fields)),
            )])),
        )
    };

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        let uid = if version.major() >= 3 {
            UniqueIdentifier::Identifier("k-wrap".to_owned())
        } else {
            UniqueIdentifier::TextString("k-wrap".to_owned())
        };
        let uid_item = || {
            if version.major() >= 3 {
                Value::identifier("k-wrap".to_owned())
            } else {
                Value::text_string("k-wrap".to_owned())
            }
        };
        let make_payload = |op: u32, with_wd: bool, byte_kv: bool| {
            let mut fields = vec![
                test_item(0x0042_0057, Value::enumeration(2)),
                test_item(0x0042_0094, uid_item()),
            ];
            if op == 0x2B {
                fields.push(test_item(0x0042_0125, Value::structure(Structure::new())));
            }
            fields.push(wrapped_obj(version, with_wd, byte_kv));
            test_structure(fields)
        };

        for op in [0x0A_u32, 0x2B_u32] {
            // Key Wrap Type = Not Wrapped (1), no wrapping spec:
            // rejects Key Wrapping Data and rejects ByteString Key Value, accepts Structure Key Value
            for (with_wd, byte_kv, ok) in [
                (true, false, false),
                (false, true, false),
                (false, false, true),
            ] {
                let bytes = response(
                    version,
                    op,
                    0,
                    None,
                    None,
                    Some(make_payload(op, with_wd, byte_kv)),
                );
                let (mut c, _, _) = client_for(fixture(bytes));
                let req = if op == 0x0A {
                    ClientRequest::get(
                        GetRequest::new()
                            .with_unique_identifier(uid.clone())
                            .with_key_wrap_type(KeyWrapType::from_raw(1)),
                    )
                } else {
                    ClientRequest::export(
                        ExportRequest::new()
                            .with_unique_identifier(uid.clone())
                            .with_key_wrap_type(KeyWrapType::from_raw(1)),
                    )
                };
                assert_eq!(
                    c.execute(
                        ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                    ok
                );
            }

            // TC-WRAP-3: Key Wrap Type = Not Wrapped (1) + Key Wrapping Specification -> requires Key Wrapping Data
            let make_spec = || {
                test_structure([
                    test_item(0x0042_009E, Value::enumeration(1)),
                    test_item(
                        0x0042_0036,
                        Value::structure(test_structure([test_item(0x0042_0094, uid_item())])),
                    ),
                ])
            };
            for (with_wd, ok) in [(true, true), (false, false)] {
                let bytes = response(
                    version,
                    op,
                    0,
                    None,
                    None,
                    Some(make_payload(op, with_wd, true)),
                );
                let (mut c, _, _) = client_for(fixture(bytes));
                let req = if op == 0x0A {
                    ClientRequest::get(
                        GetRequest::new()
                            .with_unique_identifier(uid.clone())
                            .with_key_wrap_type(KeyWrapType::from_raw(1))
                            .with_key_wrapping_specification(make_spec()),
                    )
                } else {
                    ClientRequest::export(
                        ExportRequest::new()
                            .with_unique_identifier(uid.clone())
                            .with_key_wrap_type(KeyWrapType::from_raw(1))
                            .with_key_wrapping_specification(make_spec()),
                    )
                };
                assert_eq!(
                    c.execute(
                        ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                    ok
                );
            }
        }
    }
}

#[test]
fn kmip30_ephemeral_unique_identifier_enforces_explicit_uid_match() {
    use kmipkit_protocol::{EphemeralMode, GetRequest};

    let version = ProtocolVersion::V3_0;
    let limits = CodecLimits::defaults();

    // Explicit UID mismatch rejected
    let bad_bytes = response(
        version,
        0x0A,
        0,
        None,
        None,
        Some(test_structure([test_item(
            0x0042_0094,
            Value::identifier("other-id".to_owned()),
        )])),
    );
    let (mut c, _, _) = client_for(fixture(bad_bytes));
    assert!(
        c.execute(
            ClientBatch::new(
                ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new().with_unique_identifier(UniqueIdentifier::Identifier(
                        "target-id".to_owned()
                    ))
                ))
                .with_ephemeral(EphemeralMode::UniqueIdentifier),
            )
            .with_protocol_version(version),
            &limits,
        )
        .is_err()
    );

    // Explicit UID match accepted
    let good_bytes = response(
        version,
        0x0A,
        0,
        None,
        None,
        Some(test_structure([test_item(
            0x0042_0094,
            Value::identifier("target-id".to_owned()),
        )])),
    );
    let (mut c, _, _) = client_for(fixture(good_bytes));
    assert!(
        c.execute(
            ClientBatch::new(
                ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new().with_unique_identifier(UniqueIdentifier::Identifier(
                        "target-id".to_owned()
                    ))
                ))
                .with_ephemeral(EphemeralMode::UniqueIdentifier),
            )
            .with_protocol_version(version),
            &limits,
        )
        .is_ok()
    );
}

#[test]
fn get_and_export_validate_key_wrapping_spec_method_and_key_uid_across_versions() {
    use kmipkit_protocol::{ExportRequest, GetRequest, KeyWrapType, PollRequest};

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        let make_uid_val = |id: &str| {
            if version.major() >= 3 {
                Value::identifier(id.to_owned())
            } else {
                Value::text_string(id.to_owned())
            }
        };
        let make_uid = |id: &str| {
            if version.major() >= 3 {
                UniqueIdentifier::Identifier(id.to_owned())
            } else {
                UniqueIdentifier::TextString(id.to_owned())
            }
        };

        let make_spec = |method: u32, enc_uid: Option<Value>, mac_uid: Option<Value>| {
            let mut fields = vec![test_item(0x0042_009E, Value::enumeration(method))];
            if let Some(uid_v) = enc_uid {
                fields.push(test_item(
                    0x0042_0036,
                    Value::structure(test_structure([test_item(0x0042_0094, uid_v)])),
                ));
            }
            if let Some(uid_v) = mac_uid {
                fields.push(test_item(
                    0x0042_004E,
                    Value::structure(test_structure([test_item(0x0042_0094, uid_v)])),
                ));
            }
            test_structure(fields)
        };

        let make_wrapped_payload = |op: u32,
                                    resp_method: u32,
                                    resp_enc_uid: Option<&str>,
                                    resp_mac_uid: Option<&str>,
                                    byte_kv: bool| {
            let kv = if byte_kv {
                test_item(0x0042_0045, Value::byte_string(vec![0xAA; 16]))
            } else {
                test_item(
                    0x0042_0045,
                    Value::structure(test_structure([test_item(
                        0x0042_0043,
                        Value::byte_string(vec![0xBB; 16]),
                    )])),
                )
            };
            let mut wd_fields = vec![test_item(0x0042_009E, Value::enumeration(resp_method))];
            if let Some(id) = resp_enc_uid {
                wd_fields.push(test_item(
                    0x0042_0036,
                    Value::structure(test_structure([test_item(0x0042_0094, make_uid_val(id))])),
                ));
            }
            if let Some(id) = resp_mac_uid {
                wd_fields.push(test_item(
                    0x0042_004E,
                    Value::structure(test_structure([test_item(0x0042_0094, make_uid_val(id))])),
                ));
            }
            if matches!(resp_method, 2 | 3 | 4) {
                wd_fields.push(test_item(0x0042_004D, Value::byte_string(vec![0xCC; 16])));
            }
            let obj = test_item(
                0x0042_008F,
                Value::structure(test_structure([test_item(
                    0x0042_0040,
                    Value::structure(test_structure([
                        test_item(0x0042_0042, Value::enumeration(1)),
                        kv,
                        test_item(0x0042_0028, Value::enumeration(3)),
                        test_item(0x0042_002A, Value::integer(128)),
                        test_item(0x0042_0046, Value::structure(test_structure(wd_fields))),
                    ])),
                )])),
            );
            let mut fields = vec![
                test_item(0x0042_0057, Value::enumeration(2)),
                test_item(0x0042_0094, make_uid_val("target-key")),
            ];
            if op == 0x2B {
                fields.push(test_item(0x0042_0125, Value::structure(Structure::new())));
            }
            fields.push(obj);
            test_structure(fields)
        };

        for op in [0x0A_u32, 0x2B_u32] {
            let build_req = |spec: Structure| {
                if op == 0x0A {
                    ClientRequest::get(
                        GetRequest::new()
                            .with_unique_identifier(make_uid("target-key"))
                            .with_key_wrap_type(KeyWrapType::from_raw(1))
                            .with_key_wrapping_specification(spec),
                    )
                } else {
                    ClientRequest::export(
                        ExportRequest::new()
                            .with_unique_identifier(make_uid("target-key"))
                            .with_key_wrap_type(KeyWrapType::from_raw(1))
                            .with_key_wrapping_specification(spec),
                    )
                }
            };

            // 1. Encrypt requested -> reject MAC/sign (2), Encrypt+MAC (3), MAC+Encrypt (4), TR-31 (5)
            for wrong_method in [2_u32, 3, 4, 5] {
                let bytes = response(
                    version,
                    op,
                    0,
                    None,
                    None,
                    Some(make_wrapped_payload(
                        op,
                        wrong_method,
                        Some("enc-wrap-1"),
                        Some("mac-wrap-1"),
                        true,
                    )),
                );
                let (mut c, _, _) = client_for(fixture(bytes));
                assert!(
                    c.execute(
                        ClientBatch::new(ClientBatchItem::new(build_req(make_spec(
                            1,
                            Some(make_uid_val("enc-wrap-1")),
                            None,
                        ))))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
                );
            }

            // 2. Encrypt requested -> reject mismatched Encryption Key UID, non-ByteString Key Value, accept exact match
            for (resp_enc, byte_kv, ok) in [
                (Some("enc-wrap-wrong"), true, false),
                (None, true, false),
                (Some("enc-wrap-1"), false, false),
                (Some("enc-wrap-1"), true, true),
            ] {
                let bytes = response(
                    version,
                    op,
                    0,
                    None,
                    None,
                    Some(make_wrapped_payload(op, 1, resp_enc, None, byte_kv)),
                );
                let (mut c, _, _) = client_for(fixture(bytes));
                assert_eq!(
                    c.execute(
                        ClientBatch::new(ClientBatchItem::new(build_req(make_spec(
                            1,
                            Some(make_uid_val("enc-wrap-1")),
                            None,
                        ))))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                    ok
                );
            }

            // 3. MAC/sign requested -> reject mismatched MAC Key UID, accept exact match
            for (resp_mac, ok) in [(Some("mac-wrong"), false), (Some("mac-1"), true)] {
                let bytes = response(
                    version,
                    op,
                    0,
                    None,
                    None,
                    Some(make_wrapped_payload(op, 2, None, resp_mac, true)),
                );
                let (mut c, _, _) = client_for(fixture(bytes));
                assert_eq!(
                    c.execute(
                        ClientBatch::new(ClientBatchItem::new(build_req(make_spec(
                            2,
                            None,
                            Some(make_uid_val("mac-1")),
                        ))))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                    ok
                );
            }

            // 4. Indirect batch ref in Encryption Key Information (Integer offset) -> accepted even with distinct literal in response
            let bytes = response(
                version,
                op,
                0,
                None,
                None,
                Some(make_wrapped_payload(
                    op,
                    1,
                    Some("batch-resolved-key"),
                    None,
                    true,
                )),
            );
            let (mut c, _, _) = client_for(fixture(bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(build_req(make_spec(
                        1,
                        Some(Value::integer(-1)),
                        None,
                    ))))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
            );

            // 5. Async Poll also enforces Wrapping Method + Key UID
            let async_corr = b"wrap-poll-corr";
            let pending = response(version, op, 2, None, Some(async_corr), None);
            let bad_terminal = response(
                version,
                0x1A,
                0,
                None,
                None,
                Some(make_wrapped_payload(op, 1, Some("wrong-key"), None, true)),
            );
            let mut poll_client = Client::for_test(MultiExchangeTransport {
                responses: std::collections::VecDeque::from([pending, bad_terminal]),
            });
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(build_req(make_spec(
                        1,
                        Some(make_uid_val("enc-wrap-1")),
                        None,
                    ))))
                    .with_protocol_version(version)
                    .with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(async_corr)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );
        }
    }
}

#[test]
fn create_key_pair_and_rekey_key_pair_require_distinct_uids_sync_poll_and_ephemeral() {
    use kmipkit_protocol::{
        CreateKeyPairRequest, EphemeralMode, PollRequest, PollResponse, RekeyKeyPairRequest,
        ResponseMessage,
    };

    struct MultiExchangeTransport {
        responses: std::collections::VecDeque<Vec<u8>>,
    }
    impl kmipkit_transport::Transport for MultiExchangeTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            Ok(kmipkit_transport::TransportResponse::new(
                self.responses.pop_front().expect("queued response"),
            ))
        }
    }

    let limits = CodecLimits::defaults();
    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        let uid_v = |id: &str| {
            if version.major() >= 3 {
                Value::identifier(id.to_owned())
            } else {
                Value::text_string(id.to_owned())
            }
        };
        let req_uid = if version.major() >= 3 {
            UniqueIdentifier::Identifier("old-priv-key".to_owned())
        } else {
            UniqueIdentifier::TextString("old-priv-key".to_owned())
        };

        for op in [0x02_u32, 0x1D_u32] {
            let make_req = || {
                if op == 0x02 {
                    ClientRequest::CreateKeyPair(CreateKeyPairRequest::new())
                } else {
                    ClientRequest::RekeyKeyPair(
                        RekeyKeyPairRequest::new()
                            .with_private_key_unique_identifier(req_uid.clone()),
                    )
                }
            };

            // Same UID -> rejected (sync)
            let same_payload = test_structure([
                test_item(0x0042_0066, uid_v("dup-key")),
                test_item(0x0042_006F, uid_v("dup-key")),
            ]);
            let (mut c, _, _) = client_for(fixture(response(
                version,
                op,
                0,
                None,
                None,
                Some(same_payload),
            )));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req()))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );

            // Distinct UIDs -> accepted (sync)
            let diff_payload = test_structure([
                test_item(0x0042_0066, uid_v("priv-1")),
                test_item(0x0042_006F, uid_v("pub-1")),
            ]);
            let (mut c, _, _) = client_for(fixture(response(
                version,
                op,
                0,
                None,
                None,
                Some(diff_payload),
            )));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req()))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
            );

            // Same UID via Poll -> rejected
            let corr = b"kp-poll-corr";
            let pending = response(version, op, 2, None, Some(corr), None);
            let terminal_same = response(
                version,
                0x1A,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(0x0042_0066, uid_v("dup-poll")),
                    test_item(0x0042_006F, uid_v("dup-poll")),
                ])),
            );
            let mut poll_client = Client::for_test(MultiExchangeTransport {
                responses: std::collections::VecDeque::from([pending, terminal_same.clone()]),
            });
            poll_client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(make_req()))
                        .with_protocol_version(version)
                        .with_asynchronous_indicator(1),
                    &limits,
                )
                .unwrap();
            assert!(
                poll_client
                    .execute(
                        ClientBatch::new(ClientBatchItem::poll(PollRequest::new(corr)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );

            // Public PollResponse parser directly rejects same UID
            let tree = crate::execute::decode_with_limits(&terminal_same, &limits)
                .unwrap()
                .as_structure()
                .unwrap()
                .try_clone()
                .unwrap();
            let msg = ResponseMessage::try_from_ttlv(tree).unwrap();
            let item = msg.batch_items().next().unwrap();
            assert!(
                PollResponse::try_from_polled_operation_item_for_operation_with_context(
                    item,
                    Some(op),
                    None,
                    None,
                )
                .is_err()
            );
        }
    }

    // KMIP 3.0 Ephemeral = Unique Identifier (sync + Poll + public PollResponse) and Ephemeral = Empty
    let v3 = ProtocolVersion::V3_0;
    for op in [0x02_u32, 0x1D_u32] {
        let make_req = || {
            if op == 0x02 {
                ClientRequest::CreateKeyPair(CreateKeyPairRequest::new())
            } else {
                ClientRequest::RekeyKeyPair(
                    RekeyKeyPairRequest::new().with_private_key_unique_identifier(
                        UniqueIdentifier::Identifier("old-priv".to_owned()),
                    ),
                )
            }
        };

        let same_eph = response(
            v3,
            op,
            0,
            None,
            None,
            Some(test_structure([
                test_item(0x0042_0066, Value::identifier("same-eph".to_owned())),
                test_item(0x0042_006F, Value::identifier("same-eph".to_owned())),
            ])),
        );
        let (mut c, _, _) = client_for(fixture(same_eph.clone()));
        assert!(
            c.execute(
                ClientBatch::new(
                    ClientBatchItem::new(make_req())
                        .with_ephemeral(EphemeralMode::UniqueIdentifier),
                )
                .with_protocol_version(v3),
                &limits,
            )
            .is_err()
        );

        let tree_same = crate::execute::decode_with_limits(&same_eph, &limits)
            .unwrap()
            .as_structure()
            .unwrap()
            .try_clone()
            .unwrap();
        let msg_same = ResponseMessage::try_from_ttlv(tree_same).unwrap();
        assert!(
            PollResponse::try_from_polled_operation_item_for_operation_with_context(
                msg_same.batch_items().next().unwrap(),
                Some(op),
                Some(EphemeralMode::UniqueIdentifier),
                None,
            )
            .is_err()
        );

        let diff_eph = response(
            v3,
            op,
            0,
            None,
            None,
            Some(test_structure([
                test_item(0x0042_0066, Value::identifier("priv-eph".to_owned())),
                test_item(0x0042_006F, Value::identifier("pub-eph".to_owned())),
            ])),
        );
        let (mut c, _, _) = client_for(fixture(diff_eph));
        assert!(
            c.execute(
                ClientBatch::new(
                    ClientBatchItem::new(make_req())
                        .with_ephemeral(EphemeralMode::UniqueIdentifier),
                )
                .with_protocol_version(v3),
                &limits,
            )
            .is_ok()
        );

        let empty_eph = response(v3, op, 0, None, None, Some(Structure::new()));
        let (mut c, _, _) = client_for(fixture(empty_eph));
        assert!(
            c.execute(
                ClientBatch::new(
                    ClientBatchItem::new(make_req()).with_ephemeral(EphemeralMode::Empty),
                )
                .with_protocol_version(v3),
                &limits,
            )
            .is_ok()
        );
    }
}

#[test]
fn get_and_export_validate_reference_wrapping_key_v3_and_encoding_option() {
    use kmipkit_protocol::{ExportRequest, GetRequest, KeyWrapType};

    let limits = CodecLimits::defaults();

    // Helper for Key Wrapping Data + Key Value
    let make_wrapped_payload = |version: ProtocolVersion,
                                op: u32,
                                target_uid: Value,
                                enc_uid: Option<Value>,
                                mac_uid: Option<Value>,
                                encoding_option: Option<u32>| {
        let mut wd_fields = vec![test_item(
            0x0042_009E,
            Value::enumeration(if enc_uid.is_some() { 1 } else { 2 }),
        )];
        if let Some(u) = enc_uid {
            wd_fields.push(test_item(
                0x0042_0036,
                Value::structure(test_structure([test_item(0x0042_0094, u)])),
            ));
        }
        if let Some(u) = mac_uid {
            wd_fields.push(test_item(
                0x0042_004E,
                Value::structure(test_structure([test_item(0x0042_0094, u)])),
            ));
        }
        if let Some(opt) = encoding_option {
            wd_fields.push(test_item(0x0042_00A3, Value::enumeration(opt)));
        }
        let obj = test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure([
                    test_item(0x0042_0042, Value::enumeration(1)),
                    test_item(0x0042_0045, Value::byte_string(vec![0xAA; 16])),
                    test_item(0x0042_0028, Value::enumeration(3)),
                    test_item(0x0042_002A, Value::integer(128)),
                    test_item(0x0042_0046, Value::structure(test_structure(wd_fields))),
                ])),
            )])),
        );
        let mut fields = vec![
            test_item(0x0042_0057, Value::enumeration(2)),
            test_item(0x0042_0094, target_uid),
        ];
        if op == 0x2B {
            fields.push(test_item(0x0042_0125, Value::structure(Structure::new())));
        }
        fields.push(obj);
        response(version, op, 0, None, None, Some(test_structure(fields)))
    };

    // 1. KMIP 3.0 Reference wrapping key UID match/mismatch in Get & Export
    let v3 = ProtocolVersion::V3_0;
    for op in [0x0A_u32, 0x2B_u32] {
        let make_spec = |enc_uid: Value| {
            test_structure([
                test_item(0x0042_009E, Value::enumeration(1)),
                test_item(
                    0x0042_0036,
                    Value::structure(test_structure([test_item(0x0042_0094, enc_uid)])),
                ),
            ])
        };
        let build_req = |spec: Structure| {
            if op == 0x0A {
                ClientRequest::get(
                    GetRequest::new()
                        .with_unique_identifier(UniqueIdentifier::Reference("target-k".to_owned()))
                        .with_key_wrap_type(KeyWrapType::from_raw(1))
                        .with_key_wrapping_specification(spec),
                )
            } else {
                ClientRequest::export(
                    ExportRequest::new()
                        .with_unique_identifier(UniqueIdentifier::Reference("target-k".to_owned()))
                        .with_key_wrap_type(KeyWrapType::from_raw(1))
                        .with_key_wrapping_specification(spec),
                )
            }
        };

        // Mismatch when requested as Reference("wrap-ref") and server returns Identifier("other") or Reference("other")
        for wrong_val in [
            Value::identifier("other-wrap".to_owned()),
            Value::reference("other-wrap".to_owned()),
        ] {
            let bytes = make_wrapped_payload(
                v3,
                op,
                Value::identifier("target-k".to_owned()),
                Some(wrong_val),
                None,
                None,
            );
            let (mut c, _, _) = client_for(fixture(bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(build_req(make_spec(
                        Value::reference("wrap-ref".to_owned()),
                    ))))
                    .with_protocol_version(v3),
                    &limits,
                )
                .is_err()
            );
        }

        // Match when requested as Reference("wrap-ref") and server returns Identifier("wrap-ref") or Reference("wrap-ref")
        for match_val in [
            Value::identifier("wrap-ref".to_owned()),
            Value::reference("wrap-ref".to_owned()),
        ] {
            let bytes = make_wrapped_payload(
                v3,
                op,
                Value::identifier("target-k".to_owned()),
                Some(match_val),
                None,
                None,
            );
            let (mut c, _, _) = client_for(fixture(bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(build_req(make_spec(
                        Value::reference("wrap-ref".to_owned()),
                    ))))
                    .with_protocol_version(v3),
                    &limits,
                )
                .is_ok()
            );
        }
    }

    // 2. Encoding Option validation across 2.0, 2.1, 3.0
    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        let uid_v = |id: &str| {
            if version.major() >= 3 {
                Value::identifier(id.to_owned())
            } else {
                Value::text_string(id.to_owned())
            }
        };
        let req_uid = if version.major() >= 3 {
            UniqueIdentifier::Identifier("k-enc".to_owned())
        } else {
            UniqueIdentifier::TextString("k-enc".to_owned())
        };
        let make_spec = |opt: Option<u32>| {
            let mut fields = vec![
                test_item(0x0042_009E, Value::enumeration(1)),
                test_item(
                    0x0042_0036,
                    Value::structure(test_structure([test_item(0x0042_0094, uid_v("wrap-k"))])),
                ),
            ];
            if let Some(o) = opt {
                fields.push(test_item(0x0042_00A3, Value::enumeration(o)));
            }
            test_structure(fields)
        };

        for op in [0x0A_u32, 0x2B_u32] {
            // No Encoding (1) requested: rejects TTLV Encoding (2) and omitted (None), accepts No Encoding (1)
            for (resp_opt, ok) in [(Some(2), false), (None, false), (Some(1), true)] {
                let bytes = make_wrapped_payload(
                    version,
                    op,
                    uid_v("k-enc"),
                    Some(uid_v("wrap-k")),
                    None,
                    resp_opt,
                );
                let (mut c, _, _) = client_for(fixture(bytes));
                let req = if op == 0x0A {
                    ClientRequest::get(
                        GetRequest::new()
                            .with_unique_identifier(req_uid.clone())
                            .with_key_wrapping_specification(make_spec(Some(1))),
                    )
                } else {
                    ClientRequest::export(
                        ExportRequest::new()
                            .with_unique_identifier(req_uid.clone())
                            .with_key_wrapping_specification(make_spec(Some(1))),
                    )
                };
                assert_eq!(
                    c.execute(
                        ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                    ok
                );
            }

            // TTLV Encoding (2) requested or omitted: rejects No Encoding (1), accepts TTLV Encoding (2) & omitted (None)
            for req_opt in [Some(2), None] {
                for (resp_opt, ok) in [(Some(1), false), (Some(2), true), (None, true)] {
                    let bytes = make_wrapped_payload(
                        version,
                        op,
                        uid_v("k-enc"),
                        Some(uid_v("wrap-k")),
                        None,
                        resp_opt,
                    );
                    let (mut c, _, _) = client_for(fixture(bytes));
                    let req = if op == 0x0A {
                        ClientRequest::get(
                            GetRequest::new()
                                .with_unique_identifier(req_uid.clone())
                                .with_key_wrapping_specification(make_spec(req_opt)),
                        )
                    } else {
                        ClientRequest::export(
                            ExportRequest::new()
                                .with_unique_identifier(req_uid.clone())
                                .with_key_wrapping_specification(make_spec(req_opt)),
                        )
                    };
                    assert_eq!(
                        c.execute(
                            ClientBatch::new(ClientBatchItem::new(req))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_ok(),
                        ok
                    );
                }
            }
        }
    }
}

#[test]
fn pkcs11_enforces_function_match_and_flat_byte_string_ttlv_and_fluent_flow() {
    use kmipkit_protocol::{Pkcs11Request, SecretBytes};

    let limits = CodecLimits::defaults();
    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // 1. Function mismatch (different standard code or Enumeration vs Integer) rejected
        for bad_func in [
            test_item(0x0042_015A, Value::enumeration(4)), // requested 1 (C_Initialize), returned 4
            test_item(0x0042_015A, Value::integer(1)), // wrong TTLV type Integer instead of Enumeration
        ] {
            let bytes = response(
                version,
                0x33,
                0,
                None,
                None,
                Some(test_structure([
                    bad_func,
                    test_item(0x0042_015D, Value::enumeration(0)),
                ])),
            );
            let (mut c, _, _) = client_for(fixture(bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::pkcs11(
                        Pkcs11Request::with_function_code(1)
                            .with_interface_name("PKCS#11".to_owned())
                            .with_input_parameter_bytes(SecretBytes::new(vec![0x01])),
                    )))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );
        }

        // 2. Fluent flow C_Initialize([0x01]) -> verifies flat ByteString (0x08) on wire & reads opaque output bytes
        let ok_bytes = response(
            version,
            0x33,
            0,
            None,
            None,
            Some(test_structure([
                test_item(0x0042_0159, Value::text_string("PKCS#11".to_owned())),
                test_item(0x0042_015A, Value::enumeration(4)),
                test_item(
                    0x0042_015C,
                    Value::byte_string(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                ),
                test_item(0x0042_015D, Value::enumeration(0)),
            ])),
        );
        let (mut c, _, captured) = client_for(fixture(ok_bytes));
        let batch_resp = c
            .request()
            .pkcs11_code(4)
            .with_interface_name("PKCS#11".to_owned())
            .with_input_parameter_bytes(SecretBytes::new(vec![0x01]))
            .with_options(crate::execute::RequestOptions::default().with_protocol_version(version))
            .execute(&limits)
            .unwrap();
        let crate::ClientBatchOutcome::Pkcs11(pkcs11_resp) = batch_resp.outcome() else {
            panic!("expected Pkcs11 outcome");
        };
        assert_eq!(pkcs11_resp.function_code(), Some(4));
        assert_eq!(pkcs11_resp.return_code(), Some(0));
        assert_eq!(pkcs11_resp.interface_name().as_deref(), Some("PKCS#11"));
        assert_eq!(
            pkcs11_resp.with_output_parameter_bytes(|b: &[u8]| b.to_vec()),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );
        // Verify flat ByteString (0x08) in captured wire request for 0x42015B
        let wire = captured.borrow();
        let wire_bytes = wire.as_ref().unwrap();
        let item = crate::execute::decode_with_limits(wire_bytes, &limits).unwrap();
        let payload = item
            .as_structure()
            .unwrap()
            .children()
            .iter()
            .find(|c| c.tag().raw() == 0x0042_000F)
            .unwrap()
            .as_structure()
            .unwrap()
            .children()
            .iter()
            .find(|c| c.tag().raw() == 0x0042_0079)
            .unwrap()
            .as_structure()
            .unwrap();
        let input_item = payload
            .children()
            .iter()
            .find(|c| c.tag().raw() == 0x0042_015B)
            .unwrap();
        assert_eq!(input_item.item_type(), kmipkit_ttlv::ItemType::ByteString);
    }
}

#[test]
fn response_unique_identifier_enforces_exact_ttlv_type_per_version() {
    use kmipkit_protocol::GetRequest;

    let limits = CodecLimits::defaults();
    let get_payload_with = |uid_val: Value| {
        test_structure([
            test_item(0x0042_0057, Value::enumeration(2)),
            test_item(0x0042_0094, uid_val),
            test_item(
                0x0042_008F,
                Value::structure(test_structure([test_item(
                    0x0042_0040,
                    Value::structure(test_structure([
                        test_item(0x0042_0042, Value::enumeration(1)),
                        test_item(
                            0x0042_0045,
                            Value::structure(test_structure([test_item(
                                0x0042_0043,
                                Value::byte_string(vec![0x11; 16]),
                            )])),
                        ),
                        test_item(0x0042_0028, Value::enumeration(3)),
                        test_item(0x0042_002A, Value::integer(128)),
                    ])),
                )])),
            ),
        ])
    };

    // 2.0 & 2.1: reject Identifier (0x0C) / Reference (0x0D), accept TextString (0x07)
    for version in [ProtocolVersion::V2_0, ProtocolVersion::V2_1] {
        for bad_uid in [
            Value::identifier("k-1".to_owned()),
            Value::reference("k-1".to_owned()),
        ] {
            let bytes = response(
                version,
                0x0A,
                0,
                None,
                None,
                Some(get_payload_with(bad_uid)),
            );
            let (mut c, _, _) = client_for(fixture(bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                        GetRequest::new()
                            .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_owned()))
                    )))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );
        }
        let good_bytes = response(
            version,
            0x0A,
            0,
            None,
            None,
            Some(get_payload_with(Value::text_string("k-1".to_owned()))),
        );
        let (mut c, _, _) = client_for(fixture(good_bytes));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                    GetRequest::new()
                        .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_owned()))
                )))
                .with_protocol_version(version),
                &limits,
            )
            .is_ok()
        );
    }

    // 3.0: reject TextString (0x07), accept Identifier (0x0C)
    let v3 = ProtocolVersion::V3_0;
    let bad_v3 = response(
        v3,
        0x0A,
        0,
        None,
        None,
        Some(get_payload_with(Value::text_string("k-1".to_owned()))),
    );
    let (mut c, _, _) = client_for(fixture(bad_v3));
    assert!(
        c.execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                GetRequest::new()
                    .with_unique_identifier(UniqueIdentifier::Identifier("k-1".to_owned()))
            )))
            .with_protocol_version(v3),
            &limits,
        )
        .is_err()
    );
    let good_v3 = response(
        v3,
        0x0A,
        0,
        None,
        None,
        Some(get_payload_with(Value::identifier("k-1".to_owned()))),
    );
    let (mut c, _, _) = client_for(fixture(good_v3));
    assert!(
        c.execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                GetRequest::new()
                    .with_unique_identifier(UniqueIdentifier::Identifier("k-1".to_owned()))
            )))
            .with_protocol_version(v3),
            &limits,
        )
        .is_ok()
    );
}

struct LocalMultiExchangeTransport {
    responses: std::collections::VecDeque<Vec<u8>>,
}

impl kmipkit_transport::Transport for LocalMultiExchangeTransport {
    fn exchange(
        &mut self,
        _request: &[u8],
        _max_response_bytes: usize,
    ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError> {
        let bytes = self.responses.pop_front().expect("response queued");
        Ok(kmipkit_transport::TransportResponse::new(bytes))
    }
}

#[test]
fn kmip30_encapsulate_decapsulate_and_ephemeral_require_identifier_uid() {
    use kmipkit_protocol::{
        ActivateRequest, CreateRequest, DecapsulateRequest, DestroyRequest, EncapsulateRequest,
        ObjectType, PollResponse, ResponseMessage,
    };

    let limits = CodecLimits::defaults();
    let v3 = ProtocolVersion::V3_0;

    let kem_payload_with = |uid: Value| test_structure([test_item(UID, uid)]);

    // 1. Encapsulate (0x41) & Decapsulate (0x42) sync + Poll in 3.0
    for (op_code, is_encap) in [(0x41_u32, true), (0x42_u32, false)] {
        let make_batch_item = || {
            let req = if is_encap {
                ClientRequest::encapsulate(EncapsulateRequest::new("kem-k"))
            } else {
                ClientRequest::decapsulate(DecapsulateRequest::new("kem-k", vec![0x11; 16]))
            };
            ClientBatchItem::new(req).with_ephemeral(EphemeralMode::UniqueIdentifier)
        };

        let bad_sync = response(
            v3,
            op_code,
            0,
            None,
            None,
            Some(kem_payload_with(Value::text_string("out-1".to_owned()))),
        );
        let (mut c, _, _) = client_for(fixture(bad_sync));
        assert!(
            c.execute(
                ClientBatch::new(make_batch_item()).with_protocol_version(v3),
                &limits,
            )
            .is_err()
        );

        let good_sync = response(
            v3,
            op_code,
            0,
            None,
            None,
            Some(kem_payload_with(Value::identifier("out-1".to_owned()))),
        );
        let (mut c, _, _) = client_for(fixture(good_sync));
        assert!(
            c.execute(
                ClientBatch::new(make_batch_item()).with_protocol_version(v3),
                &limits,
            )
            .is_ok()
        );

        // Poll path
        let pending = response(v3, op_code, 2, None, Some(b"corr-kem"), None);
        let bad_poll = response(
            v3,
            op_code,
            0,
            None,
            None,
            Some(kem_payload_with(Value::text_string("out-1".to_owned()))),
        );
        let mut c = Client::for_test_with_configuration(
            LocalMultiExchangeTransport {
                responses: [pending, bad_poll].into(),
            },
            crate::execute::empty_test_configuration().with_protocol_version(v3),
        );
        let pending_res = c
            .execute(
                ClientBatch::new(make_batch_item()).with_asynchronous_indicator(1),
                &limits,
            )
            .expect("pending ok");
        assert!(matches!(
            pending_res.get(0).unwrap().outcome(),
            crate::execute::ClientBatchOutcome::Pending(_)
        ));
        let poll_item =
            ClientBatchItem::poll(PollRequest::new(b"corr-kem").with_original_operation(op_code));
        assert!(c.execute(ClientBatch::new(poll_item), &limits).is_err());

        let pending2 = response(v3, op_code, 2, None, Some(b"corr-kem-2"), None);
        let good_poll = response(
            v3,
            op_code,
            0,
            None,
            None,
            Some(kem_payload_with(Value::identifier("out-1".to_owned()))),
        );
        let mut c = Client::for_test_with_configuration(
            LocalMultiExchangeTransport {
                responses: [pending2, good_poll].into(),
            },
            crate::execute::empty_test_configuration().with_protocol_version(v3),
        );
        let pending_res = c
            .execute(
                ClientBatch::new(make_batch_item()).with_asynchronous_indicator(1),
                &limits,
            )
            .expect("pending ok");
        assert!(matches!(
            pending_res.get(0).unwrap().outcome(),
            crate::execute::ClientBatchOutcome::Pending(_)
        ));
        let poll_item =
            ClientBatchItem::poll(PollRequest::new(b"corr-kem-2").with_original_operation(op_code));
        assert!(c.execute(ClientBatch::new(poll_item), &limits).is_ok());
    }

    // 2. Public PollResponse parser enforces versioned UID for Create (0x01), Activate (0x12), Destroy (0x14)
    let make_v3_msg = |op_code: u32, uid_val: Value| {
        let mut fields = Vec::new();
        if op_code == 0x01 {
            fields.push(test_item(0x0042_0057, Value::enumeration(2)));
        }
        fields.push(test_item(UID, uid_val));
        let raw = response(v3, op_code, 0, None, None, Some(test_structure(fields)));
        let item = kmipkit_ttlv::codec::decode_with_limits(&raw, &limits).expect("decode ttlv");
        let tree = item.with_value(|v| match v {
            kmipkit_ttlv::ValueView::Structure(s) => s.try_clone().expect("clone structure"),
            _ => panic!("expected response structure"),
        });
        ResponseMessage::try_from_ttlv(tree).expect("valid response message")
    };
    for op_code in [0x01_u32, 0x12_u32, 0x14_u32] {
        let bad_msg = make_v3_msg(op_code, Value::text_string("obj-1".to_owned()));
        let bad_item = bad_msg.batch_items().next().unwrap();
        assert!(
            PollResponse::try_from_polled_operation_item_for_operation(bad_item, Some(op_code))
                .is_err()
        );

        let good_msg = make_v3_msg(op_code, Value::identifier("obj-1".to_owned()));
        let good_item = good_msg.batch_items().next().unwrap();
        assert!(
            PollResponse::try_from_polled_operation_item_for_operation(good_item, Some(op_code))
                .is_ok()
        );
    }

    // Verify Create/Activate/Destroy in 2.0/2.1 reject Identifier and accept TextString
    for version in [ProtocolVersion::V2_0, ProtocolVersion::V2_1] {
        let make_req = |op_code: u32| -> ClientRequest {
            match op_code {
                0x01 => ClientRequest::Create(CreateRequest::new(
                    ObjectType::from_raw(2),
                    AttributeSet::new(),
                )),
                0x12 => ClientRequest::activate(ActivateRequest::new(Some(
                    UniqueIdentifier::TextString("obj-1".to_owned()),
                ))),
                _ => ClientRequest::destroy(DestroyRequest::new(Some(
                    UniqueIdentifier::TextString("obj-1".to_owned()),
                ))),
            }
        };
        for op_code in [0x01_u32, 0x12_u32, 0x14_u32] {
            let bad = response(
                version,
                op_code,
                0,
                None,
                None,
                Some(test_structure([test_item(
                    UID,
                    Value::identifier("obj-1".to_owned()),
                )])),
            );
            let (mut c, _, _) = client_for(fixture(bad));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );

            let mut good_fields = Vec::new();
            if op_code == 0x01 {
                good_fields.push(test_item(0x0042_0057, Value::enumeration(2)));
            }
            good_fields.push(test_item(UID, Value::text_string("obj-1".to_owned())));
            let good = response(
                version,
                op_code,
                0,
                None,
                None,
                Some(test_structure(good_fields)),
            );
            let (mut c, _, _) = client_for(fixture(good));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
            );
        }
    }
}

#[test]
fn pkcs11_interface_coherence_enforced_across_versions_and_poll() {
    use kmipkit_protocol::Pkcs11Request;

    let limits = CodecLimits::defaults();
    let pkcs11_payload = |iface: Option<&str>| {
        let mut items = Vec::new();
        if let Some(name) = iface {
            items.push(test_item(0x0042_0159, Value::text_string(name.to_owned())));
        }
        items.push(test_item(0x0042_015A, Value::enumeration(3)));
        items.push(test_item(0x0042_015D, Value::enumeration(0)));
        test_structure(items)
    };

    for version in VERSIONS {
        let req_vendor =
            || Pkcs11Request::with_function_code(3).with_interface_name("Vendor-P11".to_string());

        // Mismatched interface rejected
        let mismatch = response(
            version,
            0x33,
            0,
            None,
            None,
            Some(pkcs11_payload(Some("PKCS 11"))),
        );
        let (mut c, _, _) = client_for(fixture(mismatch));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::pkcs11(req_vendor())))
                    .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );

        // Omitted interface rejected when non-default requested
        let omitted = response(version, 0x33, 0, None, None, Some(pkcs11_payload(None)));
        let (mut c, _, _) = client_for(fixture(omitted));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::pkcs11(req_vendor())))
                    .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );

        // Empty interface rejected
        let empty = response(version, 0x33, 0, None, None, Some(pkcs11_payload(Some(""))));
        let (mut c, _, _) = client_for(fixture(empty));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::pkcs11(req_vendor())))
                    .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );

        // Matching interface accepted
        let matching = response(
            version,
            0x33,
            0,
            None,
            None,
            Some(pkcs11_payload(Some("Vendor-P11"))),
        );
        let (mut c, _, _) = client_for(fixture(matching));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::pkcs11(req_vendor())))
                    .with_protocol_version(version),
                &limits,
            )
            .is_ok()
        );

        // Poll path rejects mismatch
        let pending = response(version, 0x33, 2, None, Some(b"p11-corr"), None);
        let bad_poll = response(
            version,
            0x33,
            0,
            None,
            None,
            Some(pkcs11_payload(Some("Other"))),
        );
        let mut c = Client::for_test_with_configuration(
            LocalMultiExchangeTransport {
                responses: [pending, bad_poll].into(),
            },
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );
        let pending_res = c
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::pkcs11(req_vendor())))
                    .with_asynchronous_indicator(1),
                &limits,
            )
            .expect("pending ok");
        assert!(matches!(
            pending_res.get(0).unwrap().outcome(),
            crate::execute::ClientBatchOutcome::Pending(_)
        ));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::poll(
                    PollRequest::new(b"p11-corr").with_original_operation(0x33),
                )),
                &limits,
            )
            .is_err()
        );
    }
}

#[test]
fn get_and_export_wrapping_cryptographic_parameters_enforced() {
    use kmipkit_protocol::ExportRequest;

    let limits = CodecLimits::defaults();
    let wrap_payload = |version: ProtocolVersion, op_code: u32, resp_cp: Option<Structure>| {
        let mut wrap_data_items = vec![test_item(0x0042_009E, Value::enumeration(1))];
        let mut enc_info = vec![test_item(UID, encoded_identifier(version))];
        if let Some(cp) = resp_cp {
            enc_info.push(test_item(0x0042_002B, Value::structure(cp)));
        }
        wrap_data_items.push(test_item(
            0x0042_0036,
            Value::structure(test_structure(enc_info)),
        ));
        wrap_data_items.push(test_item(0x0042_00A3, Value::enumeration(2)));
        let key_block = test_structure([
            test_item(0x0042_0042, Value::enumeration(1)),
            test_item(0x0042_0045, Value::byte_string(vec![0xAA; 16])),
            test_item(0x0042_0028, Value::enumeration(3)),
            test_item(0x0042_002A, Value::integer(128)),
            test_item(
                0x0042_0046,
                Value::structure(test_structure(wrap_data_items)),
            ),
        ]);
        let mut items = vec![
            test_item(0x0042_0057, Value::enumeration(2)),
            test_item(
                UID,
                if version == ProtocolVersion::V3_0 {
                    Value::identifier("target-k".to_owned())
                } else {
                    Value::text_string("target-k".to_owned())
                },
            ),
        ];
        if op_code == 0x2B {
            items.push(test_item(0x0042_0125, Value::structure(Structure::new())));
        }
        items.push(test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(key_block),
            )])),
        ));
        test_structure(items)
    };

    for version in VERSIONS {
        let make_spec = || {
            let req_cp = test_structure([
                test_item(0x0042_0011, Value::enumeration(1)),
                test_item(0x0042_005F, Value::enumeration(3)),
            ]);
            let enc_info = test_structure([
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_002B, Value::structure(req_cp)),
            ]);
            test_structure([
                test_item(0x0042_009E, Value::enumeration(1)),
                test_item(0x0042_0036, Value::structure(enc_info)),
            ])
        };

        let make_req = |op_code: u32| -> ClientRequest {
            let uid = UniqueIdentifier::TextString("target-k".to_owned())
                .for_major_version(version.major());
            if op_code == 0x0A {
                ClientRequest::get(
                    GetRequest::new()
                        .with_unique_identifier(uid)
                        .with_key_wrapping_specification(make_spec()),
                )
            } else {
                ClientRequest::export(
                    ExportRequest::new()
                        .with_unique_identifier(uid)
                        .with_key_wrapping_specification(make_spec()),
                )
            }
        };

        for op_code in [0x0A_u32, 0x2B_u32] {
            // Contradicting Block Cipher Mode (ECB = 2 instead of CBC = 1) rejected
            let bad_mode = test_structure([
                test_item(0x0042_0011, Value::enumeration(2)),
                test_item(0x0042_005F, Value::enumeration(3)),
            ]);
            let (mut c, _, _) = client_for(fixture(response(
                version,
                op_code,
                0,
                None,
                None,
                Some(wrap_payload(version, op_code, Some(bad_mode))),
            )));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );

            // Missing Padding Method inside returned Cryptographic Parameters rejected
            let missing_pad = test_structure([test_item(0x0042_0011, Value::enumeration(1))]);
            let (mut c, _, _) = client_for(fixture(response(
                version,
                op_code,
                0,
                None,
                None,
                Some(wrap_payload(version, op_code, Some(missing_pad))),
            )));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );

            // Matching + extra non-contradicting field (Random IV = true) accepted
            let good_cp = test_structure([
                test_item(0x0042_0011, Value::enumeration(1)),
                test_item(0x0042_005F, Value::enumeration(3)),
                test_item(0x0042_0038, Value::enumeration(6)),
            ]);
            let (mut c, _, _) = client_for(fixture(response(
                version,
                op_code,
                0,
                None,
                None,
                Some(wrap_payload(version, op_code, Some(good_cp))),
            )));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
            );

            // Omitting Cryptographic Parameters in Key Wrapping Data still accepted (TC-WRAP-1/3)
            let (mut c, _, _) = client_for(fixture(response(
                version,
                op_code,
                0,
                None,
                None,
                Some(wrap_payload(version, op_code, None)),
            )));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
            );
        }
    }
}

#[test]
fn rust_fluent_pkcs11_direct_bytes_full_flow_across_versions() {
    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        let resp = |fn_code: u32, output: Option<Vec<u8>>| {
            let mut items = vec![
                test_item(0x0042_0159, Value::text_string("PKCS 11".to_owned())),
                test_item(0x0042_015A, Value::enumeration(fn_code)),
            ];
            if let Some(bytes) = output {
                items.push(test_item(0x0042_015C, Value::byte_string(bytes)));
            }
            items.push(test_item(0x0042_015D, Value::enumeration(0)));
            response(version, 0x33, 0, None, None, Some(test_structure(items)))
        };

        let mut client = Client::for_test_with_configuration(
            LocalMultiExchangeTransport {
                responses: [
                    resp(1, None),
                    resp(3, Some(vec![0x0A, 0x0B])),
                    resp(2, None),
                ]
                .into(),
            },
            crate::execute::empty_test_configuration().with_protocol_version(version),
        );

        let init_req = kmipkit_protocol::Pkcs11Request::with_function_code(0x0000_0001)
            .with_interface_name("PKCS 11".to_string())
            .with_input_parameter_bytes(SecretBytes::new(vec![0x01]))
            .into_ttlv_payload()
            .expect("payload ok");
        let has_flat_byte_string = init_req.view().children().iter().any(|item| {
            item.tag().raw() == 0x0042_015B
                && item.with_value(
                    |v| matches!(v, kmipkit_ttlv::ValueView::ByteString(b) if b == [0x01]),
                )
        });
        assert!(
            has_flat_byte_string,
            "0x42015B must be encoded as ByteString (0x08)"
        );

        client
            .request()
            .pkcs11_code(0x0000_0001)
            .interface_name("PKCS 11".to_string())
            .input_parameter_bytes(SecretBytes::new(vec![0x01]))
            .correlation_bytes(SecretBytes::new(vec![0x11, 0x22]))
            .execute(&limits)
            .expect("C_Initialize ok");

        let info_out = client
            .request()
            .pkcs11_code(0x0000_0003)
            .interface_name("PKCS 11".to_string())
            .execute(&limits)
            .expect("C_GetInfo ok");
        let p11 = info_out
            .outcome
            .response()
            .pkcs11()
            .expect("pkcs11 response");
        assert_eq!(
            p11.with_output_parameter_bytes(|b| b.to_vec()).as_deref(),
            Some([0x0A, 0x0B].as_slice())
        );

        client
            .request()
            .pkcs11_code(0x0000_0002)
            .interface_name("PKCS 11".to_string())
            .execute(&limits)
            .expect("C_Finalize ok");
    }
}

#[test]
fn get_and_export_eagerly_validate_managed_object_and_key_block_across_versions() {
    use kmipkit_protocol::{ExportRequest, ExportResponse, GetResponse, ResponseMessage};

    let limits = CodecLimits::defaults();

    let build_payload = |version: ProtocolVersion,
                         op_code: u32,
                         obj_type_raw: u32,
                         obj_item: kmipkit_ttlv::Item,
                         attrs_items: Vec<kmipkit_ttlv::Item>| {
        let mut fields = vec![
            test_item(0x0042_0057, Value::enumeration(obj_type_raw)),
            test_item(UID, encoded_identifier(version)),
        ];
        if op_code == 0x2B {
            fields.push(test_item(
                0x0042_0125,
                Value::structure(test_structure(attrs_items)),
            ));
        }
        fields.push(obj_item);
        test_structure(fields)
    };

    let make_req = |op_code: u32, version: ProtocolVersion| -> ClientRequest {
        let uid = identifier(version);
        if op_code == 0x0A {
            ClientRequest::get(GetRequest::new().with_unique_identifier(uid))
        } else {
            ClientRequest::export(ExportRequest::new().with_unique_identifier(uid))
        }
    };

    let parse_public = |raw: &[u8], op_code: u32| -> bool {
        let item = kmipkit_ttlv::codec::decode_with_limits(raw, &limits).expect("decode ttlv");
        let tree = item.with_value(|v| match v {
            kmipkit_ttlv::ValueView::Structure(s) => s.try_clone().expect("clone structure"),
            _ => panic!("expected response structure"),
        });
        let msg = ResponseMessage::try_from_ttlv(tree).expect("valid response message");
        let batch_item = msg.batch_items().next().unwrap();
        if op_code == 0x0A {
            GetResponse::try_from_response_item(batch_item).is_ok()
        } else {
            ExportResponse::try_from_response_item(batch_item).is_ok()
        }
    };

    for version in VERSIONS {
        for op_code in [0x0A_u32, 0x2B_u32] {
            // 1. Symmetric Key without Key Block -> rejected eagerly
            let sym_no_kb = response(
                version,
                op_code,
                0,
                None,
                None,
                Some(build_payload(
                    version,
                    op_code,
                    2,
                    test_item(0x0042_008F, Value::structure(Structure::new())),
                    vec![],
                )),
            );
            assert!(!parse_public(&sym_no_kb, op_code));
            let (mut c, _, _) = client_for(fixture(sym_no_kb));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code, version)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );

            // 2. Key Block with Cryptographic Algorithm as Integer (0x02) -> rejected eagerly
            let kb_bad_alg = test_structure([
                test_item(0x0042_0042, Value::enumeration(1)),
                test_item(0x0042_0028, Value::integer(3)),
                test_item(0x0042_002A, Value::integer(128)),
            ]);
            let bad_alg_bytes = response(
                version,
                op_code,
                0,
                None,
                None,
                Some(build_payload(
                    version,
                    op_code,
                    2,
                    test_item(
                        0x0042_008F,
                        Value::structure(test_structure([test_item(
                            0x0042_0040,
                            Value::structure(kb_bad_alg),
                        )])),
                    ),
                    vec![],
                )),
            );
            assert!(!parse_public(&bad_alg_bytes, op_code));
            let (mut c, _, _) = client_for(fixture(bad_alg_bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code, version)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );

            // 3. Certificate without Certificate Value -> rejected eagerly
            let bad_cert = response(
                version,
                op_code,
                0,
                None,
                None,
                Some(build_payload(
                    version,
                    op_code,
                    1,
                    test_item(
                        0x0042_0018,
                        Value::structure(test_structure([test_item(
                            0x0042_001D,
                            Value::enumeration(1),
                        )])),
                    ),
                    vec![],
                )),
            );
            assert!(!parse_public(&bad_cert, op_code));

            // 4. Opaque Object without Opaque Data Value -> rejected eagerly
            let bad_opaque = response(
                version,
                op_code,
                0,
                None,
                None,
                Some(build_payload(
                    version,
                    op_code,
                    8,
                    test_item(
                        0x0042_0058,
                        Value::structure(test_structure([test_item(
                            0x0042_005A,
                            Value::enumeration(1),
                        )])),
                    ),
                    vec![],
                )),
            );
            assert!(!parse_public(&bad_opaque, op_code));

            // 5. Positive control: Key Block with Cryptographic Algorithm = Enumeration(3), Length = Integer(128),
            //    and NO Key Value (MDO / destroyed Export) -> accepted!
            let kb_mdo = test_structure([
                test_item(0x0042_0042, Value::enumeration(1)),
                test_item(0x0042_0028, Value::enumeration(3)),
                test_item(0x0042_002A, Value::integer(128)),
            ]);
            let ok_mdo = response(
                version,
                op_code,
                0,
                None,
                None,
                Some(build_payload(
                    version,
                    op_code,
                    2,
                    test_item(
                        0x0042_008F,
                        Value::structure(test_structure([test_item(
                            0x0042_0040,
                            Value::structure(kb_mdo),
                        )])),
                    ),
                    vec![],
                )),
            );
            assert!(parse_public(&ok_mdo, op_code));
            let (mut c, _, _) = client_for(fixture(ok_mdo));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(make_req(op_code, version)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
            );
        }
    }
}

#[test]
fn export_get_attributes_and_key_value_attributes_enforce_strict_versioned_rules() {
    use kmipkit_protocol::{ExportRequest, GetAttributesRequest};

    let limits = CodecLimits::defaults();

    let valid_sym_key = || {
        test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure([
                    test_item(0x0042_0042, Value::enumeration(1)),
                    test_item(0x0042_0028, Value::enumeration(3)),
                    test_item(0x0042_002A, Value::integer(128)),
                ])),
            )])),
        )
    };

    let sym_key_with_kv_attrs = |kv_attrs: Vec<kmipkit_ttlv::Item>| {
        let kv = test_structure([
            test_item(0x0042_0043, Value::byte_string(vec![0xAA; 16])),
            test_item(0x0042_0125, Value::structure(test_structure(kv_attrs))),
        ]);
        test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure([
                    test_item(0x0042_0042, Value::enumeration(1)),
                    test_item(0x0042_0045, Value::structure(kv)),
                    test_item(0x0042_0028, Value::enumeration(3)),
                    test_item(0x0042_002A, Value::integer(128)),
                ])),
            )])),
        )
    };

    for version in VERSIONS {
        // 1. Export: Attributes with Cryptographic Algorithm as Integer -> rejected; Enumeration -> accepted
        for (alg_val, ok) in [(Value::integer(3), false), (Value::enumeration(3), true)] {
            let export_bytes = response(
                version,
                0x2B,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(0x0042_0057, Value::enumeration(2)),
                    test_item(UID, encoded_identifier(version)),
                    test_item(
                        0x0042_0125,
                        Value::structure(test_structure([test_item(0x0042_0028, alg_val)])),
                    ),
                    valid_sym_key(),
                ])),
            );
            let (mut c, _, _) = client_for(fixture(export_bytes));
            assert_eq!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::export(
                        ExportRequest::new().with_unique_identifier(identifier(version)),
                    )))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_ok(),
                ok
            );
        }

        // 2. Get Attributes (0x0B): Cryptographic Algorithm as Integer -> rejected; Enumeration -> accepted
        for (alg_val, ok) in [(Value::integer(3), false), (Value::enumeration(3), true)] {
            let ga_bytes = response(
                version,
                0x0B,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(UID, encoded_identifier(version)),
                    test_item(
                        0x0042_0125,
                        Value::structure(test_structure([test_item(0x0042_0028, alg_val)])),
                    ),
                ])),
            );
            let (mut c, _, _) = client_for(fixture(ga_bytes));
            assert_eq!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::get_attributes(
                        GetAttributesRequest::try_new(Some(OBJECT_ID.to_owned()), []).expect("req"),
                    )))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_ok(),
                ok
            );
        }

        // 3. Key Value -> Attributes inside Get: Cryptographic Algorithm as Integer -> rejected; Enumeration -> accepted
        for (alg_val, ok) in [(Value::integer(3), false), (Value::enumeration(3), true)] {
            let get_bytes = response(
                version,
                0x0A,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(0x0042_0057, Value::enumeration(2)),
                    test_item(UID, encoded_identifier(version)),
                    sym_key_with_kv_attrs(vec![test_item(0x0042_0028, alg_val)]),
                ])),
            );
            let (mut c, _, _) = client_for(fixture(get_bytes));
            assert_eq!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                        GetRequest::new().with_unique_identifier(identifier(version)),
                    )))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_ok(),
                ok
            );
        }
    }

    // 4. In 2.0 and 2.1, Export and Get Attributes reject Group Link (0x4201B3) and Reference/Identifier/NameReference
    for version in [ProtocolVersion::V2_0, ProtocolVersion::V2_1] {
        for bad_attr in [
            test_item(0x0042_01B3, Value::reference("grp-1".to_owned())),
            test_item(0x0042_01B3, Value::enumeration(1)),
            test_item(0x0042_0190, Value::reference("cert-1".to_owned())),
            test_item(UID, Value::reference("uid-1".to_owned())),
        ] {
            let export_bytes = response(
                version,
                0x2B,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(0x0042_0057, Value::enumeration(2)),
                    test_item(UID, encoded_identifier(version)),
                    test_item(0x0042_0125, Value::structure(test_structure([bad_attr]))),
                    valid_sym_key(),
                ])),
            );
            let (mut c, _, _) = client_for(fixture(export_bytes));
            assert!(
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::export(
                        ExportRequest::new().with_unique_identifier(identifier(version)),
                    )))
                    .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );
        }
    }
}

#[test]
fn workstreams_1_to_6_conformance_rules_across_versions() {
    use kmipkit_protocol::extension::{extension_information, with_tag, with_type};
    use kmipkit_protocol::server_to_client::{
        ServerCapabilities, ServerPutRequest, ServerQueryRequest, ServerQueryResponse,
    };
    use kmipkit_protocol::{
        AddAttributeRequest, AdjustAttributeRequest, AdjustmentType, AttributeReference,
        CreateSplitKeyRequest, CreateSplitKeyResponse, CurrentAttribute, DeleteAttributeRequest,
        ExportRequest, GetAttributeListRequest, GetAttributesRequest, KeyFormatType,
        ModifyAttributeRequest, NewAttribute, ObjectType, PollRequest, QueryFunction,
        RequestMessage, SetAttributeRequest, SplitKeyMethod,
    };
    use kmipkit_ttlv::ItemType;

    let limits = CodecLimits::defaults();

    // 1. Query Extension Map: 0x0C..=0x0E allowed in 3.0, rejected in 2.0/2.1
    let s2c_query_req = ServerQueryRequest::try_from_request_item(
        RequestMessage::try_from_ttlv(test_structure([
            test_item(
                0x0042_0077,
                Value::structure(test_structure([test_item(
                    0x0042_0069,
                    Value::structure(test_structure([
                        test_item(0x0042_006A, Value::integer(3)),
                        test_item(0x0042_006B, Value::integer(0)),
                    ])),
                )])),
            ),
            test_item(
                0x0042_000F,
                Value::structure(test_structure([
                    test_item(0x0042_005C, Value::enumeration(0x18)),
                    test_item(
                        0x0042_0079,
                        Value::structure(test_structure([test_item(
                            0x0042_0074,
                            Value::enumeration(QueryFunction::EXTENSION_MAP.raw()),
                        )])),
                    ),
                ])),
            ),
        ]))
        .unwrap()
        .batch_items()
        .next()
        .unwrap(),
    )
    .unwrap();
    for (item_type, ok_v2, ok_v3) in [
        (ItemType::Identifier, false, true),
        (ItemType::Reference, false, true),
        (ItemType::NameReference, false, true),
    ] {
        let mut caps = ServerCapabilities::new();
        let ext = with_type(
            with_tag(extension_information("ext-uid").unwrap(), 0x0054_0010).unwrap(),
            item_type,
        )
        .unwrap();
        caps.set_extension_information(vec![ext]);
        let s2c_resp = ServerQueryResponse::try_respond(&s2c_query_req, &caps).unwrap();
        assert_eq!(
            s2c_resp
                .to_ttlv_payload_for_version(ProtocolVersion::V2_1)
                .is_ok(),
            ok_v2
        );
        assert_eq!(
            s2c_resp
                .to_ttlv_payload_for_version(ProtocolVersion::V3_0)
                .is_ok(),
            ok_v3
        );
    }

    // 2. Create Split Key: request bounds + response count + uniqueness
    assert!(
        CreateSplitKeyRequest::new(
            ObjectType::from_raw(2),
            0,
            1,
            SplitKeyMethod::XOR,
            AttributeSet::new(),
        )
        .into_ttlv_payload()
        .is_err()
    );
    assert!(
        CreateSplitKeyRequest::new(
            ObjectType::from_raw(2),
            2,
            3,
            SplitKeyMethod::XOR,
            AttributeSet::new(),
        )
        .into_ttlv_payload()
        .is_err()
    );
    for version in VERSIONS {
        let uid_val = |s: &str| {
            if version.major() >= 3 {
                Value::identifier(s.to_owned())
            } else {
                Value::text_string(s.to_owned())
            }
        };
        let req = || {
            ClientRequest::CreateSplitKey(CreateSplitKeyRequest::new(
                ObjectType::from_raw(2),
                2,
                2,
                SplitKeyMethod::XOR,
                AttributeSet::new(),
            ))
        };
        // Duplicate UIDs rejected
        let dup_bytes = response(
            version,
            0x28,
            0,
            None,
            None,
            Some(test_structure([
                test_item(UID, uid_val("dup")),
                test_item(UID, uid_val("dup")),
            ])),
        );
        let (mut c, _, _) = client_for(fixture(dup_bytes));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(req())).with_protocol_version(version),
                &limits,
            )
            .is_err()
        );
        // Count mismatch (1 instead of 2) rejected
        let one_bytes = response(
            version,
            0x28,
            0,
            None,
            None,
            Some(test_structure([test_item(UID, uid_val("only-one"))])),
        );
        let (mut c, _, _) = client_for(fixture(one_bytes));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(req())).with_protocol_version(version),
                &limits,
            )
            .is_err()
        );
        // Exact 2 distinct UIDs accepted
        let ok_bytes = response(
            version,
            0x28,
            0,
            None,
            None,
            Some(test_structure([
                test_item(UID, uid_val("p1")),
                test_item(UID, uid_val("p2")),
            ])),
        );
        let (mut c, _, _) = client_for(fixture(ok_bytes));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(req())).with_protocol_version(version),
                &limits,
            )
            .is_ok()
        );
        let _ = CreateSplitKeyResponse::try_from_response_item;
    }

    // 3. KMIP 3.0 attribute ops with Reference / NameReference in single-item calls
    for uid in [
        UniqueIdentifier::Reference("ref-1".to_owned()),
        UniqueIdentifier::NameReference("name-1".to_owned()),
    ] {
        let vendor_attr = |val: i32| {
            test_item(
                0x0042_0008,
                Value::structure(test_structure([
                    test_item(0x0042_009D, Value::text_string("com.example".to_owned())),
                    test_item(0x0042_000A, Value::text_string("x-attr".to_owned())),
                    test_item(0x0042_000B, Value::integer(val)),
                ])),
            )
        };
        let attr_item = vendor_attr(1);
        let attr_item2 = vendor_attr(2);
        let attr_ref = AttributeReference::name("com.example", "x-attr");
        let len_ref = AttributeReference::tag(0x0042_002A);
        let single_reqs: Vec<ClientRequest> = vec![
            ClientRequest::AddAttribute(
                AddAttributeRequest::new(None, NewAttribute::new(attr_item.try_clone().unwrap()))
                    .with_unique_identifier(uid.clone()),
            ),
            ClientRequest::SetAttribute(
                SetAttributeRequest::new(None, NewAttribute::new(attr_item.try_clone().unwrap()))
                    .with_unique_identifier(uid.clone()),
            ),
            ClientRequest::DeleteAttribute(
                DeleteAttributeRequest::new(None, None, Some(attr_ref.clone()))
                    .with_unique_identifier(uid.clone()),
            ),
            ClientRequest::ModifyAttribute(
                ModifyAttributeRequest::new(
                    None,
                    Some(CurrentAttribute::new(attr_item)),
                    NewAttribute::new(attr_item2),
                )
                .with_unique_identifier(uid.clone()),
            ),
            ClientRequest::AdjustAttribute(
                AdjustAttributeRequest::new(
                    None,
                    attr_ref,
                    AdjustmentType::from_raw(1),
                    Some(Value::integer(1)),
                )
                .with_unique_identifier(uid.clone()),
            ),
            ClientRequest::GetAttributes(
                GetAttributesRequest::try_new(None, [len_ref])
                    .unwrap()
                    .with_unique_identifier(uid.clone()),
            ),
            ClientRequest::GetAttributeList(
                GetAttributeListRequest::new(None).with_unique_identifier(uid.clone()),
            ),
        ];
        for req in single_reqs {
            let op_code = req.operation();
            let payload = match op_code {
                0x0B => test_structure([
                    test_item(UID, Value::identifier("ref-1".to_owned())),
                    test_item(
                        0x0042_0125,
                        Value::structure(test_structure([test_item(
                            0x0042_002A,
                            Value::integer(128),
                        )])),
                    ),
                ]),
                0x0C => test_structure([
                    test_item(UID, Value::identifier("ref-1".to_owned())),
                    test_item(0x0042_013B, Value::enumeration(0x0042_002A)),
                ]),
                _ => test_structure([test_item(UID, Value::identifier("ref-1".to_owned()))]),
            };
            let ok_resp = response(ProtocolVersion::V3_0, op_code, 0, None, None, Some(payload));
            let (mut c, _, _) = client_for(fixture(ok_resp));
            let res = c.execute(
                ClientBatch::new(ClientBatchItem::new(req))
                    .with_protocol_version(ProtocolVersion::V3_0),
                &limits,
            );
            assert!(
                res.is_ok(),
                "op {op_code:#x} with {uid:?} should succeed in KMIP 3.0: {res:?}"
            );
        }
    }

    // 4. Get Attributes selection filtering (sync + Poll)
    for version in VERSIONS {
        let uid_v = || {
            if version.major() >= 3 {
                Value::identifier("k-ga".to_owned())
            } else {
                Value::text_string("k-ga".to_owned())
            }
        };
        let req = || {
            ClientRequest::GetAttributes(
                GetAttributesRequest::try_new(None, [AttributeReference::tag(0x0042_0028)])
                    .unwrap()
                    .with_unique_identifier(if version.major() >= 3 {
                        UniqueIdentifier::Identifier("k-ga".to_owned())
                    } else {
                        UniqueIdentifier::TextString("k-ga".to_owned())
                    }),
            )
        };
        let bad_ga = response(
            version,
            0x0B,
            0,
            None,
            None,
            Some(test_structure([
                test_item(UID, uid_v()),
                test_item(
                    0x0042_0125,
                    Value::structure(test_structure([
                        test_item(0x0042_0028, Value::enumeration(3)),
                        test_item(0x0042_002A, Value::integer(128)),
                    ])),
                ),
            ])),
        );
        let (mut c, _, _) = client_for(fixture(bad_ga));
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(req())).with_protocol_version(version),
                &limits,
            )
            .is_err()
        );
        let pending = response(version, 0x0B, 2, None, Some(b"corr-ga"), None);
        let poll_bad = response(
            version,
            0x0B,
            0,
            None,
            None,
            Some(test_structure([
                test_item(UID, uid_v()),
                test_item(
                    0x0042_0125,
                    Value::structure(test_structure([test_item(
                        0x0042_002A,
                        Value::integer(128),
                    )])),
                ),
            ])),
        );
        struct QueueTransport(std::collections::VecDeque<Vec<u8>>);
        impl kmipkit_transport::Transport for QueueTransport {
            fn exchange(
                &mut self,
                _request: &[u8],
                _max_response_bytes: usize,
            ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
            {
                let bytes = self.0.pop_front().unwrap();
                Ok(kmipkit_transport::TransportResponse::new(bytes))
            }
        }
        let mut c = Client::for_test(QueueTransport(std::collections::VecDeque::from([
            pending, poll_bad,
        ])));
        let r1 = c
            .execute(
                ClientBatch::new(ClientBatchItem::new(req()))
                    .with_asynchronous_indicator(1)
                    .with_protocol_version(version),
                &limits,
            )
            .unwrap();
        assert_eq!(r1.items[0].outcome.result().status().raw(), 2);
        assert!(
            c.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::Poll(PollRequest::new(
                    b"corr-ga"
                ),)))
                .with_protocol_version(version),
                &limits,
            )
            .is_err()
        );
    }

    // 5. Key Block Raw requires Cryptographic Algorithm & Length > 0, and AES bit/byte coherence
    let aes_mismatch = test_item(
        0x0042_008F,
        Value::structure(test_structure([test_item(
            0x0042_0040,
            Value::structure(test_structure([
                test_item(0x0042_0042, Value::enumeration(1)),
                test_item(
                    0x0042_0045,
                    Value::structure(test_structure([test_item(
                        0x0042_0043,
                        Value::byte_string(vec![0xAA; 15]),
                    )])),
                ),
                test_item(0x0042_0028, Value::enumeration(3)),
                test_item(0x0042_002A, Value::integer(128)),
            ])),
        )])),
    );
    assert!(
        ServerPutRequest::new(
            kmipkit_protocol::server_to_client::PutFunction::NEW,
            "put-bad-aes".to_owned(),
            None,
            aes_mismatch,
            None,
        )
        .to_ttlv_payload_for_version(ProtocolVersion::V2_1)
        .is_err()
    );

    // 6. Versioned Key Format Type: Seed Private Key (0x18) valid in 3.0, rejected in 2.1
    let seed_priv = test_item(
        0x0042_0064,
        Value::structure(test_structure([test_item(
            0x0042_0040,
            Value::structure(test_structure([
                test_item(0x0042_0042, Value::enumeration(0x18)),
                test_item(
                    0x0042_0045,
                    Value::structure(test_structure([test_item(
                        0x0042_0043,
                        Value::structure(test_structure([test_item(
                            0x0042_003F,
                            Value::byte_string(vec![0x55; 32]),
                        )])),
                    )])),
                ),
            ])),
        )])),
    );
    let put_seed = ServerPutRequest::new(
        kmipkit_protocol::server_to_client::PutFunction::NEW,
        "put-seed".to_owned(),
        None,
        seed_priv,
        None,
    );
    assert!(
        put_seed
            .to_ttlv_payload_for_version(ProtocolVersion::V2_1)
            .is_err()
    );
    assert!(
        put_seed
            .to_ttlv_payload_for_version(ProtocolVersion::V3_0)
            .is_ok()
    );
    let (mut c21, _, _) = client_for(fixture(vec![]));
    assert!(
        c21.execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::export(
                ExportRequest::new()
                    .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_owned()))
                    .with_key_format_type(KeyFormatType::from_raw(0x18)),
            )))
            .with_protocol_version(ProtocolVersion::V2_1),
            &limits,
        )
        .is_err()
    );
}

#[test]
fn raw_key_accepts_crypto_properties_in_key_value_attributes_and_enforces_hmac_and_parity_free_lengths()
 {
    use kmipkit_protocol::{ExportRequest, ServerPutRequest};

    let limits = CodecLimits::defaults();
    let uid_for = |version: ProtocolVersion| {
        if version == ProtocolVersion::V3_0 {
            test_item(0x0042_0094, Value::identifier("k-raw".to_owned()))
        } else {
            test_item(0x0042_0094, Value::text_string("k-raw".to_owned()))
        }
    };
    let req_uid_for = |version: ProtocolVersion| {
        if version == ProtocolVersion::V3_0 {
            UniqueIdentifier::Identifier("k-raw".to_owned())
        } else {
            UniqueIdentifier::TextString("k-raw".to_owned())
        }
    };
    let make_sym_key_kv_attrs = |alg: u32, bits: i32, bytes: Vec<u8>| {
        test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure([
                    test_item(0x0042_0042, Value::enumeration(1)),
                    test_item(
                        0x0042_0045,
                        Value::structure(test_structure([
                            test_item(0x0042_0043, Value::byte_string(bytes)),
                            test_item(
                                0x0042_0125,
                                Value::structure(test_structure([
                                    test_item(0x0042_0028, Value::enumeration(alg)),
                                    test_item(0x0042_002A, Value::integer(bits)),
                                ])),
                            ),
                        ])),
                    ),
                ])),
            )])),
        )
    };
    let make_sym_key_kb_and_kv =
        |kb_alg: u32, kb_bits: i32, kv_alg: u32, kv_bits: i32, bytes: Vec<u8>| {
            test_item(
                0x0042_008F,
                Value::structure(test_structure([test_item(
                    0x0042_0040,
                    Value::structure(test_structure([
                        test_item(0x0042_0042, Value::enumeration(1)),
                        test_item(
                            0x0042_0045,
                            Value::structure(test_structure([
                                test_item(0x0042_0043, Value::byte_string(bytes)),
                                test_item(
                                    0x0042_0125,
                                    Value::structure(test_structure([
                                        test_item(0x0042_0028, Value::enumeration(kv_alg)),
                                        test_item(0x0042_002A, Value::integer(kv_bits)),
                                    ])),
                                ),
                            ])),
                        ),
                        test_item(0x0042_0028, Value::enumeration(kb_alg)),
                        test_item(0x0042_002A, Value::integer(kb_bits)),
                    ])),
                )])),
            )
        };
    let make_sym_key_kb_only = |alg: u32, bits: i32, bytes: Vec<u8>| {
        test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure([
                    test_item(0x0042_0042, Value::enumeration(1)),
                    test_item(
                        0x0042_0045,
                        Value::structure(test_structure([test_item(
                            0x0042_0043,
                            Value::byte_string(bytes),
                        )])),
                    ),
                    test_item(0x0042_0028, Value::enumeration(alg)),
                    test_item(0x0042_002A, Value::integer(bits)),
                ])),
            )])),
        )
    };

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // 1. Positive regression: AES-128 Raw with CryptographicAlgorithm + Length only in KeyValue -> Attributes
        for op in [0x0A_u32, 0x2B_u32] {
            let mut fields = vec![
                test_item(0x0042_0057, Value::enumeration(2)),
                uid_for(version),
            ];
            if op == 0x2B {
                fields.push(test_item(0x0042_0125, Value::structure(test_structure([]))));
            }
            fields.push(make_sym_key_kv_attrs(3, 128, vec![0xAA; 16]));
            let resp = response(version, op, 0, None, None, Some(test_structure(fields)));
            let (mut client, _, _) = client_for(fixture(resp));
            let req = if op == 0x0A {
                ClientRequest::get(GetRequest::new().with_unique_identifier(req_uid_for(version)))
            } else {
                ClientRequest::export(
                    ExportRequest::new().with_unique_identifier(req_uid_for(version)),
                )
            };
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(req)).with_protocol_version(version),
                        &limits,
                    )
                    .is_ok(),
                "{version:?} op={op:#x} should accept AES Raw with attrs in KeyValue -> Attributes"
            );
        }

        // Put S2C positive regression
        let put_ok = ServerPutRequest::new(
            kmipkit_protocol::server_to_client::PutFunction::NEW,
            "k-raw".to_owned(),
            None,
            make_sym_key_kv_attrs(3, 128, vec![0xAA; 16]),
            None,
        );
        assert!(put_ok.to_ttlv_payload_for_version(version).is_ok());

        // 2. Contradictory metadata between KeyBlock and KeyValue -> Attributes must fail
        let put_contradict = ServerPutRequest::new(
            kmipkit_protocol::server_to_client::PutFunction::NEW,
            "k-raw".to_owned(),
            None,
            make_sym_key_kb_and_kv(3, 128, 3, 256, vec![0xAA; 16]),
            None,
        );
        assert!(put_contradict.to_ttlv_payload_for_version(version).is_err());

        // 3. HMAC-SHA256 (0x09) 16-byte declared as 256-bit must fail (both in KeyBlock and KeyValue -> Attributes)
        for bad_hmac in [
            make_sym_key_kb_only(0x09, 256, vec![0x11; 16]),
            make_sym_key_kv_attrs(0x09, 256, vec![0x11; 16]),
            make_sym_key_kv_attrs(0x1E, 256, vec![0x11; 16]), // ChaCha20Poly1305 mismatch
            make_sym_key_kb_only(0x19, 128, vec![0x11; 24]),  // Twofish mismatch
        ] {
            let resp = response(
                version,
                0x0A,
                0,
                None,
                None,
                Some(test_structure([
                    test_item(0x0042_0057, Value::enumeration(2)),
                    uid_for(version),
                    bad_hmac,
                ])),
            );
            let (mut client, _, _) = client_for(fixture(resp));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::get(
                            GetRequest::new().with_unique_identifier(req_uid_for(version)),
                        )))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );
        }

        // 4. Positive controls: HMAC-SHA256 16B/128b, 32B/256b, and DES (0x01) parity-tolerant
        for (alg, bits, bytes) in [
            (0x09_u32, 128_i32, vec![0x22_u8; 16]),
            (0x09_u32, 256_i32, vec![0x22_u8; 32]),
            (0x01_u32, 56_i32, vec![0x22_u8; 8]),
        ] {
            let put_pos = ServerPutRequest::new(
                kmipkit_protocol::server_to_client::PutFunction::NEW,
                "k-raw".to_owned(),
                None,
                make_sym_key_kv_attrs(alg, bits, bytes),
                None,
            );
            assert!(put_pos.to_ttlv_payload_for_version(version).is_ok());
        }
    }
}

#[test]
fn s2c_put_replace_preserves_v3_replaced_unique_identifier_and_query_notify_validate_inputs() {
    use kmipkit_protocol::{ServerNotifyRequest, ServerPutRequest};

    let valid_obj = test_item(
        0x0042_008F,
        Value::structure(test_structure([test_item(
            0x0042_0040,
            Value::structure(test_structure([test_item(
                0x0042_0042,
                Value::enumeration(2),
            )])),
        )])),
    );
    // Finding #4: Put Replace preserves Reference (0x0D), NameReference (0x0E), Identifier (0x0C) in 3.0 and rejects in 2.x
    for (uid, expected_type) in [
        (
            UniqueIdentifier::Reference("ref-target".to_owned()),
            kmipkit_ttlv::ItemType::Reference,
        ),
        (
            UniqueIdentifier::NameReference("name-target".to_owned()),
            kmipkit_ttlv::ItemType::NameReference,
        ),
        (
            UniqueIdentifier::Identifier("id-target".to_owned()),
            kmipkit_ttlv::ItemType::Identifier,
        ),
    ] {
        let put_req = ServerPutRequest::new(
            kmipkit_protocol::server_to_client::PutFunction::REPLACE,
            "new-obj".to_owned(),
            None,
            valid_obj.try_clone().unwrap(),
            None,
        )
        .with_replaced_unique_identifier_value(uid);
        let payload_v3 = put_req
            .to_ttlv_payload_for_version(ProtocolVersion::V3_0)
            .expect("KMIP 3.0 accepts discriminated Replaced Unique Identifier");
        let payload_view = payload_v3.view();
        let replaced_item = payload_view
            .children()
            .iter()
            .find(|c| c.tag().raw() == 0x0042_0076)
            .expect("Replaced Unique Identifier emitted");
        assert_eq!(replaced_item.item_type(), expected_type);
        assert!(
            put_req
                .to_ttlv_payload_for_version(ProtocolVersion::V2_1)
                .is_err()
        );
        assert!(
            put_req
                .to_ttlv_payload_for_version(ProtocolVersion::V2_0)
                .is_err()
        );
    }

    // Finding #6: S2C Query rejects C2S-only functions and accepts the 11 normative S2C functions
    for disallowed in [0x04_u32, 0x0D_u32, 0x0E_u32, 0x0F_u32] {
        let q = kmipkit_protocol::server_to_client::ServerQueryRequest::new(vec![
            kmipkit_protocol::QueryFunction::from_raw(disallowed),
        ]);
        assert!(q.to_ttlv_payload().is_err());
    }
    let valid_s2c_funcs: Vec<_> = [1_u32, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12]
        .into_iter()
        .map(kmipkit_protocol::QueryFunction::from_raw)
        .collect();
    assert!(
        kmipkit_protocol::server_to_client::ServerQueryRequest::new(valid_s2c_funcs)
            .to_ttlv_payload()
            .is_ok()
    );

    // Finding #7: S2C Notify validates AttributeReference before transmit
    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        let bad_empty_ref =
            ServerNotifyRequest::new("obj-1".to_owned(), None, vec![test_structure([])]);
        assert!(bad_empty_ref.to_ttlv_payload_for_version(version).is_err());

        let bad_tag_ref = ServerNotifyRequest::new("obj-1".to_owned(), None, Vec::new())
            .with_attribute_reference_items(vec![test_item(
                0x0042_013B,
                Value::enumeration(0x0042_0001), // Activation Date is valid; 0x0000_0001 is not
            )]);
        assert!(bad_tag_ref.to_ttlv_payload_for_version(version).is_ok());

        let bad_non_attr = ServerNotifyRequest::new("obj-1".to_owned(), None, Vec::new())
            .with_attribute_reference_items(vec![test_item(
                0x0042_013B,
                Value::enumeration(0x0000_0001),
            )]);
        assert!(bad_non_attr.to_ttlv_payload_for_version(version).is_err());

        let good_vendor_ref = ServerNotifyRequest::new(
            "obj-1".to_owned(),
            None,
            vec![test_structure([
                test_item(0x0042_009D, Value::text_string("Acme".to_owned())),
                test_item(0x0042_000A, Value::text_string("Label".to_owned())),
            ])],
        );
        assert!(good_vendor_ref.to_ttlv_payload_for_version(version).is_ok());
    }
}

#[test]
fn create_split_key_duplicate_detection_handles_positions_and_large_batches_linearly() {
    use kmipkit_protocol::{AttributeSet, CreateSplitKeyRequest, ObjectType};

    let limits = CodecLimits::new(16 * 1024 * 1024, 64, 400_000).unwrap();
    let version = ProtocolVersion::V3_0;
    let total = 20_000_usize;

    // 20,000 distinct UIDs in Ephemeral 3.0 mode
    let fields: Vec<_> = (0..total)
        .map(|i| test_item(0x0042_0094, Value::identifier(format!("uid-{i}"))))
        .collect();
    assert!(
        kmipkit_protocol::validate_ephemeral_response_identifiers_for_version(
            0x0000_0028,
            &fields,
            Some(version),
        )
    );

    // Duplicates at start, middle, and end in Ephemeral 3.0 mode
    for dup_idx in [1_usize, total / 2, total - 1] {
        let mut bad_fields: Vec<_> = (0..total)
            .map(|i| test_item(0x0042_0094, Value::identifier(format!("uid-{i}"))))
            .collect();
        bad_fields[dup_idx] = test_item(0x0042_0094, Value::identifier("uid-0".to_owned()));
        assert!(
            !kmipkit_protocol::validate_ephemeral_response_identifiers_for_version(
                0x0000_0028,
                &bad_fields,
                Some(version),
            )
        );
    }

    // 20,000 distinct UIDs in ordinary Create Split Key response
    let payload = test_structure(
        (0..total).map(|i| test_item(0x0042_0094, Value::identifier(format!("split-{i}")))),
    );
    let resp = response(version, 0x28, 0, None, None, Some(payload));
    let (mut client, _, _) = client_for(fixture(resp));
    let req = CreateSplitKeyRequest::new(
        ObjectType::from_raw(2),
        i32::try_from(total).unwrap(),
        2,
        kmipkit_protocol::SplitKeyMethod::XOR,
        AttributeSet::new(),
    );
    assert!(
        client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::CreateSplitKey(req)))
                    .with_protocol_version(version),
                &limits,
            )
            .is_ok()
    );
}

#[test]
fn cryptographic_algorithm_validation_enforces_version_and_rejects_unassigned_in_get_export_put_and_notify()
 {
    use kmipkit_protocol::{
        ExportRequest, ManagedObject, ObjectType, PutFunction, ServerNotifyRequest,
        ServerPutRequest,
    };
    use kmipkit_ttlv::Item;

    let limits = CodecLimits::defaults();

    let clone_structure = |s: &kmipkit_ttlv::Structure| -> kmipkit_ttlv::Structure {
        test_structure(s.view().children().iter().map(|c| c.try_clone().unwrap()))
    };

    let build_raw_aes_key_with_alg = |alg_raw: u32, in_kv_attrs: bool| -> Item {
        let key_bytes = vec![0x11u8; 16];
        let mut kv_children = vec![test_item(0x0042_0043, Value::byte_string(key_bytes))];
        if in_kv_attrs {
            kv_children.push(test_item(
                0x0042_0125,
                Value::structure(test_structure([
                    test_item(0x0042_0028, Value::enumeration(alg_raw)),
                    test_item(0x0042_002A, Value::integer(128)),
                ])),
            ));
        }
        let mut kb_children = vec![
            test_item(0x0042_0042, Value::enumeration(1)),
            test_item(0x0042_0045, Value::structure(test_structure(kv_children))),
        ];
        if !in_kv_attrs {
            kb_children.push(test_item(0x0042_0028, Value::enumeration(alg_raw)));
            kb_children.push(test_item(0x0042_002A, Value::integer(128)));
        }
        test_item(
            0x0042_008F,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure(kb_children)),
            )])),
        )
    };

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // 0x00000000 is unassigned in all versions (KeyBlock, KeyValue->Attributes, Attributes)
        for in_kv_attrs in [false, true] {
            let bad_obj = build_raw_aes_key_with_alg(0x0000_0000, in_kv_attrs);
            assert!(
                ManagedObject::try_from_item(ObjectType::from_raw(2), bad_obj.try_clone().unwrap())
                    .is_err()
            );

            // Get (sync)
            let uid_item = if version.major() >= 3 {
                test_item(0x0042_0094, Value::identifier("k-1".to_owned()))
            } else {
                test_item(0x0042_0094, Value::text_string("k-1".to_owned()))
            };
            let payload = test_structure([
                test_item(0x0042_0057, Value::enumeration(2)),
                uid_item.try_clone().unwrap(),
                bad_obj.try_clone().unwrap(),
            ]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x0A,
                0,
                None,
                None,
                Some(clone_structure(&payload)),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(
                            GetRequest::new().with_unique_identifier(UniqueIdentifier::TextString(
                                "k-1".to_owned(),
                            )),
                        )))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );

            // Export (sync)
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x2A,
                0,
                None,
                None,
                Some(payload),
            )));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::Export(
                            ExportRequest::new().with_unique_identifier(
                                UniqueIdentifier::TextString("k-1".to_owned()),
                            ),
                        )))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );

            // Put S2C
            let put =
                ServerPutRequest::new(PutFunction::NEW, "k-1".to_owned(), None, bad_obj, None);
            assert!(put.to_ttlv_payload_for_version(version).is_err());
        }

        // Attributes -> Cryptographic Algorithm = 0 in Put S2C and Notify S2C
        let bad_attrs = test_structure([
            test_item(0x0042_0048, Value::date_time(1_700_000_000)),
            test_item(0x0042_0028, Value::enumeration(0x0000_0000)),
        ]);
        let valid_obj = build_raw_aes_key_with_alg(3, false);
        assert!(
            ServerPutRequest::new(
                PutFunction::NEW,
                "k-1".to_owned(),
                None,
                valid_obj.try_clone().unwrap(),
                Some(clone_structure(&bad_attrs)),
            )
            .to_ttlv_payload_for_version(version)
            .is_err()
        );
        assert!(
            ServerNotifyRequest::new("k-1".to_owned(), Some(bad_attrs), Vec::new())
                .to_ttlv_payload_for_version(version)
                .is_err()
        );

        // Vendor extension range 0x8000_0000..=0x8FFF_FFFF is allowed in all versions
        let vendor_obj = build_raw_aes_key_with_alg(0x8000_0001, false);
        assert!(ManagedObject::try_from_item(ObjectType::from_raw(2), vendor_obj).is_ok());
    }

    // 0x0000_0039 (ML-KEM-512) rejected in 2.0/2.1, accepted in 3.0; 0x0000_005E rejected in 3.0
    let ml_kem_obj = test_item(
        0x0042_006D,
        Value::structure(test_structure([test_item(
            0x0042_0040,
            Value::structure(test_structure([
                test_item(0x0042_0042, Value::enumeration(1)),
                test_item(
                    0x0042_0045,
                    Value::structure(test_structure([test_item(
                        0x0042_0043,
                        Value::byte_string(vec![0xAB; 32]),
                    )])),
                ),
                test_item(0x0042_0028, Value::enumeration(0x0000_0039)),
                test_item(0x0042_002A, Value::integer(128)),
            ])),
        )])),
    );
    assert!(
        ServerPutRequest::new(
            PutFunction::NEW,
            "k-1".to_owned(),
            None,
            ml_kem_obj.try_clone().unwrap(),
            None,
        )
        .to_ttlv_payload_for_version(ProtocolVersion::V2_0)
        .is_err()
    );
    assert!(
        ServerPutRequest::new(
            PutFunction::NEW,
            "k-1".to_owned(),
            None,
            ml_kem_obj.try_clone().unwrap(),
            None,
        )
        .to_ttlv_payload_for_version(ProtocolVersion::V2_1)
        .is_err()
    );
    let put_v3_ml_kem =
        ServerPutRequest::new(PutFunction::NEW, "k-1".to_owned(), None, ml_kem_obj, None)
            .to_ttlv_payload_for_version(ProtocolVersion::V3_0)
            .unwrap();
    assert!(!put_v3_ml_kem.view().children().is_empty());

    let unassigned_v3 = build_raw_aes_key_with_alg(0x0000_005E, false);
    assert!(ManagedObject::try_from_item(ObjectType::from_raw(2), unassigned_v3).is_err());
}

#[test]
fn des_and_3des_raw_key_length_validation_enforces_parity_bounds_across_versions() {
    use kmipkit_protocol::{
        ExportRequest, ManagedObject, ObjectType, PutFunction, ServerPutRequest,
    };
    use kmipkit_ttlv::Item;

    let limits = CodecLimits::defaults();

    let clone_structure = |s: &kmipkit_ttlv::Structure| -> kmipkit_ttlv::Structure {
        test_structure(s.view().children().iter().map(|c| c.try_clone().unwrap()))
    };

    let build_sym_key =
        |alg_raw: u32, declared_bits: i32, bytes_len: usize, in_kv_attrs: bool| -> Item {
            let mut kv_children = vec![test_item(
                0x0042_0043,
                Value::byte_string(vec![0x22u8; bytes_len]),
            )];
            if in_kv_attrs {
                kv_children.push(test_item(
                    0x0042_0125,
                    Value::structure(test_structure([
                        test_item(0x0042_0028, Value::enumeration(alg_raw)),
                        test_item(0x0042_002A, Value::integer(declared_bits)),
                    ])),
                ));
            }
            let mut kb_children = vec![
                test_item(0x0042_0042, Value::enumeration(1)),
                test_item(0x0042_0045, Value::structure(test_structure(kv_children))),
            ];
            if !in_kv_attrs {
                kb_children.push(test_item(0x0042_0028, Value::enumeration(alg_raw)));
                kb_children.push(test_item(0x0042_002A, Value::integer(declared_bits)));
            }
            test_item(
                0x0042_008F,
                Value::structure(test_structure([test_item(
                    0x0042_0040,
                    Value::structure(test_structure(kb_children)),
                )])),
            )
        };

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // Negative: DES 8 bytes with 128 or 192 bits, or 16 bytes with 64 bits
        for (alg_raw, bits, len) in [
            (1u32, 128i32, 8usize),
            (1, 192, 8),
            (1, 64, 16),
            (2, 168, 16),
            (2, 192, 16),
            (2, 256, 16),
            (2, 112, 24),
            (2, 128, 24),
            (2, 256, 24),
        ] {
            for in_kv_attrs in [false, true] {
                let bad_obj = build_sym_key(alg_raw, bits, len, in_kv_attrs);
                assert!(
                    ManagedObject::try_from_item(
                        ObjectType::from_raw(2),
                        bad_obj.try_clone().unwrap()
                    )
                    .is_err()
                );

                // Get & Export
                let uid_item = if version.major() >= 3 {
                    test_item(0x0042_0094, Value::identifier("k-des".to_owned()))
                } else {
                    test_item(0x0042_0094, Value::text_string("k-des".to_owned()))
                };
                let payload = test_structure([
                    test_item(0x0042_0057, Value::enumeration(2)),
                    uid_item,
                    bad_obj.try_clone().unwrap(),
                ]);
                let (mut get_client, _, _) = client_for(fixture(response(
                    version,
                    0x0A,
                    0,
                    None,
                    None,
                    Some(clone_structure(&payload)),
                )));
                assert!(
                    get_client
                        .execute(
                            ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(
                                GetRequest::new().with_unique_identifier(
                                    UniqueIdentifier::TextString("k-des".to_owned()),
                                ),
                            )))
                            .with_protocol_version(version),
                            &limits,
                        )
                        .is_err()
                );
                let (mut export_client, _, _) = client_for(fixture(response(
                    version,
                    0x2A,
                    0,
                    None,
                    None,
                    Some(payload),
                )));
                assert!(
                    export_client
                        .execute(
                            ClientBatch::new(ClientBatchItem::new(ClientRequest::Export(
                                ExportRequest::new().with_unique_identifier(
                                    UniqueIdentifier::TextString("k-des".to_owned()),
                                ),
                            )))
                            .with_protocol_version(version),
                            &limits,
                        )
                        .is_err()
                );

                // Put S2C
                assert!(
                    ServerPutRequest::new(
                        PutFunction::NEW,
                        "k-des".to_owned(),
                        None,
                        bad_obj,
                        None
                    )
                    .to_ttlv_payload_for_version(version)
                    .is_err()
                );
            }
        }

        // Positive controls: DES 8 bytes (56, 64), 3DES 16 bytes (112, 128), 3DES 24 bytes (168, 192)
        for (alg_raw, bits, len) in [
            (1u32, 56i32, 8usize),
            (1, 64, 8),
            (2, 112, 16),
            (2, 128, 16),
            (2, 168, 24),
            (2, 192, 24),
        ] {
            let good_obj = build_sym_key(alg_raw, bits, len, true);
            assert!(
                ManagedObject::try_from_item(
                    ObjectType::from_raw(2),
                    good_obj.try_clone().unwrap()
                )
                .is_ok()
            );
            assert!(
                ServerPutRequest::new(PutFunction::NEW, "k-des".to_owned(), None, good_obj, None)
                    .to_ttlv_payload_for_version(version)
                    .is_ok()
            );
        }
    }
}

#[test]
fn s2c_notify_uid_variants_last_change_date_and_empty_query_are_enforced_across_versions() {
    use kmipkit_protocol::{ServerNotifyRequest, ServerQueryRequest};
    use kmipkit_ttlv::ItemType;

    let clone_structure = |s: &kmipkit_ttlv::Structure| -> kmipkit_ttlv::Structure {
        test_structure(s.view().children().iter().map(|c| c.try_clone().unwrap()))
    };

    // 1. Empty S2C Query rejected
    assert!(
        ServerQueryRequest::new(Vec::new())
            .to_ttlv_payload()
            .is_err()
    );

    // 2. Notify UID variants in 3.0 vs 2.0/2.1
    for (uid_val, expected_item_type) in [
        (
            UniqueIdentifier::Identifier("id-1".to_owned()),
            ItemType::Identifier,
        ),
        (
            UniqueIdentifier::Reference("ref-1".to_owned()),
            ItemType::Reference,
        ),
        (
            UniqueIdentifier::NameReference("name-1".to_owned()),
            ItemType::NameReference,
        ),
    ] {
        let req = ServerNotifyRequest::new("fallback".to_owned(), None, Vec::new())
            .with_unique_identifier_value(uid_val);
        let payload_v3 = req
            .to_ttlv_payload_for_version(ProtocolVersion::V3_0)
            .expect("v3 Notify accepts Identifier/Reference/NameReference");
        let payload_v3_view = payload_v3.view();
        let uid_field = payload_v3_view
            .children()
            .iter()
            .find(|c| c.tag().raw() == 0x0042_0094)
            .expect("UniqueIdentifier present");
        assert_eq!(uid_field.item_type(), expected_item_type);
        assert!(
            req.to_ttlv_payload_for_version(ProtocolVersion::V2_0)
                .is_err()
        );
        assert!(
            req.to_ttlv_payload_for_version(ProtocolVersion::V2_1)
                .is_err()
        );
    }

    // 3. Notify with Attributes requires Last Change Date in emitter and dispatcher
    let attrs_without_lcd = test_structure([test_item(
        0x0042_0053,
        Value::structure(test_structure([test_item(
            0x0042_0055,
            Value::text_string("n1".to_owned()),
        )])),
    )]);
    let attrs_with_lcd = test_structure([
        test_item(0x0042_0048, Value::date_time(1_700_000_000)),
        test_item(
            0x0042_0053,
            Value::structure(test_structure([test_item(
                0x0042_0055,
                Value::text_string("n1".to_owned()),
            )])),
        ),
    ]);
    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        assert!(
            ServerNotifyRequest::new(
                "obj-1".to_owned(),
                Some(clone_structure(&attrs_without_lcd)),
                Vec::new()
            )
            .to_ttlv_payload_for_version(version)
            .is_err()
        );
        assert!(
            ServerNotifyRequest::new(
                "obj-1".to_owned(),
                Some(clone_structure(&attrs_with_lcd)),
                Vec::new()
            )
            .to_ttlv_payload_for_version(version)
            .is_ok()
        );
        // Without Attributes (only Attribute Reference) remains allowed
        assert!(
            ServerNotifyRequest::new("obj-1".to_owned(), None, Vec::new())
                .with_attribute_reference_items(vec![test_item(
                    0x0042_013B,
                    Value::enumeration(0x0042_0001)
                )])
                .to_ttlv_payload_for_version(version)
                .is_ok()
        );
    }
}

#[test]
fn outbound_cryptographic_parameters_and_algorithms_reject_unassigned_before_send() {
    use kmipkit_protocol::{CreateRequest, DecryptRequest, MacRequest, ObjectType, SignRequest};

    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        // 1. CryptographicAlgorithm unassigned in all versions (0x0000_0000, 0x0000_005E)
        // and v3-only (0x0000_0039) in v2.0/v2.1
        let mut invalid_algs = vec![0x0000_0000u32, 0x0000_005Eu32];
        if version != ProtocolVersion::V3_0 {
            invalid_algs.push(0x0000_0039);
        }

        for alg in invalid_algs {
            let (mut client, _, _) = client_for(fixture(Vec::new()));
            let enc = EncryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(
                    b"plaintext".to_vec(),
                ))),
            )
            .with_cryptographic_parameters(test_structure([test_item(
                0x0042_0028,
                Value::enumeration(alg),
            )]));
            let err = client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Encrypt(enc)))
                        .with_protocol_version(version),
                    &limits,
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::ClientError::Validation {
                        delivery_state: RequestDeliveryState::NotSent,
                        ..
                    }
                ),
                "Encrypt should reject unassigned alg {alg:#x} before send in {version:?}: {err:?}"
            );

            let (mut client, _, _) = client_for(fixture(Vec::new()));
            let dec = DecryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(
                    b"ciphertext".to_vec(),
                ))),
            )
            .with_cryptographic_parameters(test_structure([test_item(
                0x0042_0028,
                Value::enumeration(alg),
            )]));
            let err = client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Decrypt(dec)))
                        .with_protocol_version(version),
                    &limits,
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::ClientError::Validation {
                        delivery_state: RequestDeliveryState::NotSent,
                        ..
                    }
                ),
                "Decrypt should reject unassigned alg {alg:#x} before send in {version:?}: {err:?}"
            );

            let (mut client, _, _) = client_for(fixture(Vec::new()));
            let sign = SignRequest::new()
                .with_unique_identifier(identifier(version))
                .with_data(OperationData::ByteString(SecretBytes::new(b"msg".to_vec())))
                .with_cryptographic_parameters(test_structure([test_item(
                    0x0042_0028,
                    Value::enumeration(alg),
                )]));
            let err = client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Sign(sign)))
                        .with_protocol_version(version),
                    &limits,
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::ClientError::Validation {
                        delivery_state: RequestDeliveryState::NotSent,
                        ..
                    }
                ),
                "Sign should reject unassigned alg {alg:#x} before send in {version:?}: {err:?}"
            );

            let (mut client, _, _) = client_for(fixture(Vec::new()));
            let mac = MacRequest::new()
                .with_unique_identifier(identifier(version))
                .with_data(OperationData::ByteString(SecretBytes::new(b"msg".to_vec())))
                .with_cryptographic_parameters(test_structure([test_item(
                    0x0042_0028,
                    Value::enumeration(alg),
                )]));
            let err = client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Mac(mac)))
                        .with_protocol_version(version),
                    &limits,
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::ClientError::Validation {
                        delivery_state: RequestDeliveryState::NotSent,
                        ..
                    }
                ),
                "MAC should reject unassigned alg {alg:#x} before send in {version:?}: {err:?}"
            );
        }

        // 2. Other CryptographicParameters enum fields
        let invalid_param_fields = [
            (0x0042_0011u32, 0u32),    // BlockCipherMode = 0
            (0x0042_0011u32, 0x13u32), // BlockCipherMode unassigned
            (0x0042_005Fu32, 0u32),    // PaddingMethod = 0
            (0x0042_005Fu32, 0x0Bu32), // PaddingMethod unassigned
            (0x0042_0038u32, 0u32),    // HashingAlgorithm = 0
            (0x0042_0038u32, 0x12u32), // HashingAlgorithm unassigned
            (0x0042_0083u32, 0u32),    // KeyRoleType = 0
            (0x0042_0083u32, 0x19u32), // KeyRoleType unassigned
            (0x0042_00AEu32, 0u32),    // DigitalSignatureAlgorithm = 0
            (0x0042_00AEu32, 0x14u32), // DigitalSignatureAlgorithm unassigned
            (0x0042_0101u32, 0u32),    // MaskGenerator = 0
            (0x0042_0101u32, 2u32),    // MaskGenerator unassigned
            (0x0042_0102u32, 0u32),    // MaskGeneratorHashingAlgorithm = 0
            (0x0042_0102u32, 0x12u32), // MaskGeneratorHashingAlgorithm unassigned
        ];
        for (tag, val) in invalid_param_fields {
            let crypto_params = test_structure([test_item(tag, Value::enumeration(val))]);
            let (mut client, _, _) = client_for(fixture(Vec::new()));
            let enc = EncryptRequest::new(
                Some(identifier(version)),
                Some(OperationData::ByteString(SecretBytes::new(
                    b"plaintext".to_vec(),
                ))),
            )
            .with_cryptographic_parameters(crypto_params);
            let err = client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Encrypt(enc)))
                        .with_protocol_version(version),
                    &limits,
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::ClientError::Validation {
                        delivery_state: RequestDeliveryState::NotSent,
                        ..
                    }
                ),
                "Encrypt should reject tag {tag:#x} val {val:#x} before send in {version:?}: {err:?}"
            );
        }

        // 3. Create with Attributes -> CryptographicParameters unassigned alg / non-positive length
        let bad_attrs = AttributeSet::try_new([test_item(
            0x0042_002B,
            Value::structure(test_structure([test_item(
                0x0042_0028,
                Value::enumeration(0x0000_005E),
            )])),
        )])
        .unwrap();
        let (mut client, _, _) = client_for(fixture(Vec::new()));
        let create = CreateRequest::new(ObjectType::from_raw(2), bad_attrs);
        let err = client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::Create(create)))
                    .with_protocol_version(version),
                &limits,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            crate::ClientError::Validation {
                delivery_state: RequestDeliveryState::NotSent,
                ..
            }
        ));

        let bad_len_attrs =
            AttributeSet::try_new([test_item(0x0042_002A, Value::integer(0))]).unwrap();
        let (mut client, _, _) = client_for(fixture(Vec::new()));
        let create = CreateRequest::new(ObjectType::from_raw(2), bad_len_attrs);
        let err = client
            .execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::Create(create)))
                    .with_protocol_version(version),
                &limits,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            crate::ClientError::Validation {
                delivery_state: RequestDeliveryState::NotSent,
                ..
            }
        ));
    }

    // 4. Positive controls: valid per-version and vendor extension (0x8000_0001)
    for (version, alg) in [
        (ProtocolVersion::V2_0, 0x0000_0003u32),
        (ProtocolVersion::V2_1, 0x8000_0001u32),
        (ProtocolVersion::V3_0, 0x0000_0039u32),
    ] {
        let resp_payload = test_structure([
            test_item(UID, encoded_identifier(version)),
            test_item(0x0042_00C2, Value::byte_string(b"ct".to_vec())),
        ]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x0000_001F,
            0,
            None,
            None,
            Some(resp_payload),
        )));
        let enc = EncryptRequest::new(
            Some(identifier(version)),
            Some(OperationData::ByteString(SecretBytes::new(b"pt".to_vec()))),
        )
        .with_cryptographic_parameters(test_structure([test_item(
            0x0042_0028,
            Value::enumeration(alg),
        )]));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Encrypt(enc)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok(),
            "valid alg {alg:#x} in {version:?} should succeed"
        );
    }
}

#[test]
fn cryptographic_length_non_positive_rejected_across_objects_and_attributes() {
    use kmipkit_protocol::ExportRequest;

    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        for bad_len in [-128i32, 0i32] {
            // 1. Opaque KeyFormatType (0x02) with CryptographicLength <= 0 in Get & Export
            let opaque_bad_kb = test_structure([
                test_item(0x0042_0042, Value::enumeration(2)), // Opaque
                test_item(0x0042_0045, Value::byte_string(vec![0xAA; 16])),
                test_item(0x0042_0028, Value::enumeration(3)), // AES
                test_item(0x0042_002A, Value::integer(bad_len)),
            ]);
            let sym_bad = test_item(0x0042_008F, Value::structure(opaque_bad_kb));
            let get_payload = test_structure([
                test_item(0x0042_0057, Value::enumeration(2)),
                test_item(UID, encoded_identifier(version)),
                sym_bad.try_clone().unwrap(),
            ]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x0000_000A,
                0,
                None,
                None,
                Some(get_payload),
            )));
            let get_req = GetRequest::new().with_unique_identifier(identifier(version));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err(),
                "Get Opaque CryptographicLength={bad_len} should fail"
            );

            let export_payload = test_structure([
                test_item(0x0042_0057, Value::enumeration(2)),
                test_item(UID, encoded_identifier(version)),
                sym_bad,
            ]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x0000_002A,
                0,
                None,
                None,
                Some(export_payload),
            )));
            let export_req = ExportRequest::new().with_unique_identifier(identifier(version));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::Export(export_req)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err(),
                "Export Opaque CryptographicLength={bad_len} should fail"
            );

            // 2. Raw key with CryptographicLength <= 0 inside KeyValue -> Attributes
            let raw_kv_bad = test_structure([
                test_item(0x0042_0042, Value::enumeration(1)), // Raw
                test_item(
                    0x0042_0045,
                    Value::structure(test_structure([
                        test_item(
                            0x0042_0043,
                            Value::structure(test_structure([test_item(
                                0x0042_003F,
                                Value::byte_string(vec![0x11; 16]),
                            )])),
                        ),
                        test_item(
                            0x0042_0008,
                            Value::structure(test_structure([
                                test_item(0x0042_0028, Value::enumeration(3)),
                                test_item(0x0042_002A, Value::integer(bad_len)),
                            ])),
                        ),
                    ])),
                ),
            ]);
            let get_raw_payload = test_structure([
                test_item(0x0042_0057, Value::enumeration(2)),
                test_item(UID, encoded_identifier(version)),
                test_item(0x0042_008F, Value::structure(raw_kv_bad)),
            ]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x0000_000A,
                0,
                None,
                None,
                Some(get_raw_payload),
            )));
            let get_req = GetRequest::new().with_unique_identifier(identifier(version));
            assert!(
                client
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
                            .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );
        }

        // 3. Positive control: OpaqueObject without CryptographicLength succeeds
        let opaque_obj = test_item(
            0x0042_005B,
            Value::structure(test_structure([
                test_item(0x0042_0059, Value::enumeration(0x8000_0001)),
                test_item(0x0042_005A, Value::byte_string(vec![0xAA; 16])),
            ])),
        );
        let get_ok_payload = test_structure([
            test_item(0x0042_0057, Value::enumeration(8)),
            test_item(UID, encoded_identifier(version)),
            opaque_obj,
        ]);
        let (mut client, _, _) = client_for(fixture(response(
            version,
            0x0000_000A,
            0,
            None,
            None,
            Some(get_ok_payload),
        )));
        let get_req = GetRequest::new().with_unique_identifier(identifier(version));
        assert!(
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_ok()
        );
    }
}

#[test]
fn chacha20_poly1305_requires_256_bit_key_length() {
    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        // ChaCha20 (0x1C), Poly1305 (0x1D), ChaCha20Poly1305 (0x1E)
        for alg in [0x1Cu32, 0x1Du32, 0x1Eu32] {
            for (bad_bits, bad_bytes) in [(128i32, 16usize), (192i32, 24usize)] {
                let kb = test_structure([
                    test_item(0x0042_0042, Value::enumeration(1)),
                    test_item(
                        0x0042_0045,
                        Value::structure(test_structure([test_item(
                            0x0042_0043,
                            Value::byte_string(vec![0x33; bad_bytes]),
                        )])),
                    ),
                    test_item(0x0042_0028, Value::enumeration(alg)),
                    test_item(0x0042_002A, Value::integer(bad_bits)),
                ]);
                let payload = test_structure([
                    test_item(0x0042_0057, Value::enumeration(2)),
                    test_item(UID, encoded_identifier(version)),
                    test_item(
                        0x0042_008F,
                        Value::structure(test_structure([test_item(
                            0x0042_0040,
                            Value::structure(kb),
                        )])),
                    ),
                ]);
                let (mut client, _, _) = client_for(fixture(response(
                    version,
                    0x0000_000A,
                    0,
                    None,
                    None,
                    Some(payload),
                )));
                let get_req = GetRequest::new().with_unique_identifier(identifier(version));
                assert!(
                    client
                        .execute(
                            ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
                                .with_protocol_version(version),
                            &limits,
                        )
                        .is_err(),
                    "alg {alg:#x} with {bad_bits} bits should fail"
                );
            }

            // 256-bit / 32 bytes passes
            let kb_ok = test_structure([
                test_item(0x0042_0042, Value::enumeration(1)),
                test_item(
                    0x0042_0045,
                    Value::structure(test_structure([test_item(
                        0x0042_0043,
                        Value::byte_string(vec![0x33; 32]),
                    )])),
                ),
                test_item(0x0042_0028, Value::enumeration(alg)),
                test_item(0x0042_002A, Value::integer(256)),
            ]);
            let payload_ok = test_structure([
                test_item(0x0042_0057, Value::enumeration(2)),
                test_item(UID, encoded_identifier(version)),
                test_item(
                    0x0042_008F,
                    Value::structure(test_structure([test_item(
                        0x0042_0040,
                        Value::structure(kb_ok),
                    )])),
                ),
            ]);
            let (mut client, _, _) = client_for(fixture(response(
                version,
                0x0000_000A,
                0,
                None,
                None,
                Some(payload_ok),
            )));
            let get_req = GetRequest::new().with_unique_identifier(identifier(version));
            client
                .execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
                        .with_protocol_version(version),
                    &limits,
                )
                .unwrap_or_else(|e| panic!("alg {alg:#x} with 256 bits should succeed: {e:?}"));
        }
    }
}

#[test]
fn c2s_operation_undone_requires_undo_batch_with_operation_failed() {
    use kmipkit_protocol::ProtocolErrorKind;

    fn ping_response_with_items(
        version: ProtocolVersion,
        batch_items: Vec<kmipkit_ttlv::Item>,
    ) -> Vec<u8> {
        let mut header_fields = vec![
            test_item(
                0x0042_0069,
                Value::structure(test_structure([
                    test_item(0x0042_006A, Value::integer(i32::from(version.major()))),
                    test_item(0x0042_006B, Value::integer(i32::from(version.minor()))),
                ])),
            ),
            test_item(0x0042_0092, Value::date_time(1)),
        ];
        if version != ProtocolVersion::V3_0 {
            header_fields.push(test_item(
                0x0042_000D,
                Value::integer(batch_items.len() as i32),
            ));
        }
        let mut children = vec![test_item(
            0x0042_007A,
            Value::structure(test_structure(header_fields)),
        )];
        children.extend(batch_items);
        let limits = CodecLimits::defaults();
        crate::execute::encode_message_for_test(test_structure(children), &limits).unwrap()
    }

    fn query_result_item(status: u32, batch_id: Option<&[u8]>) -> kmipkit_ttlv::Item {
        let mut fields = vec![test_item(0x0042_005C, Value::enumeration(0x18))];
        if let Some(id) = batch_id {
            fields.push(test_item(0x0042_0093, Value::byte_string(id.to_vec())));
        }
        fields.push(test_item(0x0042_007F, Value::enumeration(status)));
        if status == 1 {
            fields.push(test_item(0x0042_007E, Value::enumeration(1)));
        } else if status == 0 {
            fields.push(test_item(
                0x0042_007C,
                Value::structure(test_structure([test_item(
                    0x0042_005C,
                    Value::enumeration(0x18),
                )])),
            ));
        }
        test_item(0x0042_000F, Value::structure(test_structure(fields)))
    }

    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        let make_query = |id: Option<&[u8]>| {
            let item = ClientBatchItem::new(ClientRequest::Query(QueryRequest::new(vec![
                QueryFunction::OPERATIONS,
            ])));
            if let Some(id_bytes) = id {
                item.with_unique_batch_item_id(id_bytes.to_vec())
            } else {
                item
            }
        };

        // 1. Single-item response with OperationUndone (3) -> rejected with InvalidValue
        let single_undone = ping_response_with_items(version, vec![query_result_item(3, None)]);
        let (mut client, _, _) = client_for(fixture(single_undone));
        let err = client
            .execute(
                ClientBatch::new(make_query(None)).with_protocol_version(version),
                &limits,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::ClientError::Protocol { ref error, .. }
                    if error.kind() == ProtocolErrorKind::InvalidValue
            ),
            "single OperationUndone should fail with InvalidValue: {err:?}"
        );

        let id1: Option<&[u8]> = if version == ProtocolVersion::V3_0 {
            None
        } else {
            Some(&[1])
        };
        let id2: Option<&[u8]> = if version == ProtocolVersion::V3_0 {
            None
        } else {
            Some(&[2])
        };

        // 2. Multi-item non-Undo (Continue = 1) with OperationUndone -> rejected with InvalidValue
        let mut batch_continue = ClientBatch::new(make_query(id1))
            .with_protocol_version(version)
            .with_batch_error_continuation_option(1);
        batch_continue.push(make_query(id2));
        let resp_continue = ping_response_with_items(
            version,
            vec![query_result_item(1, id1), query_result_item(3, id2)],
        );
        let (mut client, _, _) = client_for(fixture(resp_continue));
        let err = client.execute(batch_continue, &limits).unwrap_err();
        assert!(
            matches!(
                err,
                crate::ClientError::Protocol { ref error, .. }
                    if error.kind() == ProtocolErrorKind::InvalidValue
            ),
            "non-Undo OperationUndone should fail with InvalidValue: {err:?}"
        );

        // 3. Multi-item Undo (3) without OperationFailed (Success + OperationUndone) -> rejected
        let mut batch_undo_no_fail = ClientBatch::new(make_query(id1))
            .with_protocol_version(version)
            .with_batch_error_continuation_option(3);
        batch_undo_no_fail.push(make_query(id2));
        let resp_no_fail = ping_response_with_items(
            version,
            vec![query_result_item(0, id1), query_result_item(3, id2)],
        );
        let (mut client, _, _) = client_for(fixture(resp_no_fail));
        let err = client.execute(batch_undo_no_fail, &limits).unwrap_err();
        assert!(
            matches!(
                err,
                crate::ClientError::Protocol { ref error, .. }
                    if error.kind() == ProtocolErrorKind::InvalidValue
            ),
            "Undo without OperationFailed should fail with InvalidValue: {err:?}"
        );

        // 4. Multi-item ordered Undo (3) with OperationUndone then OperationFailed -> accepted
        let mut batch_undo_ok = ClientBatch::new(make_query(id1))
            .with_protocol_version(version)
            .with_batch_error_continuation_option(3);
        batch_undo_ok.push(make_query(id2));
        let resp_undo_ok = ping_response_with_items(
            version,
            vec![query_result_item(3, id1), query_result_item(1, id2)],
        );
        let (mut client, _, _) = client_for(fixture(resp_undo_ok));
        client.execute(batch_undo_ok, &limits).expect(
            "multi-item ordered Undo with OperationUndone + OperationFailed should succeed",
        );

        // 5. Multi-item ordered Undo (3) with OperationFailed then OperationUndone -> rejected
        let mut batch_undo_bad_order = ClientBatch::new(make_query(id1))
            .with_protocol_version(version)
            .with_batch_error_continuation_option(3);
        batch_undo_bad_order.push(make_query(id2));
        let resp_undo_bad_order = ping_response_with_items(
            version,
            vec![query_result_item(1, id1), query_result_item(3, id2)],
        );
        let (mut client, _, _) = client_for(fixture(resp_undo_bad_order));
        let err = client.execute(batch_undo_bad_order, &limits).unwrap_err();
        assert!(
            matches!(
                err,
                crate::ClientError::Protocol { ref error, .. }
                    if error.kind() == ProtocolErrorKind::InvalidValue
            ),
            "ordered Undo with item after OperationFailed should fail with InvalidValue: {err:?}"
        );
    }
}

#[test]
fn conformance_key_wrapping_params_and_key_compression_type_enforced_across_versions() {
    use kmipkit_protocol::{GetRequest, KeyCompressionType, UniqueIdentifier};

    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        // 1. Outbound Get with unassigned KeyCompressionType -> rejected before send.
        for bad_compression in [0_u32, 5, 0x7FFF_FFFF, 0x9000_0000] {
            let get = GetRequest::new()
                .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_string()))
                .with_key_compression_type(KeyCompressionType::from_raw(bad_compression));
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get)))
                .with_protocol_version(version);
            let (mut client, _, _) = client_for(fixture(Vec::new()));
            let err = client.execute(batch, &limits).unwrap_err();
            assert!(
                matches!(
                    err,
                    crate::ClientError::Validation { .. } | crate::ClientError::Protocol { .. }
                ),
                "unassigned KeyCompressionType {bad_compression:#x} in {version:?} must be rejected: {err:?}"
            );
        }

        // 2. Inbound Get response with unassigned CryptographicAlgorithm in KeyWrappingData -> rejected.
        let bad_alg = if version.major() < 3 {
            0x0000_0039
        } else {
            0x0000_005E
        };
        let bad_wrap_params = test_structure([test_item(0x0042_0028, Value::enumeration(bad_alg))]);
        let enc_key_info = test_structure([
            test_item(0x0042_0094, Value::text_string("kek-1".to_string())),
            test_item(0x0042_002B, Value::structure(bad_wrap_params)),
        ]);
        let kwd = test_structure([
            test_item(0x0042_009E, Value::enumeration(1)),
            test_item(0x0042_0036, Value::structure(enc_key_info)),
        ]);
        let kb = test_structure([
            test_item(0x0042_0042, Value::enumeration(1)),
            test_item(0x0042_0045, Value::byte_string(vec![0xAA; 24])),
            test_item(0x0042_0028, Value::enumeration(3)),
            test_item(0x0042_002A, Value::integer(128)),
            test_item(0x0042_0046, Value::structure(kwd)),
        ]);
        let sym = test_structure([test_item(0x0042_0040, Value::structure(kb))]);
        let uid_val = if version == ProtocolVersion::V3_0 {
            Value::identifier("k-1".to_string())
        } else {
            Value::text_string("k-1".to_string())
        };
        let get_resp = test_structure([
            test_item(0x0042_0057, Value::enumeration(2)),
            test_item(0x0042_0094, uid_val),
            test_item(0x0042_008F, Value::structure(sym)),
        ]);
        let make_header = || {
            let mut header_fields = vec![
                test_item(
                    0x0042_0069,
                    Value::structure(test_structure([
                        test_item(0x0042_006A, Value::integer(i32::from(version.major()))),
                        test_item(0x0042_006B, Value::integer(i32::from(version.minor()))),
                    ])),
                ),
                test_item(0x0042_0092, Value::date_time(1)),
            ];
            if version != ProtocolVersion::V3_0 {
                header_fields.push(test_item(0x0042_000D, Value::integer(1)));
            }
            test_item(0x0042_007A, Value::structure(test_structure(header_fields)))
        };
        let resp_msg = crate::execute::encode_message_for_test(
            test_structure([
                make_header(),
                test_item(
                    0x0042_000F,
                    Value::structure(test_structure([
                        test_item(0x0042_005C, Value::enumeration(0x0A)),
                        test_item(0x0042_007F, Value::enumeration(0)),
                        test_item(0x0042_007C, Value::structure(get_resp)),
                    ])),
                ),
            ]),
            &limits,
        )
        .unwrap();
        let get_req = GetRequest::new()
            .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_string()));
        let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
            .with_protocol_version(version);
        let (mut client, _, _) = client_for(fixture(resp_msg));
        assert!(
            client.execute(batch, &limits).is_err(),
            "Get response with invalid KeyWrappingData CryptographicParameters must fail in {version:?}"
        );

        // 3. Outbound Get with KeyWrappingSpecification containing invalid CryptographicParameters -> rejected.
        let spec_params = test_structure([test_item(0x0042_0028, Value::enumeration(0))]);
        let spec_enc = test_structure([
            test_item(0x0042_0094, Value::text_string("kek-1".to_string())),
            test_item(0x0042_002B, Value::structure(spec_params)),
        ]);
        let spec = test_structure([
            test_item(0x0042_009E, Value::enumeration(1)),
            test_item(0x0042_0036, Value::structure(spec_enc)),
        ]);
        let get_bad_spec = GetRequest::new()
            .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_string()))
            .with_key_wrapping_specification(spec);
        let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_bad_spec)))
            .with_protocol_version(version);
        let (mut client, _, _) = client_for(fixture(Vec::new()));
        assert!(
            client.execute(batch, &limits).is_err(),
            "Get with invalid KeyWrappingSpecification CryptographicParameters must fail in {version:?}"
        );

        // 4. Inbound Get response with mismatched (ObjectType, KeyFormatType, CryptographicAlgorithm) -> rejected.
        let bad_km = test_structure([test_item(0x0042_0043, Value::byte_string(vec![0x11; 16]))]);
        let bad_kv = test_structure([test_item(0x0042_0043, Value::structure(bad_km))]);
        let bad_kb = test_structure([
            test_item(0x0042_0042, Value::enumeration(7)),
            test_item(0x0042_0045, Value::structure(bad_kv)),
            test_item(0x0042_0028, Value::enumeration(3)),
            test_item(0x0042_002A, Value::integer(128)),
        ]);
        let pub_obj = test_structure([test_item(0x0042_0040, Value::structure(bad_kb))]);
        let uid_pub = if version == ProtocolVersion::V3_0 {
            Value::identifier("pub-1".to_string())
        } else {
            Value::text_string("pub-1".to_string())
        };
        let bad_get_resp = test_structure([
            test_item(0x0042_0057, Value::enumeration(3)),
            test_item(0x0042_0094, uid_pub),
            test_item(0x0042_006D, Value::structure(pub_obj)),
        ]);
        let resp_msg = crate::execute::encode_message_for_test(
            test_structure([
                make_header(),
                test_item(
                    0x0042_000F,
                    Value::structure(test_structure([
                        test_item(0x0042_005C, Value::enumeration(0x0A)),
                        test_item(0x0042_007F, Value::enumeration(0)),
                        test_item(0x0042_007C, Value::structure(bad_get_resp)),
                    ])),
                ),
            ]),
            &limits,
        )
        .unwrap();
        let get_req = GetRequest::new()
            .with_unique_identifier(UniqueIdentifier::TextString("pub-1".to_string()));
        let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
            .with_protocol_version(version);
        let (mut client, _, _) = client_for(fixture(resp_msg));
        assert!(
            client.execute(batch, &limits).is_err(),
            "PublicKey with TransparentSymmetricKey + AES must fail in {version:?}"
        );
    }
}

#[test]
fn conformance_ordered_undo_and_stop_batch_validation() {
    fn resp_with_items(version: ProtocolVersion, batch_items: Vec<kmipkit_ttlv::Item>) -> Vec<u8> {
        let mut header_fields = vec![
            test_item(
                0x0042_0069,
                Value::structure(test_structure([
                    test_item(0x0042_006A, Value::integer(i32::from(version.major()))),
                    test_item(0x0042_006B, Value::integer(i32::from(version.minor()))),
                ])),
            ),
            test_item(0x0042_0092, Value::date_time(1)),
        ];
        if version != ProtocolVersion::V3_0 {
            header_fields.push(test_item(
                0x0042_000D,
                Value::integer(batch_items.len() as i32),
            ));
        }
        let mut children = vec![test_item(
            0x0042_007A,
            Value::structure(test_structure(header_fields)),
        )];
        children.extend(batch_items);
        let limits = CodecLimits::defaults();
        crate::execute::encode_message_for_test(test_structure(children), &limits).unwrap()
    }

    fn query_result(status: u32, batch_id: Option<&[u8]>) -> kmipkit_ttlv::Item {
        let mut fields = vec![test_item(0x0042_005C, Value::enumeration(0x18))];
        if let Some(id) = batch_id {
            fields.push(test_item(0x0042_0093, Value::byte_string(id.to_vec())));
        }
        fields.push(test_item(0x0042_007F, Value::enumeration(status)));
        if status == 1 {
            fields.push(test_item(0x0042_007E, Value::enumeration(1)));
        } else if status == 0 {
            fields.push(test_item(
                0x0042_007C,
                Value::structure(test_structure([test_item(
                    0x0042_005C,
                    Value::enumeration(0x18),
                )])),
            ));
        }
        test_item(0x0042_000F, Value::structure(test_structure(fields)))
    }

    let limits = CodecLimits::defaults();
    for version in VERSIONS {
        let make_query = |id: Option<&[u8]>| {
            let item = ClientBatchItem::new(ClientRequest::Query(QueryRequest::new(vec![
                QueryFunction::OPERATIONS,
            ])));
            if let Some(id_bytes) = id {
                item.with_unique_batch_item_id(id_bytes.to_vec())
            } else {
                item
            }
        };
        let id1: Option<&[u8]> = (version != ProtocolVersion::V3_0).then_some(b"item-1");
        let id2: Option<&[u8]> = (version != ProtocolVersion::V3_0).then_some(b"item-2");
        let id3: Option<&[u8]> = (version != ProtocolVersion::V3_0).then_some(b"item-3");

        // Ordered Stop (default) with item after OperationFailed -> rejected.
        let mut batch_stop = ClientBatch::new(make_query(id1))
            .with_protocol_version(version)
            .with_batch_error_continuation_option(2);
        batch_stop.push(make_query(id2));
        batch_stop.push(make_query(id3));
        let resp_stop_extra = resp_with_items(
            version,
            vec![
                query_result(0, id1),
                query_result(1, id2),
                query_result(0, id3),
            ],
        );
        let (mut client, _, _) = client_for(fixture(resp_stop_extra));
        assert!(client.execute(batch_stop, &limits).is_err());

        // Ordered Undo with omitted k+1..n -> accepted.
        let mut batch_undo_prefix = ClientBatch::new(make_query(id1))
            .with_protocol_version(version)
            .with_batch_error_continuation_option(3);
        batch_undo_prefix.push(make_query(id2));
        batch_undo_prefix.push(make_query(id3));
        let resp_undo_prefix =
            resp_with_items(version, vec![query_result(3, id1), query_result(1, id2)]);
        let (mut client, _, _) = client_for(fixture(resp_undo_prefix));
        client
            .execute(batch_undo_prefix, &limits)
            .expect("ordered Undo with 0..k Undone, k Failed, >k omitted must succeed");
    }

    // Unordered Undo in 2.0/2.1 (batch_order_option = false) allows [Failed, Undone].
    for version in [ProtocolVersion::V2_0, ProtocolVersion::V2_1] {
        let id1: Option<&[u8]> = Some(b"item-1");
        let id2: Option<&[u8]> = Some(b"item-2");
        let make_query = |id: Option<&[u8]>| {
            ClientBatchItem::new(ClientRequest::Query(QueryRequest::new(vec![
                QueryFunction::OPERATIONS,
            ])))
            .with_unique_batch_item_id(id.unwrap().to_vec())
        };
        let mut batch_unordered = ClientBatch::new(make_query(id1))
            .with_protocol_version(version)
            .with_batch_order_option(false)
            .with_batch_error_continuation_option(3);
        batch_unordered.push(make_query(id2));
        let resp_unordered =
            resp_with_items(version, vec![query_result(1, id1), query_result(3, id2)]);
        let (mut client, _, _) = client_for(fixture(resp_unordered));
        client
            .execute(batch_unordered, &limits)
            .expect("unordered Undo in 2.x with Failed + Undone must succeed");
    }
}

#[test]
fn conformance_implicit_stop_wrapping_enums_ec_compression_and_key_info_uid() {
    use kmipkit_protocol::{GetRequest, PutFunction, ServerPutRequest, UniqueIdentifier};

    let limits = CodecLimits::defaults();
    let id1: Option<&[u8]> = Some(b"i1");
    let id2: Option<&[u8]> = Some(b"i2");

    let make_header = |version: ProtocolVersion, count: i32| {
        let mut header_fields = vec![
            test_item(
                0x0042_0069,
                Value::structure(test_structure([
                    test_item(0x0042_006A, Value::integer(i32::from(version.major()))),
                    test_item(0x0042_006B, Value::integer(i32::from(version.minor()))),
                ])),
            ),
            test_item(0x0042_0092, Value::date_time(1)),
        ];
        if version != ProtocolVersion::V3_0 {
            header_fields.push(test_item(0x0042_000D, Value::integer(count)));
        }
        test_item(0x0042_007A, Value::structure(test_structure(header_fields)))
    };

    let query_result = |status: u32, batch_id: Option<&[u8]>| {
        let mut fields = vec![test_item(0x0042_005C, Value::enumeration(0x18))];
        if let Some(id) = batch_id {
            fields.push(test_item(0x0042_0093, Value::byte_string(id.to_vec())));
        }
        fields.push(test_item(0x0042_007F, Value::enumeration(status)));
        if status == 1 {
            fields.push(test_item(0x0042_007E, Value::enumeration(1)));
        } else if status == 0 {
            fields.push(test_item(
                0x0042_007C,
                Value::structure(test_structure([test_item(
                    0x0042_005C,
                    Value::enumeration(0x18),
                )])),
            ));
        }
        test_item(0x0042_000F, Value::structure(test_structure(fields)))
    };

    for version in VERSIONS {
        let b1 = (version != ProtocolVersion::V3_0).then_some(id1.unwrap());
        let b2 = (version != ProtocolVersion::V3_0).then_some(id2.unwrap());
        let make_q = |id: Option<&[u8]>| {
            let item = ClientBatchItem::new(ClientRequest::Query(QueryRequest::new(vec![
                QueryFunction::OPERATIONS,
            ])));
            if let Some(id_bytes) = id {
                item.with_unique_batch_item_id(id_bytes.to_vec())
            } else {
                item
            }
        };

        // 1. Implicit Stop (omitted Batch Error Continuation Option): [Failed, Success] rejected!
        let mut batch_implicit_stop = ClientBatch::new(make_q(b1)).with_protocol_version(version);
        batch_implicit_stop.push(make_q(b2));
        let resp_bad = crate::execute::encode_message_for_test(
            test_structure([
                make_header(version, 2),
                query_result(1, b1),
                query_result(0, b2),
            ]),
            &limits,
        )
        .unwrap();
        let (mut client, _, _) = client_for(fixture(resp_bad));
        assert!(
            client.execute(batch_implicit_stop, &limits).is_err(),
            "implicit Stop must reject [Failed, Success] in {version:?}"
        );

        // Implicit Stop: [Success, Failed] and truncated [Failed] accepted!
        let mut batch_ok = ClientBatch::new(make_q(b1)).with_protocol_version(version);
        batch_ok.push(make_q(b2));
        let resp_ok = crate::execute::encode_message_for_test(
            test_structure([
                make_header(version, 2),
                query_result(0, b1),
                query_result(1, b2),
            ]),
            &limits,
        )
        .unwrap();
        let (mut client, _, _) = client_for(fixture(resp_ok));
        client.execute(batch_ok, &limits).unwrap();

        // 2. Outbound KeyWrappingSpecification with WrappingMethod=0 / EncodingOption=0 -> rejected.
        for (wm, eo) in [(0, 1), (6, 1), (1, 0), (1, 3)] {
            let enc_uid = if version == ProtocolVersion::V3_0 {
                Value::identifier("kek-1".to_string())
            } else {
                Value::text_string("kek-1".to_string())
            };
            let spec = test_structure([
                test_item(0x0042_009E, Value::enumeration(wm)),
                test_item(
                    0x0042_0036,
                    Value::structure(test_structure([test_item(0x0042_0094, enc_uid)])),
                ),
                test_item(0x0042_00A3, Value::enumeration(eo)),
            ]);
            let get = GetRequest::new()
                .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_string()))
                .with_key_wrapping_specification(spec);
            let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get)))
                .with_protocol_version(version);
            let (mut client, _, _) = client_for(fixture(Vec::new()));
            assert!(
                client.execute(batch, &limits).is_err(),
                "wrapping_method={wm} encoding_option={eo} must fail in {version:?}"
            );
        }

        // 3. KeyCompressionType vs EC point coherence in Put S2C (before handler / emission).
        let p256_uncompressed = {
            let mut v = vec![0x04_u8];
            v.extend([0x11_u8; 64]);
            v
        };
        let bad_ec_pub = test_item(
            0x0042_006D,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure([
                    test_item(0x0042_0042, Value::enumeration(0x15)), // Transparent EC Public Key
                    test_item(0x0042_0041, Value::enumeration(2)), // X9.62 Compressed Prime (mismatch!)
                    test_item(
                        0x0042_0045,
                        Value::structure(test_structure([test_item(
                            0x0042_0043,
                            Value::structure(test_structure([
                                test_item(0x0042_0075, Value::enumeration(7)), // P-256
                                test_item(
                                    0x0042_0072,
                                    Value::byte_string(p256_uncompressed.clone()),
                                ),
                            ])),
                        )])),
                    ),
                    test_item(0x0042_0028, Value::enumeration(6)), // ECDSA
                    test_item(0x0042_002A, Value::integer(256)),
                ])),
            )])),
        );
        assert!(
            ServerPutRequest::new(PutFunction::NEW, "ec-1".to_owned(), None, bad_ec_pub, None)
                .to_ttlv_payload_for_version(version)
                .is_err(),
            "P-256 uncompressed point with Compressed Prime must fail in {version:?}"
        );

        let good_ec_pub = test_item(
            0x0042_006D,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure([
                    test_item(0x0042_0042, Value::enumeration(0x15)),
                    test_item(0x0042_0041, Value::enumeration(1)), // Uncompressed
                    test_item(
                        0x0042_0045,
                        Value::structure(test_structure([test_item(
                            0x0042_0043,
                            Value::structure(test_structure([
                                test_item(0x0042_0075, Value::enumeration(7)), // P-256
                                test_item(0x0042_0072, Value::byte_string(p256_uncompressed)),
                            ])),
                        )])),
                    ),
                    test_item(0x0042_0028, Value::enumeration(6)),
                    test_item(0x0042_002A, Value::integer(256)),
                ])),
            )])),
        );
        assert!(
            ServerPutRequest::new(PutFunction::NEW, "ec-1".to_owned(), None, good_ec_pub, None)
                .to_ttlv_payload_for_version(version)
                .is_ok(),
            "P-256 uncompressed point with Uncompressed must succeed in {version:?}"
        );

        // 4. Key Information Unique Identifier type per version (3.0 rejects TextString, 2.x rejects Identifier).
        let wrong_uid = if version.major() >= 3 {
            Value::text_string("kek-legacy".to_string())
        } else {
            Value::identifier("kek-v3".to_string())
        };
        let bad_spec = test_structure([
            test_item(0x0042_009E, Value::enumeration(1)),
            test_item(
                0x0042_0036,
                Value::structure(test_structure([test_item(0x0042_0094, wrong_uid)])),
            ),
        ]);
        let get_wrong_uid = GetRequest::new()
            .with_unique_identifier(UniqueIdentifier::TextString("k-1".to_string()))
            .with_key_wrapping_specification(bad_spec);
        let batch = ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_wrong_uid)))
            .with_protocol_version(version);
        let (mut client, _, _) = client_for(fixture(Vec::new()));
        assert!(
            client.execute(batch, &limits).is_err(),
            "wrong KeyInfo UniqueIdentifier type must be rejected in {version:?}"
        );
    }
}

#[test]
fn wrapping_method_coherence_matrix_enforced_across_versions() {
    use kmipkit_protocol::{
        ExportRequest, GetRequest, KeyWrapType, ObjectType, PutFunction, RegisterRequest,
        ServerPutRequest, UniqueIdentifier,
    };

    let limits = CodecLimits::defaults();
    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        let uid_val = |id: &str| {
            if version.major() >= 3 {
                Value::identifier(id.to_string())
            } else {
                Value::text_string(id.to_string())
            }
        };
        let uid_model = |id: &str| {
            if version.major() >= 3 {
                UniqueIdentifier::Identifier(id.to_string())
            } else {
                UniqueIdentifier::TextString(id.to_string())
            }
        };
        let make_spec = |method: u32, enc_id: Option<&str>, mac_id: Option<&str>| {
            let mut fields = vec![test_item(0x0042_009E, Value::enumeration(method))];
            if let Some(id) = enc_id {
                fields.push(test_item(
                    0x0042_0036,
                    Value::structure(test_structure([test_item(0x0042_0094, uid_val(id))])),
                ));
            }
            if let Some(id) = mac_id {
                fields.push(test_item(
                    0x0042_004E,
                    Value::structure(test_structure([test_item(0x0042_0094, uid_val(id))])),
                ));
            }
            test_structure(fields)
        };

        // Outbound Key Wrapping Specification matrix for Get & Export:
        let bad_specs = [
            make_spec(1, Some("enc-1"), Some("mac-1")), // Encrypt forbids MAC/Signature Key Info
            make_spec(2, Some("enc-1"), Some("mac-1")), // MAC/sign forbids Encryption Key Info
            make_spec(2, None, None),                   // MAC/sign requires MAC/Signature Key Info
            make_spec(3, Some("enc-1"), None),          // Encrypt then MAC/sign requires both
            make_spec(4, None, Some("mac-1")),          // MAC/sign then encrypt requires both
            make_spec(5, None, Some("mac-1")),          // TR-31 requires Encryption Key Info
        ];
        for bad_spec in bad_specs {
            let get_req = GetRequest::new()
                .with_unique_identifier(uid_model("target-1"))
                .with_key_wrap_type(KeyWrapType::from_raw(1))
                .with_key_wrapping_specification(bad_spec.view().try_clone().expect("clone"));
            let (mut c1, transport1, _) = client_for(fixture(Vec::new()));
            assert!(
                c1.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Get(get_req)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );
            assert!(transport1.borrow().retained_request_bytes().is_none());

            let export_req = ExportRequest::new()
                .with_unique_identifier(uid_model("target-1"))
                .with_key_wrap_type(KeyWrapType::from_raw(1))
                .with_key_wrapping_specification(bad_spec);
            let (mut c2, transport2, _) = client_for(fixture(Vec::new()));
            assert!(
                c2.execute(
                    ClientBatch::new(ClientBatchItem::new(ClientRequest::Export(export_req)))
                        .with_protocol_version(version),
                    &limits,
                )
                .is_err()
            );
            assert!(transport2.borrow().retained_request_bytes().is_none());
        }

        // Key Wrapping Data coherence in Register and S2C Put:
        let make_sym_key_item = |method: u32,
                                 enc_id: Option<&str>,
                                 mac_id: Option<&str>,
                                 mac_sig: Option<Vec<u8>>,
                                 byte_kv: bool| {
            let kv = if byte_kv {
                test_item(0x0042_0045, Value::byte_string(vec![0xAB; 16]))
            } else {
                test_item(
                    0x0042_0045,
                    Value::structure(test_structure([test_item(
                        0x0042_0043,
                        Value::byte_string(vec![0xAB; 16]),
                    )])),
                )
            };
            let mut wd = vec![test_item(0x0042_009E, Value::enumeration(method))];
            if let Some(id) = enc_id {
                wd.push(test_item(
                    0x0042_0036,
                    Value::structure(test_structure([test_item(0x0042_0094, uid_val(id))])),
                ));
            }
            if let Some(id) = mac_id {
                wd.push(test_item(
                    0x0042_004E,
                    Value::structure(test_structure([test_item(0x0042_0094, uid_val(id))])),
                ));
            }
            if let Some(sig) = mac_sig {
                wd.push(test_item(0x0042_004D, Value::byte_string(sig)));
            }
            test_item(
                0x0042_008F,
                Value::structure(test_structure([test_item(
                    0x0042_0040,
                    Value::structure(test_structure([
                        test_item(0x0042_0042, Value::enumeration(1)),
                        kv,
                        test_item(0x0042_0028, Value::enumeration(3)),
                        test_item(0x0042_002A, Value::integer(128)),
                        test_item(0x0042_0046, Value::structure(test_structure(wd))),
                    ])),
                )])),
            )
        };

        // MAC/sign (2) with Structure Key Value + MAC/Signature Key Info + non-empty MAC/Signature -> valid!
        let valid_mac_item = make_sym_key_item(2, None, Some("mac-1"), Some(vec![0x11; 16]), false);
        assert!(
            ServerPutRequest::new(
                PutFunction::NEW,
                "k-mac".to_owned(),
                None,
                valid_mac_item.try_clone().expect("clone"),
                None,
            )
            .to_ttlv_payload_for_version(version)
            .is_ok(),
            "MAC/sign with Structure Key Value + MAC/Signature must succeed in {version:?}"
        );
        let (mut c_reg, _, _) = client_for(fixture(Vec::new()));
        // Valid Register passes outbound validation and reaches transport (fails only on empty mock response)
        assert!(matches!(
            c_reg.execute(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::Register(
                    RegisterRequest::new(
                        ObjectType::from_raw(2),
                        AttributeSet::new(),
                        valid_mac_item
                    ),
                )))
                .with_protocol_version(version),
                &limits,
            ),
            Err(_)
        ));

        // MAC/sign (2) missing MAC/Signature or Encrypt (1) with Structure Key Value -> rejected!
        for bad_item in [
            make_sym_key_item(2, None, Some("mac-1"), None, false),
            make_sym_key_item(2, None, Some("mac-1"), Some(Vec::new()), true),
            make_sym_key_item(1, Some("enc-1"), None, None, false),
            make_sym_key_item(3, Some("enc-1"), Some("mac-1"), None, true),
        ] {
            assert!(
                ServerPutRequest::new(
                    PutFunction::NEW,
                    "k-bad".to_owned(),
                    None,
                    bad_item.try_clone().expect("clone"),
                    None,
                )
                .to_ttlv_payload_for_version(version)
                .is_err(),
                "invalid Key Wrapping Data must be rejected in Put for {version:?}"
            );
            let (mut c_bad, transport_bad, _) = client_for(fixture(Vec::new()));
            assert!(
                c_bad
                    .execute(
                        ClientBatch::new(ClientBatchItem::new(ClientRequest::Register(
                            RegisterRequest::new(
                                ObjectType::from_raw(2),
                                AttributeSet::new(),
                                bad_item
                            ),
                        )))
                        .with_protocol_version(version),
                        &limits,
                    )
                    .is_err()
            );
            assert!(transport_bad.borrow().retained_request_bytes().is_none());
        }
    }
}

#[test]
fn omitted_key_compression_type_defaults_to_uncompressed_and_get_export_enforce_selector() {
    use kmipkit_protocol::{
        ExportRequest, GetRequest, KeyCompressionType, PutFunction, ServerPutRequest,
        UniqueIdentifier,
    };

    let limits = CodecLimits::defaults();
    let make_ec_pub = |curve: u32, kct: Option<u32>, q_bytes: Vec<u8>| {
        let kv_fields = vec![
            test_item(0x0042_0075, Value::enumeration(curve)),
            test_item(0x0042_0072, Value::byte_string(q_bytes)),
        ];
        let mut kb_fields = vec![test_item(0x0042_0042, Value::enumeration(0x15))];
        if let Some(k) = kct {
            kb_fields.push(test_item(0x0042_0041, Value::enumeration(k)));
        }
        kb_fields.push(test_item(
            0x0042_0045,
            Value::structure(test_structure([test_item(
                0x0042_0043,
                Value::structure(test_structure(kv_fields)),
            )])),
        ));
        kb_fields.push(test_item(0x0042_0028, Value::enumeration(6)));
        kb_fields.push(test_item(0x0042_002A, Value::integer(256)));
        test_item(
            0x0042_006D,
            Value::structure(test_structure([test_item(
                0x0042_0040,
                Value::structure(test_structure(kb_fields)),
            )])),
        )
    };

    let mut compressed = vec![0x02_u8];
    compressed.extend_from_slice(&[0x11_u8; 32]);
    let mut hybrid = vec![0x06_u8];
    hybrid.extend_from_slice(&[0x22_u8; 64]);
    let mut uncompressed = vec![0x04_u8];
    uncompressed.extend_from_slice(&[0x33_u8; 64]);

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // 1. Omitted KCT on P-256 defaults to Uncompressed: rejects 0x02 / 0x06, accepts 0x04.
        for bad_q in [compressed.clone(), hybrid.clone(), vec![0x00_u8; 65]] {
            let bad_item = make_ec_pub(7, None, bad_q);
            assert!(
                ServerPutRequest::new(PutFunction::NEW, "ec-bad".to_owned(), None, bad_item, None)
                    .to_ttlv_payload_for_version(version)
                    .is_err()
            );
        }
        let good_item = make_ec_pub(7, None, uncompressed.clone());
        assert!(
            ServerPutRequest::new(
                PutFunction::NEW,
                "ec-good".to_owned(),
                None,
                good_item,
                None
            )
            .to_ttlv_payload_for_version(version)
            .is_ok()
        );
        // Curve25519 (0x45) with omitted KCT and 32-byte raw point must remain accepted.
        let ed_item = make_ec_pub(0x45, None, vec![0x55_u8; 32]);
        assert!(
            ServerPutRequest::new(PutFunction::NEW, "ed-good".to_owned(), None, ed_item, None)
                .to_ttlv_payload_for_version(version)
                .is_ok()
        );

        // 2. Get and Export Key Compression Type selector compliance:
        let uid_val = || {
            if version.major() >= 3 {
                Value::identifier("ec-1".to_string())
            } else {
                Value::text_string("ec-1".to_string())
            }
        };
        let uid_model = if version.major() >= 3 {
            UniqueIdentifier::Identifier("ec-1".to_string())
        } else {
            UniqueIdentifier::TextString("ec-1".to_string())
        };
        for op in [0x0A_u32, 0x2B_u32] {
            let make_resp = |kct: Option<u32>, q_bytes: Vec<u8>| {
                let mut fields = vec![
                    test_item(0x0042_0057, Value::enumeration(3)),
                    test_item(0x0042_0094, uid_val()),
                ];
                if op == 0x2B {
                    fields.push(test_item(0x0042_0125, Value::structure(Structure::new())));
                }
                fields.push(make_ec_pub(7, kct, q_bytes));
                response(version, op, 0, None, None, Some(test_structure(fields)))
            };
            let run_req = |resp_bytes: Vec<u8>, req_kct: u32| {
                let (mut c, _, _) = client_for(fixture(resp_bytes));
                let item = if op == 0x0A {
                    ClientRequest::get(
                        GetRequest::new()
                            .with_unique_identifier(uid_model.clone())
                            .with_key_compression_type(KeyCompressionType::from_raw(req_kct)),
                    )
                } else {
                    ClientRequest::export(
                        ExportRequest::new()
                            .with_unique_identifier(uid_model.clone())
                            .with_key_compression_type(KeyCompressionType::from_raw(req_kct)),
                    )
                };
                c.execute(
                    ClientBatch::new(ClientBatchItem::new(item)).with_protocol_version(version),
                    &limits,
                )
            };
            // Requested Compressed (2), response omitted KCT (effective 1) -> reject!
            assert!(run_req(make_resp(None, uncompressed.clone()), 2).is_err());
            // Requested Compressed (2), response explicit 1 -> reject!
            assert!(run_req(make_resp(Some(1), uncompressed.clone()), 2).is_err());
            // Requested Compressed (2), response explicit 2 -> accept!
            assert!(run_req(make_resp(Some(2), compressed.clone()), 2).is_ok());
            // Requested Uncompressed (1), response omitted KCT (effective 1) -> accept!
            assert!(run_req(make_resp(None, uncompressed.clone()), 1).is_ok());
        }
    }
}

#[test]
fn kmip30_poll_ephemeral_empty_accepts_empty_and_omitted_payload_under_poll_and_original_op() {
    use kmipkit_protocol::{ActivateRequest, EphemeralMode, PollRequest, UniqueIdentifier};

    struct QueueTransport(std::collections::VecDeque<Vec<u8>>);
    impl kmipkit_transport::Transport for QueueTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
            _max_response_bytes: usize,
        ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError>
        {
            let bytes = self.0.pop_front().expect("queued response");
            Ok(kmipkit_transport::TransportResponse::new(bytes))
        }
    }

    let limits = CodecLimits::defaults();
    let v3 = ProtocolVersion::V3_0;
    let corr = b"corr-eph-empty";
    let pending_activate = response(v3, 0x12, 2, None, Some(corr), None);

    for (resp_op, payload) in [
        (0x12_u32, None),
        (0x12_u32, Some(Structure::new())),
        (0x1A_u32, None),
        (0x1A_u32, Some(Structure::new())),
    ] {
        let terminal_bytes = response(v3, resp_op, 0, None, None, payload);
        let mut client = Client::for_test_with_configuration(
            QueueTransport([pending_activate.clone(), terminal_bytes].into()),
            crate::execute::empty_test_configuration().with_protocol_version(v3),
        );
        let activate_item = ClientBatchItem::new(ClientRequest::activate(ActivateRequest::new(
            Some(UniqueIdentifier::Identifier("k-eph".to_owned())),
        )))
        .with_ephemeral(EphemeralMode::Empty);
        client
            .execute(
                ClientBatch::new(activate_item).with_asynchronous_indicator(1),
                &limits,
            )
            .expect("pending response");
        let polled = client
            .execute(
                ClientBatch::new(ClientBatchItem::poll(PollRequest::new(corr))),
                &limits,
            )
            .expect("KMIP 3.0 Poll with Ephemeral=Empty must succeed");
        assert_eq!(polled.get(0).unwrap().outcome().result().status().raw(), 0);
    }

    let bad_terminal = response(
        v3,
        0x1A,
        0,
        None,
        None,
        Some(test_structure([test_item(
            0x0042_0094,
            Value::identifier("k-eph".to_owned()),
        )])),
    );
    let mut client = Client::for_test_with_configuration(
        QueueTransport([pending_activate, bad_terminal].into()),
        crate::execute::empty_test_configuration().with_protocol_version(v3),
    );
    let activate_item = ClientBatchItem::new(ClientRequest::activate(ActivateRequest::new(Some(
        UniqueIdentifier::Identifier("k-eph".to_owned()),
    ))))
    .with_ephemeral(EphemeralMode::Empty);
    client
        .execute(
            ClientBatch::new(activate_item).with_asynchronous_indicator(1),
            &limits,
        )
        .expect("pending response");
    assert!(
        client
            .execute(
                ClientBatch::new(ClientBatchItem::poll(PollRequest::new(corr))),
                &limits,
            )
            .is_err()
    );
}
