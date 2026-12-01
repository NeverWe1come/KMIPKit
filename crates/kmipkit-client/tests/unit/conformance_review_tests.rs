//! Regression tests for request-conditioned response validation.

use kmipkit_protocol::{
    AttributeSet, EncryptRequest, EphemeralMode, GetRequest, LocateRequest, OperationData,
    PollRequest, ProtocolVersion, QueryFunction, QueryRequest, SecretBytes, UniqueIdentifier,
};
use kmipkit_test_support::{ExchangeScript, ScriptedTransport};
use kmipkit_ttlv::codec::CodecLimits;
use kmipkit_ttlv::{Structure, Value};

use crate::asynchronous_execution_test_support::client_for;
use crate::execute::{Client, ClientBatch, ClientBatchItem, ClientRequest};
use crate::execute_test_support::{
    asynchronous_response_bytes_with_version as response, test_item, test_structure,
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
