//! Unit tests of the protocol layer.

use super::credential::{Credential, Nonce, Ticket};
use super::message::{
    EphemeralSetting, MessageExtension, RequestBatchItem, RequestHeader, RequestMessage,
    ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use super::{Enumerated, Error};
use crate::Version;
use crate::spec::{
    self, AttestationType, CredentialType, Enumeration, HashingAlgorithm, Operation, ResultReason,
    ResultStatus, Tag, TicketType,
};
use crate::ttlv::{Ttlv, Value};

fn item(operation: Operation) -> RequestBatchItem {
    RequestBatchItem::new(
        operation,
        vec![Ttlv::new(
            Tag::UniqueIdentifier,
            Value::TextString("id".into()),
        )],
    )
}

/// Replaces the first field with tag `tag` inside the structure at `path`.
fn replace(tree: &mut Ttlv, path: &[Tag], tag: Tag, with: Option<Ttlv>) {
    let mut node = tree;
    for step in path {
        let Value::Structure(children) = &mut node.value else {
            panic!("not a structure")
        };
        node = children.iter_mut().find(|c| c.tag == *step).expect("path");
    }
    let Value::Structure(children) = &mut node.value else {
        panic!("not a structure")
    };
    let index = children.iter().position(|c| c.tag == tag).expect("field");
    match with {
        Some(item) => children[index] = item,
        None => {
            children.remove(index);
        }
    }
}

fn insert(tree: &mut Ttlv, path: &[Tag], index: usize, item: Ttlv) {
    let mut node = tree;
    for step in path {
        let Value::Structure(children) = &mut node.value else {
            panic!("not a structure")
        };
        node = children.iter_mut().find(|c| c.tag == *step).expect("path");
    }
    let Value::Structure(children) = &mut node.value else {
        panic!("not a structure")
    };
    children.insert(index, item);
}

#[test]
fn request_layout_in_each_version() {
    for version in Version::ALL {
        let request = RequestMessage::new(version, vec![item(Operation::Get)]);
        let tree = request.encode().unwrap();
        let header = tree.child(Tag::RequestHeader).unwrap();
        let fields: Vec<_> = header
            .children()
            .iter()
            .map(|c| c.tag.known().unwrap())
            .collect();
        match version {
            Version::V2_0 | Version::V2_1 => {
                assert_eq!(fields, [Tag::ProtocolVersion, Tag::BatchCount]);
                assert_eq!(
                    header.child(Tag::BatchCount).unwrap().value,
                    Value::Integer(1)
                );
            }
            Version::V3_0 => assert_eq!(fields, [Tag::ProtocolVersion]),
        }
        let protocol_version = header.child(Tag::ProtocolVersion).unwrap();
        assert_eq!(
            protocol_version.children(),
            [
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(version.major())),
                Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(version.minor())),
            ]
        );
        assert_eq!(RequestMessage::decode(&tree), Ok(request));
    }
}

#[test]
fn full_request_round_trips_in_canonical_order() {
    let mut request = RequestMessage::new(
        Version::V2_1,
        vec![item(Operation::Get), item(Operation::Destroy)],
    );
    request.header = RequestHeader {
        version: Version::V2_1,
        maximum_response_size: Some(4096),
        client_correlation_value: Some("client".into()),
        server_correlation_value: Some("server".into()),
        asynchronous_indicator: Some(spec::AsynchronousIndicator::Optional.into()),
        attestation_capable_indicator: Some(true),
        attestation_types: vec![
            AttestationType::TpmQuote.into(),
            Enumerated::Unknown(0x8000_0001),
        ],
        credentials: vec![Credential::UsernameAndPassword {
            username: "ana".into(),
            password: Some("secret".into()),
        }],
        batch_error_continuation_option: Some(spec::BatchErrorContinuationOption::Continue.into()),
        batch_order_option: Some(true),
        time_stamp: Some(978_307_200),
    };
    request.batch_items[0].unique_batch_item_id = Some(vec![1]);
    request.batch_items[0].ephemeral = Some(EphemeralSetting::Flag(false));
    request.batch_items[0].message_extensions = vec![MessageExtension {
        vendor_identification: "ACME".into(),
        criticality_indicator: false,
        vendor_extension: vec![],
    }];
    request.batch_items[1].unique_batch_item_id = Some(vec![2]);

    let tree = request.encode().unwrap();
    let header: Vec<_> = tree
        .child(Tag::RequestHeader)
        .unwrap()
        .children()
        .iter()
        .map(|c| c.tag.known().unwrap())
        .collect();
    // The order of the Request Header table.
    assert_eq!(
        header,
        [
            Tag::ProtocolVersion,
            Tag::MaximumResponseSize,
            Tag::ClientCorrelationValue,
            Tag::ServerCorrelationValue,
            Tag::AsynchronousIndicator,
            Tag::AttestationCapableIndicator,
            Tag::AttestationType,
            Tag::AttestationType,
            Tag::Authentication,
            Tag::BatchErrorContinuationOption,
            Tag::BatchOrderOption,
            Tag::TimeStamp,
            Tag::BatchCount,
        ]
    );
    let batch_item: Vec<_> = tree
        .child(Tag::BatchItem)
        .unwrap()
        .children()
        .iter()
        .map(|c| c.tag.known().unwrap())
        .collect();
    assert_eq!(
        batch_item,
        [
            Tag::Operation,
            Tag::Ephemeral,
            Tag::UniqueBatchItemId,
            Tag::RequestPayload,
            Tag::MessageExtension,
        ]
    );
    assert_eq!(RequestMessage::decode(&tree), Ok(request));
}

#[test]
fn decoding_accepts_any_field_order() {
    let request = RequestMessage::new(Version::V2_1, vec![item(Operation::Get)]);
    let mut tree = request.encode().unwrap();
    let Value::Structure(children) = &mut tree.value else {
        unreachable!()
    };
    children.reverse(); // batch item first, header last
    for child in children.iter_mut() {
        if let Value::Structure(fields) = &mut child.value {
            fields.reverse();
        }
    }
    assert_eq!(RequestMessage::decode(&tree), Ok(request));
}

#[test]
fn fields_removed_in_3_0_are_rejected_there() {
    // Writing.
    let mut request = RequestMessage::new(Version::V3_0, vec![item(Operation::Get)]);
    request.header.batch_order_option = Some(true);
    let not_in_3_0 = |what: &str| Error::NotInVersion {
        what: what.into(),
        version: Version::V3_0,
    };
    assert_eq!(request.encode(), Err(not_in_3_0("Batch Order Option")));
    request.header.batch_order_option = None;
    request.batch_items[0].unique_batch_item_id = Some(vec![1]);
    assert_eq!(request.encode(), Err(not_in_3_0("Unique Batch Item ID")));
    request.batch_items[0].unique_batch_item_id = None;

    // Reading: a 3.0 message carrying a Batch Count.
    let mut tree = request.encode().unwrap();
    insert(
        &mut tree,
        &[Tag::RequestHeader],
        1,
        Ttlv::new(Tag::BatchCount, Value::Integer(1)),
    );
    assert_eq!(
        RequestMessage::decode(&tree),
        Err(not_in_3_0("Batch Count"))
    );

    // Several items need no identifiers in 3.0, and do in 2.x.
    let mut request = RequestMessage::new(
        Version::V3_0,
        vec![item(Operation::Get), item(Operation::Get)],
    );
    assert!(request.encode().is_ok());
    request.header.version = Version::V2_1;
    assert_eq!(
        request.encode(),
        Err(Error::Missing {
            parent: Tag::BatchItem.into(),
            tag: Tag::UniqueBatchItemId
        })
    );
}

#[test]
fn ephemeral_changes_type_in_3_0() {
    let flag = EphemeralSetting::Flag(true);
    let mode = EphemeralSetting::Mode(spec::Ephemeral::Data.into());
    for (version, setting, value) in [
        (Version::V2_0, flag, Value::Boolean(true)),
        (Version::V2_1, flag, Value::Boolean(true)),
        (
            Version::V3_0,
            mode,
            Value::Enumeration(spec::Ephemeral::Data.value()),
        ),
    ] {
        let mut request = RequestMessage::new(version, vec![item(Operation::Get)]);
        request.batch_items[0].ephemeral = Some(setting);
        let tree = request.encode().unwrap();
        let written = tree
            .child(Tag::BatchItem)
            .unwrap()
            .child(Tag::Ephemeral)
            .unwrap();
        assert_eq!(written.value, value);
        assert_eq!(RequestMessage::decode(&tree), Ok(request));
    }
    for (version, setting) in [(Version::V2_1, mode), (Version::V3_0, flag)] {
        let mut request = RequestMessage::new(version, vec![item(Operation::Get)]);
        request.batch_items[0].ephemeral = Some(setting);
        assert!(matches!(request.encode(), Err(Error::NotInVersion { .. })));
    }
    // A Boolean Ephemeral in a 3.0 message is the wrong type.
    let mut request = RequestMessage::new(Version::V2_1, vec![item(Operation::Get)]);
    request.batch_items[0].ephemeral = Some(flag);
    let mut tree = request.encode().unwrap();
    replace(&mut tree, &[Tag::RequestHeader], Tag::BatchCount, None);
    replace(
        &mut tree,
        &[Tag::RequestHeader, Tag::ProtocolVersion],
        Tag::ProtocolVersionMajor,
        Some(Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(3))),
    );
    replace(
        &mut tree,
        &[Tag::RequestHeader, Tag::ProtocolVersion],
        Tag::ProtocolVersionMinor,
        Some(Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(0))),
    );
    assert!(matches!(
        RequestMessage::decode(&tree),
        Err(Error::WrongType { .. })
    ));
}

#[test]
fn values_outside_their_version_cannot_be_written() {
    // Ping exists since 2.1.
    let request = RequestMessage::new(
        Version::V2_0,
        vec![RequestBatchItem::new(Operation::Ping, vec![])],
    );
    assert_eq!(
        request.encode(),
        Err(Error::NotInVersion {
            what: "Operation Ping".into(),
            version: Version::V2_0
        })
    );
    // An unknown (vendor) operation is written as it is.
    let raw: Enumerated<Operation> = Enumerated::Unknown(0x8000_0001);
    let request = RequestMessage::new(Version::V2_0, vec![RequestBatchItem::new(raw, vec![])]);
    let tree = request.encode().unwrap();
    assert_eq!(RequestMessage::decode(&tree), Ok(request));
}

fn response(version: Version) -> ResponseMessage {
    ResponseMessage {
        header: ResponseHeader::new(version, 978_307_200),
        batch_items: vec![ResponseBatchItem::success(Operation::Get, vec![])],
    }
}

#[test]
fn response_layout_in_each_version() {
    for version in Version::ALL {
        let mut message = response(version);
        message.header.nonce = Some(Nonce {
            id: vec![1],
            value: vec![2],
        });
        message.header.server_hashed_password = Some(vec![3]);
        message.header.attestation_types = vec![AttestationType::TpmQuote.into()];
        message.header.client_correlation_value = Some("c".into());
        message.header.server_correlation_value = Some("s".into());
        message.batch_items.push(ResponseBatchItem {
            operation: Some(Operation::Get.into()),
            unique_batch_item_id: None,
            result_status: ResultStatus::OperationFailed.into(),
            result_reason: Some(ResultReason::ItemNotFound.into()),
            result_message: Some("no such object".into()),
            asynchronous_correlation_value: None,
            payload: None,
            message_extensions: vec![],
        });
        let tree = message.encode().unwrap();
        let header = tree.child(Tag::ResponseHeader).unwrap();
        assert_eq!(
            header.child(Tag::BatchCount).is_some(),
            version != Version::V3_0
        );
        let decoded = ResponseMessage::decode(&tree).unwrap();
        assert!(decoded.batch_items[0].is_success());
        assert!(!decoded.batch_items[1].is_success());
        assert_eq!(decoded, message);
    }
}

#[test]
fn unknown_enumeration_values_are_kept() {
    let mut message = response(Version::V2_1);
    message.batch_items[0].result_status = Enumerated::Unknown(0x8000_0007);
    message.batch_items[0].result_reason = Some(Enumerated::Unknown(0x8000_0008));
    let decoded = ResponseMessage::decode(&message.encode().unwrap()).unwrap();
    assert_eq!(decoded.batch_items[0].result_status.known(), None);
    assert_eq!(decoded.batch_items[0].result_status.value(), 0x8000_0007);
    assert_eq!(decoded, message);
}

#[test]
fn invalid_messages_are_rejected() {
    let good = response(Version::V2_1).encode().unwrap();
    assert!(ResponseMessage::decode(&good).is_ok());

    // Not the expected message.
    assert_eq!(
        RequestMessage::decode(&good),
        Err(Error::WrongTag {
            expected: Tag::RequestMessage,
            found: Tag::ResponseMessage.into()
        })
    );

    // Batch Count that does not match.
    let mut tree = good.clone();
    replace(
        &mut tree,
        &[Tag::ResponseHeader],
        Tag::BatchCount,
        Some(Ttlv::new(Tag::BatchCount, Value::Integer(2))),
    );
    assert!(matches!(
        ResponseMessage::decode(&tree),
        Err(Error::Invalid { .. })
    ));

    // Missing required fields.
    for (path, tag) in [
        (&[Tag::ResponseHeader][..], Tag::BatchCount),
        (&[Tag::ResponseHeader][..], Tag::TimeStamp),
        (&[Tag::ResponseHeader][..], Tag::ProtocolVersion),
        (&[Tag::BatchItem][..], Tag::ResultStatus),
        (&[][..], Tag::BatchItem),
        (&[][..], Tag::ResponseHeader),
    ] {
        let mut tree = good.clone();
        replace(&mut tree, path, tag, None);
        assert!(
            matches!(ResponseMessage::decode(&tree), Err(Error::Missing { tag: missing, .. }) if missing == tag),
            "{tag:?}"
        );
    }

    // A field that does not belong, a duplicate, and a wrong type.
    let mut tree = good.clone();
    insert(
        &mut tree,
        &[Tag::ResponseHeader],
        0,
        Ttlv::new(Tag::Name, Value::TextString("x".into())),
    );
    assert_eq!(
        ResponseMessage::decode(&tree),
        Err(Error::Unexpected {
            parent: Tag::ResponseHeader.into(),
            tag: Tag::Name.into()
        })
    );
    let mut tree = good.clone();
    insert(
        &mut tree,
        &[Tag::BatchItem],
        0,
        Ttlv::new(Tag::ResultStatus, Value::Enumeration(0)),
    );
    assert!(matches!(
        ResponseMessage::decode(&tree),
        Err(Error::Unexpected { .. })
    ));
    let mut tree = good.clone();
    replace(
        &mut tree,
        &[Tag::ResponseHeader],
        Tag::TimeStamp,
        Some(Ttlv::new(Tag::TimeStamp, Value::Integer(0))),
    );
    assert!(matches!(
        ResponseMessage::decode(&tree),
        Err(Error::WrongType { .. })
    ));

    // A version this library does not support.
    let mut tree = good.clone();
    replace(
        &mut tree,
        &[Tag::ResponseHeader, Tag::ProtocolVersion],
        Tag::ProtocolVersionMajor,
        Some(Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(1))),
    );
    assert_eq!(
        ResponseMessage::decode(&tree),
        Err(Error::UnsupportedVersion { major: 1, minor: 1 })
    );

    // No batch items to write.
    let mut empty = response(Version::V2_1);
    empty.batch_items.clear();
    assert!(matches!(empty.encode(), Err(Error::Missing { .. })));
}

fn credentials() -> Vec<Credential> {
    vec![
        Credential::UsernameAndPassword {
            username: "ana".into(),
            password: None,
        },
        Credential::Device {
            device_serial_number: Some("serial".into()),
            password: Some("device-secret".into()),
            device_identifier: Some("device".into()),
            network_identifier: Some("network".into()),
            machine_identifier: Some("machine".into()),
            media_identifier: Some("media".into()),
        },
        Credential::Attestation {
            nonce: Nonce {
                id: vec![1],
                value: vec![2],
            },
            attestation_type: AttestationType::TpmQuote.into(),
            attestation_measurement: Some(vec![3]),
            attestation_assertion: None,
        },
        Credential::OneTimePassword {
            username: "ana".into(),
            password: Some("pin-secret".into()),
            one_time_password: "otp-secret".into(),
        },
        Credential::HashedPassword {
            username: "ana".into(),
            timestamp: 978_307_200_000_000,
            hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
            hashed_password: vec![0xAA; 32],
        },
        Credential::Ticket(Ticket {
            ticket_type: TicketType::Login.into(),
            ticket_value: vec![0xBB; 16],
        }),
        Credential::Other {
            credential_type: Enumerated::Unknown(0x8000_0001),
            value: Ttlv::structure(
                Tag::CredentialValue,
                vec![Ttlv::new(
                    Tag::Password,
                    Value::TextString("vendor-secret".into()),
                )],
            ),
        },
    ]
}

#[test]
fn credentials_round_trip() {
    for version in Version::ALL {
        for credential in credentials() {
            let tree = credential.encode(version).unwrap();
            assert_eq!(
                tree.child(Tag::CredentialType).unwrap().value,
                Value::Enumeration(credential.credential_type().value())
            );
            assert_eq!(Credential::decode(&tree, version), Ok(credential));
        }
        let mut request = RequestMessage::new(version, vec![item(Operation::Get)]);
        request.header.credentials = credentials();
        assert_eq!(
            RequestMessage::decode(&request.encode().unwrap()),
            Ok(request)
        );
    }
}

#[test]
fn credential_types_without_a_layout_are_kept_whole() {
    // KMIP 3.0 defines the Password credential type but no value layout.
    let tree = Ttlv::structure(
        Tag::Credential,
        vec![
            Ttlv::new(
                Tag::CredentialType,
                Value::Enumeration(CredentialType::Password.value()),
            ),
            Ttlv::structure(Tag::CredentialValue, vec![]),
        ],
    );
    let credential = Credential::decode(&tree, Version::V3_0).unwrap();
    assert!(matches!(credential, Credential::Other { .. }));
    assert_eq!(credential.encode(Version::V3_0), Ok(tree));
    // ...and that type cannot be written in 2.1.
    assert!(matches!(
        credential.encode(Version::V2_1),
        Err(Error::NotInVersion { .. })
    ));
}

#[test]
fn invalid_credentials_are_rejected() {
    let good = credentials()[0].encode(Version::V2_1).unwrap();
    let mut tree = good.clone();
    replace(&mut tree, &[Tag::CredentialValue], Tag::Username, None);
    assert!(matches!(
        Credential::decode(&tree, Version::V2_1),
        Err(Error::Missing {
            tag: Tag::Username,
            ..
        })
    ));
    let mut tree = good;
    insert(
        &mut tree,
        &[Tag::CredentialValue],
        0,
        Ttlv::new(Tag::OneTimePassword, Value::TextString("x".into())),
    );
    assert!(matches!(
        Credential::decode(&tree, Version::V2_1),
        Err(Error::Unexpected { .. })
    ));
}

#[test]
fn debug_output_hides_secrets() {
    let mut request = RequestMessage::new(Version::V2_1, vec![item(Operation::Get)]);
    request.header.credentials = credentials();
    let debug = format!("{request:?}");
    assert!(debug.contains("ana"), "{debug}");
    assert!(!debug.contains("secret"), "{debug}");
    assert!(!debug.contains("170"), "hashed password bytes: {debug}"); // 0xAA
    assert!(!debug.contains("187"), "ticket bytes: {debug}"); // 0xBB
}

#[test]
fn errors_read_well() {
    let error = Error::NotInVersion {
        what: "Batch Count".into(),
        version: Version::V3_0,
    };
    assert_eq!(error.to_string(), "Batch Count does not exist in KMIP 3.0");
    let error = Error::Missing {
        parent: Tag::BatchItem.into(),
        tag: Tag::ResultStatus,
    };
    assert_eq!(error.to_string(), "Batch Item has no Result Status");
    let unknown: Enumerated<ResultStatus> = Enumerated::Unknown(0x8000_0001);
    assert_eq!(unknown.to_string(), "0x80000001");
    assert_eq!(
        Enumerated::from(ResultStatus::OperationFailed).to_string(),
        "Operation Failed"
    );
}
