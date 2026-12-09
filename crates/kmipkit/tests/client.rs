//! The client against the in-memory fake server (`fake/mod.rs`): version
//! negotiation, the first operations end to end, credentials, and how
//! failures are reported. `tls.rs` runs the same server behind real TLS.

mod fake;

use fake::Shared;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{ResponseBatchItem, ResponseHeader, ResponseMessage};
use kmipkit::protocol::operations::{CreateRequest, ProtocolVersion};
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, KeyFormatType, ObjectType, Operation,
    ResultReason, ResultStatus, Tag,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version, ttlv};

#[test]
fn negotiation_picks_the_newest_shared_version() {
    for (server, expected, attempts) in [
        (&[Version::V3_0, Version::V2_1][..], Version::V3_0, 1),
        (&[Version::V2_1, Version::V2_0][..], Version::V2_1, 2),
        (&[Version::V2_0][..], Version::V2_0, 3),
    ] {
        let shared = Shared::new(server);
        let client = Client::negotiate(shared.clone()).unwrap();
        assert_eq!(client.version(), expected);
        // Refused requests are not recorded by the server; the accepted one
        // was written in the first version the server speaks.
        let server = shared.0.lock().unwrap();
        assert_eq!(server.received.len(), 1);
        let asked_in = server.received[0].header.version;
        assert_eq!(asked_in, Version::ALL[Version::ALL.len() - attempts]);
    }
}

#[test]
fn negotiation_fails_without_a_common_version() {
    let shared = Shared::new(&[Version::V3_0]);
    let old = vec![ProtocolVersion { major: 1, minor: 4 }];
    shared.0.lock().unwrap().advertised = Some(old.clone());
    match Client::negotiate(shared) {
        Err(Error::NoCommonVersion { server }) => assert_eq!(server, old),
        other => panic!("{other:?}"),
    }

    // A server that refuses every version: its last refusal is the error.
    struct Refuses;
    impl Transport for Refuses {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Ok(failure(Version::V2_0, ResultReason::InvalidMessage))
        }
    }
    assert!(matches!(
        Client::negotiate(Refuses),
        Err(Error::Server { .. })
    ));
}

/// INTEROP (Cosmian KMS 5.30.0): the server answers a KMIP 3.0 request with a
/// message that says 3.0 in its header but is laid out as in 2.x. See the
/// row `negotiation` of `profiles/cosmian-kms/settings.csv`.
#[test]
fn negotiation_goes_on_after_an_unreadable_answer() {
    /// Sets the major version of every *Protocol Version* in `item` to 3.
    fn claim_3_0(item: &mut Ttlv) {
        if item.tag == Tag::ProtocolVersionMajor {
            item.value = Value::Integer(3);
        }
        if let Value::Structure(children) = &mut item.value {
            children.iter_mut().for_each(claim_3_0);
        }
    }

    struct MislabelsItsRefusal(Shared);
    impl Transport for MislabelsItsRefusal {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            let asked_in_3_0 = ttlv::decode(request).is_ok_and(|request| {
                let header = request.child(Tag::RequestHeader);
                let version = header.and_then(|header| header.child(Tag::ProtocolVersion));
                let major = version.and_then(|version| version.child(Tag::ProtocolVersionMajor));
                major.is_some_and(|major| major.value == Value::Integer(3))
            });
            if !asked_in_3_0 {
                return self.0.exchange(request);
            }
            let refusal = failure(Version::V2_1, ResultReason::InvalidMessage);
            let mut refusal = ttlv::decode(&refusal).unwrap();
            claim_3_0(&mut refusal);
            Ok(ttlv::encode(&refusal).unwrap())
        }
    }

    let server = Shared::new(&[Version::V2_1, Version::V2_0]);
    let client = Client::negotiate(MislabelsItsRefusal(server)).unwrap();
    assert_eq!(client.version(), Version::V2_1);
}

#[test]
fn create_get_destroy_in_every_version() {
    for version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);

        let created = client
            .create_aes_key(256)
            .name("backups")
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .send()
            .unwrap();
        assert_eq!(created.object_type, ObjectType::SymmetricKey);
        let id = &created.unique_identifier;
        assert_eq!(id.to_string(), "fake-1");

        let got = client
            .get(id)
            .key_format(KeyFormatType::Raw)
            .send()
            .unwrap();
        assert_eq!(&got.unique_identifier, id);
        assert_eq!(got.object.object_type(), ObjectType::SymmetricKey);
        assert_eq!(got.object.key_bytes(), Some(&[1; 32][..]));

        let destroyed = client.destroy(id).send().unwrap();
        assert_eq!(&destroyed.unique_identifier, id);
        assert_eq!(shared.0.lock().unwrap().stored(), 0);

        match client.get(id).send() {
            Err(Error::Server {
                status,
                reason,
                message,
                ..
            }) => {
                assert_eq!(status, ResultStatus::OperationFailed);
                assert_eq!(reason.unwrap(), ResultReason::ItemNotFound);
                assert_eq!(message.as_deref(), Some("no object fake-1"));
            }
            other => panic!("{other:?}"),
        }
        let server = shared.0.lock().unwrap();
        assert!(server.received.iter().all(|m| m.header.version == version));
        assert_eq!(server.received.len(), 4);
    }
}

#[test]
fn calls_only_fill_the_request() {
    let mut client = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1);
    let call = client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 128)
        .name("k")
        .usage(CryptographicUsageMask::ENCRYPT);
    assert_eq!(
        call.request(),
        &CreateRequest {
            object_type: ObjectType::SymmetricKey.into(),
            attributes: vec![
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                Attribute::CryptographicLength(128),
                Attribute::Name(Name::new("k")),
                Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT),
            ],
            protection_storage_masks: None,
        }
    );
    // The same request, built by hand, through `Client::send`.
    let request = call.request().clone();
    let created = client.send(&request).unwrap();
    assert_eq!(created.unique_identifier, Identifier::from("fake-1"));

    let versions = client.discover_versions().send().unwrap();
    assert_eq!(versions.protocol_versions, [Version::V2_1.into()]);
}

#[test]
fn credentials_go_with_requests_but_not_with_negotiation() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::negotiate(shared.clone()).unwrap();
    let credential = Credential::UsernameAndPassword {
        username: "ana".into(),
        password: Some("secret".into()),
    };
    client.add_credential(credential.clone());
    client.create_aes_key(128).send().unwrap();
    client.create_aes_key(128).send().unwrap();

    let server = shared.0.lock().unwrap();
    let credentials: Vec<_> = server
        .received
        .iter()
        .map(|m| &m.header.credentials)
        .collect();
    assert_eq!(credentials.len(), 3);
    assert!(credentials[0].is_empty());
    assert_eq!(credentials[1], std::slice::from_ref(&credential));
    assert_eq!(credentials[2], std::slice::from_ref(&credential));
    assert!(!format!("{client:?}").contains("secret"));
}

#[test]
fn a_request_the_version_cannot_express_is_not_sent() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    // Finding an object by name is KMIP 3.0.
    let result = client.get(Identifier::Name("backups".into())).send();
    assert!(matches!(
        result,
        Err(Error::InvalidRequest(protocol::Error::NotInVersion { .. }))
    ));
    assert!(shared.0.lock().unwrap().received.is_empty());
}

/// A transport that answers every request with the same bytes.
struct Canned(Vec<u8>);

impl Transport for Canned {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.clone())
    }
}

fn response(version: Version, items: Vec<ResponseBatchItem>) -> Vec<u8> {
    let message = ResponseMessage {
        header: ResponseHeader::new(version, 0),
        batch_items: items,
    };
    ttlv::encode(&message.encode().unwrap()).unwrap()
}

fn failure(version: Version, reason: ResultReason) -> Vec<u8> {
    let mut item = ResponseBatchItem::success(Operation::DiscoverVersions, vec![]);
    item.result_status = ResultStatus::OperationFailed.into();
    item.result_reason = Some(reason.into());
    item.payload = None;
    response(version, vec![item])
}

#[test]
fn responses_that_do_not_answer_the_request_are_errors() {
    let version = Version::V2_1;
    let destroyed = || ResponseBatchItem::success(Operation::Destroy, vec![]);
    let mut first = destroyed();
    let mut second = destroyed();
    first.unique_batch_item_id = Some(vec![1]);
    second.unique_batch_item_id = Some(vec![2]);

    let send = |bytes: Vec<u8>| Client::over(Canned(bytes), version).get("id").send();
    assert!(matches!(
        send(response(version, vec![first, second])),
        Err(Error::UnexpectedResponse(_))
    ));
    let other_operation = send(response(version, vec![destroyed()])).unwrap_err();
    assert_eq!(
        other_operation.to_string(),
        "unexpected response: the result of Destroy for a Get request"
    );
    // A Get result without the fields of a Get response.
    let mut empty = destroyed();
    empty.operation = Some(Operation::Get.into());
    assert!(matches!(
        send(response(version, vec![empty])),
        Err(Error::InvalidResponse(protocol::Error::Missing { .. }))
    ));
    assert!(matches!(send(vec![1, 2, 3]), Err(Error::Decode { .. })));

    let refused = send(failure(version, ResultReason::PermissionDenied)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the server answered Operation Failed (Permission Denied)"
    );
}

#[test]
fn transport_failures_are_reported() {
    struct Broken;
    impl Transport for Broken {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
        }
    }
    let error = Client::over(Broken, Version::V2_1)
        .destroy("id")
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::Transport(transport::Error::Io(_))));
    assert!(std::error::Error::source(&error).is_some());
    assert!(matches!(
        Client::negotiate(Broken),
        Err(Error::Transport(_))
    ));
}

/// The fake server of the tests keeps working past 255 objects, as the
/// test server that the bindings' suites share must.
#[test]
fn the_fake_server_creates_more_than_255_objects() {
    let mut client = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1);
    let mut last = None;
    for _ in 0..300 {
        last = Some(client.create_aes_key(128).send().unwrap().unique_identifier);
    }
    assert_eq!(last, Some(Identifier::from("fake-300")));
}

/// TTLV that cannot be decoded is kept, as bytes, only when the connection
/// or the call says so, and as much as it says.
#[test]
fn bytes_that_are_not_ttlv_are_kept_only_when_asked() {
    use kmipkit::client::Settings;

    let answer = vec![0x42, 0x00, 0x7B, 0x01, 0xFF, 0xFF];
    let mut client = Client::over(Canned(answer.clone()), Version::V2_1);
    let error = client.get("id").send().unwrap_err();
    assert!(matches!(error, Error::Decode { answer: None, .. }));
    assert!(error.hint().unwrap().contains(".keep_unread_answer("));

    let error = client.get("id").keep_unread_answer(4).send().unwrap_err();
    let kept = error.unread_answer().unwrap();
    assert_eq!(kept.bytes(), &answer[..4]);
    assert_eq!(
        kept.text().as_str(),
        "42007B01\n[truncated: 4 of 6 bytes kept]"
    );
    assert!(!format!("{error:?}").contains("[66, 0"), "{error:?}");

    client.set_settings(Settings::new().keep_unread_answer(100));
    let error = client.get("id").send().unwrap_err();
    assert_eq!(error.unread_answer().unwrap().bytes(), answer);
    let error = client.get("id").keep_unread_answer(0).send().unwrap_err();
    assert!(error.unread_answer().is_none());
}
