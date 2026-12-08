//! The fluent calls: every client-to-server operation has one, each sends
//! the operation it names, and the client understands asynchronous results.

mod fake;

use std::collections::BTreeSet;

use fake::Shared;
use kmipkit::client::UnreadableAttributes;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, RevocationReason};
use kmipkit::protocol::credential::Ticket;
use kmipkit::protocol::message::{ResponseBatchItem, ResponseHeader, ResponseMessage};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{
    AdjustmentValue, CreateResponse, DerivationParameters, GetAttributesRequest, LeaseTime,
    Payload, Response, Rights,
};
use kmipkit::spec::{
    AdjustmentType, CredentialType, CryptographicAlgorithm, CryptographicUsageMask,
    DerivationMethod, EndpointRole, Enumeration, InteropFunction, ObjectType, Operation,
    QueryFunction, ResultStatus, RevocationReasonCode, SplitKeyMethod, Tag, TicketType,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version, ttlv};

/// Sends one call of every kind, ignoring the answers.
fn call_everything(client: &mut Client) {
    let key = || {
        ManagedObject::SymmetricKey(KeyBlock::raw(vec![7; 16], CryptographicAlgorithm::Aes, 128))
    };
    let parameters = CryptographicParameters::default;
    let ticket = Ticket {
        ticket_type: TicketType::Login.into(),
        ticket_value: vec![1].into(),
    };
    let reason = RevocationReason {
        code: RevocationReasonCode::KeyCompromise.into(),
        message: None,
    };
    let sign = CryptographicUsageMask::SIGN;
    let verify = CryptographicUsageMask::VERIFY;

    // Objects.
    let _ = client.create_aes_key(128).name("k").usage(sign).send();
    let _ = client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048)
        .usage(sign, verify)
        .send();
    let _ = client.register(key()).name("k").usage(sign).send();
    let _ = client.import("id", key()).replace_existing().send();
    let _ = client.get("id").send();
    let _ = client.export("id").send();
    let _ = client
        .locate()
        .maximum_items(5)
        .offset_items(1)
        .name("k")
        .send();
    let _ = client.check("id").usage(sign).send();
    let _ = client.get_usage_allocation("id", 10).send();
    let _ = client.activate("id").send();
    let _ = client.revoke("id", reason).compromised_at(1).send();
    let _ = client.deactivate("id").send();
    let _ = client.destroy("id").send();
    let _ = client.obliterate("id").send();
    let _ = client.archive("id").send();
    let _ = client.recover("id").send();
    let _ = client.obtain_lease("id").send();
    let _ = client.re_key("id").name("k2").send();
    let _ = client.re_key_key_pair("id").send();
    let _ = client.certify("id").send();
    let _ = client.re_certify("id").send();
    let _ = client
        .derive_key(
            ObjectType::SymmetricKey,
            "id",
            DerivationMethod::Hash,
            DerivationParameters::default(),
        )
        .attribute(Attribute::CryptographicLength(128))
        .send();
    let _ = client
        .create_split_key(3, 2, SplitKeyMethod::Xor)
        .of("id")
        .send();
    let _ = client
        .join_split_key(ObjectType::SymmetricKey, ["a", "b"])
        .send();
    let _ = client
        .validate()
        .with(|r| r.unique_identifiers.push("id".into()))
        .send();
    let _ = client.re_provision().send();
    let _ = client.create_user().name("ana").send();
    let _ = client.create_group().name("admins").send();
    let _ = client
        .create_credential(CredentialType::UsernameAndPassword, key())
        .send();

    // Attributes.
    let _ = client.get_attributes("id").attribute(Tag::State).send();
    let _ = client.get_attribute_list("id").send();
    let length = || Attribute::CryptographicLength(128);
    let _ = client.add_attribute("id", length()).send();
    let _ = client.set_attribute("id", length()).send();
    let _ = client
        .modify_attribute("id", length())
        .replacing(length())
        .send();
    let _ = client.delete_attribute("id", Tag::Name).send();
    let _ = client
        .adjust_attribute("id", Tag::CryptographicLength, AdjustmentType::Increment)
        .by(AdjustmentValue::Integer(8))
        .send();

    // Cryptography.
    let data = &b"data"[..];
    let _ = client
        .encrypt("id", data)
        .parameters(parameters())
        .iv([0; 12])
        .additional_data([1])
        .send();
    let _ = client
        .decrypt("id", data)
        .iv([0; 12])
        .additional_data([1])
        .tag([2])
        .send();
    let _ = client.sign("id", data).first_part().send();
    let _ = client
        .signature_verify("id", data, [3])
        .next_part([9])
        .last_part()
        .send();
    let _ = client.mac("id", data).send();
    let _ = client.mac_verify("id", data, [4]).send();
    let _ = client.hash(parameters(), data).send();
    let _ = client.rng_retrieve(16).send();
    let _ = client.rng_seed([5]).send();
    let _ = client.encapsulate("id").send();
    let _ = client.decapsulate("id", [6]).send();

    // The server.
    let _ = client.discover_versions().send();
    let _ = client.query([QueryFunction::QueryOperations]).send();
    let _ = client.ping().send();
    let _ = client.log("hello").send();
    let _ = client
        .login()
        .lease_time(LeaseTime::Interval(60))
        .request_count(3)
        .send();
    let _ = client.delegated_login(Rights::default()).send();
    let _ = client.logout(ticket).send();
    let _ = client.set_defaults(None).send();
    let _ = client.set_constraints(None).send();
    let _ = client.get_constraints().send();
    let _ = client.set_endpoint_role(EndpointRole::Server).send();
    let _ = client.pkcs11(1).input([0]).correlation_value([1]).send();
    let _ = client.interop(InteropFunction::Begin, "TC-1").send();
    let _ = client.poll([1]).send();
    let _ = client.cancel([1]).send();
    let _ = client.process([1]).send();
    let _ = client.query_asynchronous_requests().send();
}

#[test]
fn every_client_to_server_operation_has_a_call() {
    for version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        call_everything(&mut client);

        // What reached the server: the calls of operations the version lacks
        // fail before sending.
        let server = shared.0.borrow();
        let sent: BTreeSet<u32> = server
            .received
            .iter()
            .map(|message| message.batch_items[0].operation.value())
            .collect();
        // Notify and Put are only sent by servers.
        let expected: BTreeSet<u32> = Operation::ENTRIES
            .iter()
            .filter(|entry| entry.versions.contains(version))
            .filter(|entry| !matches!(entry.item, Operation::Notify | Operation::Put))
            .map(|entry| entry.value)
            .collect();
        let name = |value: &u32| {
            let entry = Operation::ENTRIES
                .iter()
                .find(|entry| entry.value == *value);
            entry.map_or("?", |entry| entry.name)
        };
        let missing: Vec<_> = expected.difference(&sent).map(name).collect();
        let extra: Vec<_> = sent.difference(&expected).map(name).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "{version}: missing {missing:?}, extra {extra:?}"
        );
    }
}

/// A transport that answers every request with the same bytes.
struct Canned(Vec<u8>);

impl Transport for Canned {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.clone())
    }
}

fn response(version: Version, item: ResponseBatchItem) -> Vec<u8> {
    let message = ResponseMessage {
        header: ResponseHeader::new(version, 0),
        batch_items: vec![item],
    };
    ttlv::encode(&message.encode().unwrap()).unwrap()
}

#[test]
fn a_pending_result_gives_the_value_to_poll_with() {
    let version = Version::V2_1;
    let mut pending = ResponseBatchItem::success(Operation::Create, vec![]);
    pending.result_status = ResultStatus::OperationPending.into();
    pending.asynchronous_correlation_value = Some(vec![0xAB]);
    pending.payload = None;

    let mut client = Client::over(Canned(response(version, pending)), version);
    match client.create_aes_key(256).send() {
        Err(Error::Pending(correlation_value)) => assert_eq!(correlation_value, [0xAB]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn poll_returns_the_response_of_the_operation_polled() {
    let version = Version::V2_1;
    let created = CreateResponse {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifier: "id-1".into(),
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
    };
    // The server answers a Poll with the batch item of the Create.
    let item = ResponseBatchItem::success(Operation::Create, created.encode(version).unwrap());
    let mut client = Client::over(Canned(response(version, item)), version);

    let polled = client.poll([0xAB]).send().unwrap();
    assert_eq!(polled.payload::<CreateResponse>(version).unwrap(), created);
}

#[test]
fn unreadable_attributes_fail_unless_kept() {
    let version = Version::V2_0;
    // As a server that does not follow KMIP may answer: an attribute with
    // the wrong type, and one that KMIP 2.0 does not have.
    let short_id = Ttlv::new(Tag::ShortUniqueIdentifier, Value::TextString("ab12".into()));
    let later = Ttlv::new(Tag::RotateGeneration, Value::Integer(1));
    let good = Attribute::CryptographicLength(256);
    let attributes = Ttlv::structure(
        Tag::Attributes,
        vec![
            short_id.clone(),
            good.encode(version).unwrap(),
            later.clone(),
        ],
    );
    let id = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("id-1".into()));
    let item = ResponseBatchItem::success(Operation::GetAttributes, vec![id, attributes]);
    let bytes = response(version, item);

    // By default the response is not valid KMIP, and reading it fails.
    let mut client = Client::over(Canned(bytes.clone()), version);
    match client.get_attributes("id-1").send() {
        Err(Error::Protocol(_)) => {}
        other => panic!("{other:?}"),
    }

    // Told to, the client reads what it can and keeps the rest as it came.
    client.set_unreadable_attributes(UnreadableAttributes::Keep);
    let read = client.get_attributes("id-1").send().unwrap();
    assert_eq!(read.attributes, std::slice::from_ref(&good));
    assert_eq!(read.unread_attributes, [short_id.clone(), later.clone()]);
    assert_eq!(read.unread_attributes(), read.unread_attributes);

    // In a batch too.
    let mut batch = client.batch();
    let request = GetAttributesRequest {
        unique_identifier: Some("id-1".into()),
        attribute_references: Vec::new(),
    };
    let receipt = batch.add(&request).unwrap();
    let results = batch.send().unwrap();
    let read = results.get(&receipt).unwrap();
    assert_eq!(read.attributes, [good]);
    assert_eq!(read.unread_attributes, [short_id, later]);
}

#[test]
fn attributes_are_given_by_variant_or_by_method_alike() {
    use kmipkit::client::WithAttributes;

    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared, Version::V2_1);
    let aes = CryptographicAlgorithm::Aes;
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;

    // The operation as KMIP defines it, with no shortcut, both ways.
    let by_variant = client
        .create(ObjectType::SymmetricKey)
        .attribute(Attribute::CryptographicAlgorithm(aes.into()))
        .attribute(Attribute::CryptographicLength(256))
        .attribute(Attribute::CryptographicUsageMask(usage))
        .attribute(Attribute::Extractable(false))
        .attribute(Attribute::Comment("backups".into()))
        .attribute(Attribute::ActivationDate(1_800_000_000))
        .into_request();
    let by_method = client
        .create(ObjectType::SymmetricKey)
        .cryptographic_algorithm(aes)
        .cryptographic_length(256)
        .cryptographic_usage_mask(usage)
        .extractable(false)
        .comment("backups")
        .activation_date(1_800_000_000)
        .into_request();
    assert_eq!(by_method, by_variant);

    // The shortcut is the same request, and both ways mix.
    let shortcut = client
        .create_aes_key(256)
        .usage(usage)
        .extractable(false)
        .attribute(Attribute::Comment("backups".into()))
        .activation_date(1_800_000_000)
        .into_request();
    assert_eq!(shortcut, by_variant);

    // Every call that takes attributes has the methods: those whose list is
    // optional, and the three lists of a key pair (the methods fill the
    // common one).
    let rekeyed = client.re_key("id").sensitive(true).into_request();
    assert_eq!(rekeyed.attributes, Some(vec![Attribute::Sensitive(true)]));
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048)
        .extractable(false)
        .into_request();
    assert_eq!(
        pair.common_attributes.unwrap().last(),
        Some(&Attribute::Extractable(false))
    );
    let found = client.locate().object_type(ObjectType::SymmetricKey);
    let found = found.name("backups").into_request();
    assert_eq!(found.attributes.len(), 2);

    // A list on its own, for the calls that take one attribute or a list.
    let list = Vec::new().name("backups").sensitive(true);
    assert_eq!(list.len(), 2);
}
