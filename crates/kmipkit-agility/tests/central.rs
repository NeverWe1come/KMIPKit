//! The central server of policies: what it publishes, what it pushes to the
//! stores that listen, and what it knows of their answers.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use certificates::Certificates;
use kmipkit::Client;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit_agility::{
    Answer, CentralServer, ChangeKind, ClientReport, Policy, Source, Store, StoreBuilder,
};

fn policy(name: &str, deny: &str, algorithm: &str) -> String {
    format!(
        "format: 1
name: {name}
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: {algorithm}
      Cryptographic Length: 256
rules:
  - rule: no-weak
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [{deny}]
"
    )
}

/// A folder of its own for each test.
fn folder(test: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("central-{test}"));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// Writes a policy file whole: a file of its own, then renamed.
fn write(folder: &Path, name: &str, text: &str) {
    let temporary = folder.join(format!(".{name}.yaml.new"));
    std::fs::write(&temporary, text).unwrap();
    std::fs::rename(temporary, folder.join(format!("{name}.yaml"))).unwrap();
}

/// A server of `folder` on a port of its own, asking every 200 ms.
fn server(certificates: &Certificates, folder: &Path) -> CentralServer {
    let listener = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem());
    CentralServer::builder(folder, listener)
        .address("127.0.0.1:0")
        .every(Duration::from_secs(3600))
        .ping_every(Duration::from_millis(200))
        .start()
        .unwrap()
}

/// A store of the central server `server`.
fn store(certificates: &Certificates, server: &CentralServer) -> StoreBuilder {
    let config = certificates.config();
    let port = server.local_addr().port();
    Store::builder(Source::central(move || {
        Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    }))
    .reconnect_between(Duration::from_millis(50), Duration::from_millis(200))
}

/// Waits up to 10 seconds for `ready` to give something.
fn eventually<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = ready() {
            return found;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "never: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The answer the client that listens gave for the version `object`.
fn answered(server: &CentralServer, object: &str) -> Option<(ClientReport, Answer)> {
    server.clients().into_iter().find_map(|client| {
        let answer = client
            .deliveries
            .iter()
            .find(|delivery| delivery.object == object)?
            .answer
            .clone();
        Some((client, answer))
    })
}

fn version_of(server: &CentralServer, name: &str) -> String {
    server
        .policies()
        .into_iter()
        .find(|(policy, _)| policy == name)
        .map(|(_, id)| id)
        .unwrap()
}

#[test]
fn each_new_version_is_pushed_and_put_in_force() {
    let certificates = Certificates::new();
    let folder = folder("pushed");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let (told, changes) = mpsc::channel();
    let guard = store
        .guard("payments", kmipkit_agility::Mode::Enforce)
        .unwrap();
    store.on_change(move |change| told.send(change.clone()).unwrap());
    eventually("the store listens", || {
        server
            .clients()
            .iter()
            .any(|client| client.listening)
            .then_some(())
    });

    write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
    assert_eq!(server.refresh(), ["payments"]);
    let id = version_of(&server, "payments");
    let change = changes.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(change.kind, ChangeKind::Applied, "{change:?}");
    assert!(change.message.contains(&id), "{}", change.message);
    assert!(guard_refuses_rc4(&guard));
    let (client, answer) = eventually("the answer", || answered(&server, &id));
    assert_eq!(answer, Answer::Applied);
    assert!(client.identity.contains("CN=client"), "{}", client.identity);
    assert!(client.connected);
}

fn guard_refuses_rc4(guard: &kmipkit_agility::Guard) -> bool {
    use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
    use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ObjectType, Operation, Tag};
    use kmipkit::ttlv::{Ttlv, Value};
    let message = RequestMessage::new(
        kmipkit::Version::V2_1,
        vec![RequestBatchItem::new(
            Operation::Create,
            vec![
                Ttlv::new(
                    Tag::ObjectType,
                    Value::Enumeration(ObjectType::SymmetricKey.value()),
                ),
                Ttlv::structure(
                    Tag::Attributes,
                    vec![Ttlv::new(
                        Tag::CryptographicAlgorithm,
                        Value::Enumeration(CryptographicAlgorithm::Rc4.value()),
                    )],
                ),
            ],
        )],
    );
    matches!(guard.decide(&message), kmipkit::client::Verdict::Refuse(_))
}

#[test]
fn a_version_the_store_refuses_is_reported_with_why() {
    let certificates = Certificates::new();
    let folder = folder("refused");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let floor = Policy::from_yaml(
        "format: 1
name: floor
rules:
  - rule: no-des
    field: Cryptographic Algorithm
    deny: [DES]
",
    )
    .unwrap();
    let store = store(&certificates, &server).floor(floor).build();
    let _guard = store
        .guard("payments", kmipkit_agility::Mode::Enforce)
        .unwrap();
    eventually("the store listens", || {
        server
            .clients()
            .iter()
            .any(|client| client.listening)
            .then_some(())
    });

    // A recipe of DES keys: below the program's floor.
    write(&folder, "payments", &policy("payments", "RC4", "DES"));
    server.refresh();
    let id = version_of(&server, "payments");
    let (_, answer) = eventually("the answer", || answered(&server, &id));
    let Answer::Refused(why) = answer else {
        panic!("{answer:?}")
    };
    assert!(why.contains("floor/no-des"), "{why}");
}

#[test]
fn a_policy_the_program_does_not_follow_is_answered_so() {
    let certificates = Certificates::new();
    let folder = folder("not-followed");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let _guard = store
        .guard("payments", kmipkit_agility::Mode::Enforce)
        .unwrap();
    let billing = version_of(&server, "billing");
    let (_, answer) = eventually("the answer", || answered(&server, &billing));
    let Answer::NotFollowed(why) = answer else {
        panic!("{answer:?}")
    };
    assert!(why.contains("does not follow"), "{why}");
}

#[test]
fn an_invalid_file_is_not_published() {
    let certificates = Certificates::new();
    let folder = folder("invalid");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let before = version_of(&server, "payments");
    write(&folder, "payments", &policy("payments", "Rc4", "AES"));
    assert!(server.refresh().is_empty());
    assert_eq!(version_of(&server, "payments"), before);
    // A file named otherwise inside is not published either.
    write(&folder, "billing", &policy("payments", "DES", "AES"));
    assert!(server.refresh().is_empty());
    assert_eq!(server.policies().len(), 1);
}

#[test]
fn a_store_read_without_listening_is_served_too() {
    let certificates = Certificates::new();
    let folder = folder("kmip");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let config = certificates.config();
    let port = server.local_addr().port();
    let store = Store::builder(Source::kmip(move || {
        Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    }))
    .build();
    let _guard = store
        .guard("payments", kmipkit_agility::Mode::Enforce)
        .unwrap();
    assert!(store.refresh().is_empty());
    write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
    server.refresh();
    let changes = store.refresh();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Applied);
    assert!(server.clients().iter().all(|client| !client.listening));
}

#[test]
fn a_dropped_store_closes_its_connection() {
    let certificates = Certificates::new();
    let folder = folder("dropped");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let number = eventually("the store listens", || {
        server
            .clients()
            .iter()
            .find(|client| client.listening)
            .map(|client| client.number)
    });
    drop(store);
    eventually("the connection ends", || {
        server
            .clients()
            .iter()
            .any(|client| client.number == number && !client.connected)
            .then_some(())
    });
    // And no other is opened.
    std::thread::sleep(Duration::from_millis(500));
    assert!(server.clients().iter().all(|client| !client.connected));
}
