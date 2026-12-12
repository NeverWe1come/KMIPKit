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
  {name}-dek:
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

/// Gives every program the policies `names`, unless `clients.yaml` says
/// otherwise already.
fn everyone(folder: &Path, names: &[&str]) {
    assign(
        folder,
        &format!("  - cn: \"*\"\n    policies: [{}]\n", names.join(", ")),
    );
}

/// Writes `clients.yaml` with `lines` under `clients:`, whole.
fn assign(folder: &Path, lines: &str) {
    let temporary = folder.join(".clients.yaml.new");
    std::fs::write(&temporary, format!("format: 1\nclients:\n{lines}")).unwrap();
    std::fs::rename(temporary, folder.join("clients.yaml")).unwrap();
}

/// A server of `folder` on a port of its own, asking every 200 ms. Without
/// a `clients.yaml`, one that gives every program the policies of the
/// files there, each named as its file.
fn server(certificates: &Certificates, folder: &Path) -> CentralServer {
    if !folder.join("clients.yaml").exists() {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                let file = entry.file_type().unwrap().is_file();
                name.strip_suffix(".yaml")
                    .filter(|_| file)
                    .map(ToString::to_string)
            })
            .collect();
        names.sort();
        everyone(
            folder,
            &names.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }
    builder(certificates, folder).start().unwrap()
}

/// The settings of [`server`].
fn builder(certificates: &Certificates, folder: &Path) -> kmipkit_agility::CentralBuilder {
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
}

/// A store of the central server `server`, as the program `client`.
fn store(certificates: &Certificates, server: &CentralServer) -> StoreBuilder {
    store_as(certificates, server, "client")
}

/// A store of the central server `server`, whose certificate has the
/// Common Name `cn`.
fn store_as(certificates: &Certificates, server: &CentralServer, cn: &str) -> StoreBuilder {
    let config = if cn == "client" {
        certificates.config()
    } else {
        let program = certificates::identity(cn, Some(&certificates.authority), None);
        kmipkit::transport::tls::TlsConfig::new()
            .ca_pem(certificates.authority.certificate_pem())
            .identity_pem(program.certificate_pem(), program.key_pem())
            .timeout(Some(Duration::from_secs(10)))
    };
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
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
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
    // The version pushed is the one a refresh reads: nothing new.
    assert!(store.refresh().is_empty());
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
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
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
fn every_policy_given_is_applied_and_a_new_one_reaches_the_store() {
    let certificates = Certificates::new();
    let folder = folder("every-policy");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "DES", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    assert_eq!(guard.policies().len(), 2);
    for name in ["payments", "billing"] {
        let version = version_of(&server, name);
        let (_, answer) = eventually("the answer", || answered(&server, &version));
        assert_eq!(answer, Answer::Applied);
    }
    // A new policy in the server's folder, given to every program: pushed,
    // and in force.
    write(&folder, "orders", &policy("orders", "RC4", "AES"));
    everyone(&folder, &["billing", "orders", "payments"]);
    assert_eq!(server.refresh(), ["orders"]);
    eventually("the new policy in force", || {
        (guard.policies().len() == 3).then_some(())
    });
    assert!(guard_refuses_rc4(&guard));
}

#[test]
fn a_policy_no_longer_assigned_is_withdrawn_or_with_signatures_kept() {
    let certificates = Certificates::new();
    let folder = folder("withdrawn");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "RC4", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let (sender, changes) = mpsc::channel();
    store.on_change(move |change| {
        let _ = sender.send((change.policy.clone(), change.kind));
    });
    eventually("the store listens", || {
        server
            .clients()
            .iter()
            .any(|client| client.listening)
            .then_some(())
    });
    // No longer given to it: told (Notify), and it reads its set again.
    everyone(&folder, &["payments"]);
    server.refresh();
    assert_eq!(
        changes.recv_timeout(Duration::from_secs(10)).unwrap(),
        ("billing".to_string(), ChangeKind::Withdrawn)
    );
    assert_eq!(guard.policies().len(), 1);
    assert!(!guard_refuses_rc4(&guard));
    // Given again: pushed.
    everyone(&folder, &["billing", "payments"]);
    server.refresh();
    eventually("billing in force again", || {
        (guard.policies().len() == 2).then_some(())
    });

    // With signatures, the store keeps it.
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let signing =
        kmipkit_agility::SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = kmipkit_agility::TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
    let folder = self::folder("kept");
    write(
        &folder,
        "payments",
        &signing.sign(&policy("payments", "DES", "AES")).unwrap(),
    );
    write(
        &folder,
        "billing",
        &signing.sign(&policy("billing", "RC4", "AES")).unwrap(),
    );
    let server = self::server(&certificates, &folder);
    let store = self::store(&certificates, &server)
        .signed_by(trusted)
        .build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    everyone(&folder, &["payments"]);
    server.refresh();
    let kinds: Vec<ChangeKind> = store
        .refresh()
        .into_iter()
        .map(|change| change.kind)
        .collect();
    assert_eq!(kinds, [ChangeKind::Kept]);
    assert!(store.refresh().is_empty(), "reported once");
    assert!(guard_refuses_rc4(&guard));
}

#[test]
fn each_program_is_given_what_the_first_line_of_its_name_says() {
    let certificates = Certificates::new();
    let folder = folder("targeting");
    write(&folder, "base", &policy("base", "RC4", "AES"));
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    assign(
        &folder,
        "  - cn: pay-07\n    policies: [base, payments]\n  - cn: pay-*\n    policies: [payments]\n  - cn: \"*\"\n    policies: [base]\n",
    );
    let server = server(&certificates, &folder);
    let names = |cn: &str| -> Vec<String> {
        let store = store_as(&certificates, &server, cn).build();
        let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
        guard
            .policies()
            .iter()
            .map(|policy| policy.name().to_string())
            .collect()
    };
    assert_eq!(names("pay-07"), ["base", "payments"]);
    assert_eq!(names("pay-08"), ["payments"]);
    assert_eq!(names("client"), ["base"]);
    // What the server knows of each.
    let reports = server.clients();
    assert!(
        reports
            .iter()
            .any(|client| client.policies.as_deref() == Some(&["payments".to_string()][..]))
    );
}

#[test]
fn a_program_without_a_line_is_refused_and_told_why() {
    let certificates = Certificates::new();
    let folder = folder("no-line");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    assign(&folder, "  - cn: pay-*\n    policies: [payments]\n");
    let server = server(&certificates, &folder);
    let error = store(&certificates, &server)
        .build()
        .guard(kmipkit_agility::Mode::Enforce)
        .unwrap_err();
    assert!(error.to_string().contains("has no line"), "{error}");
    eventually("the refusal known", || {
        server
            .clients()
            .iter()
            .any(|client| client.policies.is_none() && !client.connected)
            .then_some(())
    });
}

#[test]
fn a_file_removed_while_assigned_takes_nothing_away() {
    let certificates = Certificates::new();
    let folder = folder("removed");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "billing", &policy("billing", "RC4", "AES"));
    let server = server(&certificates, &folder);
    let store = store(&certificates, &server).build();
    let guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    std::fs::remove_file(folder.join("billing.yaml")).unwrap();
    server.refresh();
    // The assignments name it: the version published stays.
    assert_eq!(server.policies().len(), 2);
    assert!(store.refresh().is_empty());
    assert!(guard_refuses_rc4(&guard));
    // Assignments that name a policy no file says are not put in force.
    everyone(&folder, &["billing", "orders", "payments"]);
    server.refresh();
    assert_eq!(server.policies().len(), 2);
}

#[test]
fn a_server_without_valid_assignments_does_not_start() {
    let certificates = Certificates::new();
    let folder = folder("no-clients");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let error = builder(&certificates, &folder).start().unwrap_err();
    let text = error.to_string();
    assert!(text.contains("clients.yaml"), "{text}");
    assert!(text.contains("policies: [payments]"), "{text}");
    everyone(&folder, &["payments", "billing"]);
    let error = builder(&certificates, &folder).start().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("names policies no file says: billing"),
        "{error}"
    );
}

#[test]
fn handshakes_have_a_deadline_and_a_cap_per_address() {
    use std::io::Read;
    let certificates = Certificates::new();
    let folder = folder("handshakes");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    everyone(&folder, &["payments"]);
    let server = builder(&certificates, &folder)
        .handshakes_per_address(1)
        .handshake_timeout(Duration::from_millis(1500))
        .start()
        .unwrap();
    let address = server.local_addr();
    let silent = std::net::TcpStream::connect(address).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    // A second one from the same address: closed at once.
    let mut second = std::net::TcpStream::connect(address).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let started = Instant::now();
    let read = second.read(&mut [0u8; 1]);
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "{:?}",
        started.elapsed()
    );
    // The silent one: closed at the deadline.
    let mut silent = silent;
    silent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let read = silent.read(&mut [0u8; 1]);
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    // Then a program connects.
    let store = store(&certificates, &server).build();
    store.guard(kmipkit_agility::Mode::Enforce).unwrap();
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
    // A second file that says the same name: neither is published.
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "copy", &policy("payments", "DES, RC4", "AES"));
    assert!(server.refresh().is_empty());
    assert_eq!(version_of(&server, "payments"), before);
    // The file's own name does not matter: the name inside does.
    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    assert_eq!(server.refresh(), ["payments"]);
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
    let store = Store::builder(Source::kmip(
        move || {
            Client::builder("localhost")
                .port(port)
                .tls(config.clone())
                .connect()
        },
        ["payments"],
    ))
    .build();
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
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
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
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

/// A client of the server, as a program's.
fn client_of(certificates: &Certificates, server: &CentralServer) -> Client {
    Client::builder("localhost")
        .port(server.local_addr().port())
        .tls(certificates.config())
        .connect()
        .unwrap()
}

#[test]
fn a_store_listens_only_after_its_first_read() {
    let certificates = Certificates::new();
    let folder = folder("listens-after");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let version = version_of(&server, "payments");
    let store = store(&certificates, &server).build();
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(answered(&server, &version).is_none());
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    let (_, answer) = eventually("the answer", || answered(&server, &version));
    assert_eq!(answer, Answer::Applied);
}

#[test]
fn a_version_just_replaced_is_still_read_and_batches_use_the_placeholder() {
    use kmipkit::protocol::Identifier;
    use kmipkit::protocol::objects::ManagedObject;
    let certificates = Certificates::new();
    let folder = folder("replaced");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let server = server(&certificates, &folder);
    let mut client = client_of(&certificates, &server);
    let located = client
        .locate()
        .name("payments")
        .send()
        .unwrap()
        .unique_identifiers;
    assert_eq!(located.len(), 1);
    write(&folder, "payments", &policy("payments", "DES, RC4", "AES"));
    server.refresh();
    // Located before the new version, read after it.
    let old = client.get(located[0].clone()).send().unwrap();
    assert!(matches!(old.object, ManagedObject::OpaqueObject(_)));

    // Locate, then Get of what it found, in one message.
    let locate = client.locate().name("payments").into_request();
    let get = client.get(Identifier::placeholder()).into_request();
    let mut batch = client.batch();
    let _ = batch.add(&locate).unwrap();
    let got = batch.add(&get).unwrap();
    let results = batch.send().unwrap();
    assert_eq!(
        results.get(&got).unwrap().unique_identifier.to_string(),
        version_of(&server, "payments")
    );

    // A failure stops the batch, unless told to go on.
    let missing = client.get("no-such-version").into_request();
    let mut batch = client.batch();
    let _ = batch.add(&missing).unwrap();
    let after = batch.add(&locate).unwrap();
    assert!(matches!(
        batch.send().unwrap().get(&after),
        Err(kmipkit::Error::NotPerformed)
    ));
}

#[test]
fn stopping_ends_the_connections_that_read_too() {
    let certificates = Certificates::new();
    let folder = folder("stopped");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    let mut server = server(&certificates, &folder);
    let config = certificates.config();
    let port = server.local_addr().port();
    let store = Store::builder(Source::kmip(
        move || {
            Client::builder("localhost")
                .port(port)
                .tls(config.clone())
                .connect()
        },
        ["payments"],
    ))
    .build();
    let _guard = store.guard(kmipkit_agility::Mode::Enforce).unwrap();
    server.stop();
    let changes = store.refresh();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].kind, ChangeKind::Unavailable);
}

#[test]
fn what_is_not_a_file_is_left_out() {
    let certificates = Certificates::new();
    let folder = folder("not-files");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    std::fs::create_dir(folder.join("billing.yaml")).unwrap();
    #[cfg(unix)]
    {
        let made = std::process::Command::new("mkfifo")
            .arg(folder.join("pipe.yaml"))
            .status()
            .unwrap();
        assert!(made.success());
    }
    // A pipe read would block for ever: it is not read.
    let server = server(&certificates, &folder);
    assert_eq!(server.policies().len(), 1);
    assert!(server.refresh().is_empty());
}
