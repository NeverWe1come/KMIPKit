//! A guard on the asynchronous client, over TLS against the fake server of
//! the library's tests: a key made by recipe, a refusal, a rotation and an
//! inventory.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use certificates::Certificates;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::{Client, ErrorKind, Version};
use kmipkit_agility::{Guard, InventoryOptions, Mode, Policy, RotateOptions};
use servers::serve;

const POLICY: &str = "\
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
rules:
  - rule: no-des
    operations: [Create]
    field: Cryptographic Algorithm
    deny: DES
  - rule: group
    operations: [Create]
    field: Object Group
    fill: payments
";

#[tokio::test]
async fn the_asynchronous_client_makes_keys_by_recipe_and_is_refused_the_same() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let guard = Guard::new(Policy::from_yaml(POLICY).unwrap(), Mode::Enforce);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .request_hook(guard.hook())
        .connect_async()
        .await
        .unwrap();

    guard
        .create_key_async(&mut client, "payments-dek", "payments-2026")
        .await
        .unwrap();
    let received = format!("{:?}", server.state.lock().unwrap().received.last());
    assert!(received.contains("payments-2026"), "{received}");
    assert!(
        received.contains("ObjectGroup: TextString(\"payments\")"),
        "{received}"
    );

    let error = client
        .create_symmetric_key(CryptographicAlgorithm::Des, 64)
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    assert_eq!(server.state.lock().unwrap().stored(), 1);
}

#[tokio::test]
async fn the_asynchronous_client_rotates_and_lists_the_same() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let recipes = POLICY.replace(
        "object_type: Symmetric Key\n",
        "object_type: Symmetric Key\n    rotate_every: 90 days\n",
    );
    let guard = Guard::new(Policy::from_yaml(&recipes).unwrap(), Mode::Enforce);
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .request_hook(guard.hook())
        .connect_async()
        .await
        .unwrap();
    // On another thread: the futures are Send.
    tokio::spawn(async move {
        let made = guard
            .create_key_async(&mut client, "payments-dek", "k")
            .await
            .unwrap();
        let old = made.unique_identifier.clone();
        client.activate(&old).send().await.unwrap();
        assert_eq!(guard.key_async(&mut client, "k").await.unwrap(), old);

        let options = RotateOptions::default();
        let rotated = guard
            .rotate_async(&mut client, "payments-dek", "k", options)
            .await
            .unwrap();
        assert_eq!(rotated.replaced, made);
        assert_eq!(rotated.problems, []);
        let new = rotated.created.unique_identifier;
        assert_eq!(guard.key_async(&mut client, "k").await.unwrap(), new);
        let again = guard
            .rotate_if_due_async(&mut client, "payments-dek", "k", options)
            .await
            .unwrap();
        assert_eq!(again, None);

        let inventory = guard
            .inventory_async(&mut client, InventoryOptions::default())
            .await
            .unwrap();
        assert!(inventory.complete);
        let found: Vec<_> = inventory.keys.iter().map(|key| &key.names[..]).collect();
        assert_eq!(found, [&[][..], &["k".to_string()]]);
    })
    .await
    .unwrap();
}
