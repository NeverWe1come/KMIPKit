//! A guard on the asynchronous client, over TLS against the fake server of
//! the library's tests: a key made by recipe, and a refusal.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use certificates::Certificates;
use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::{Client, ErrorKind, Version};
use kmipkit_agility::{Guard, Mode, Policy};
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
