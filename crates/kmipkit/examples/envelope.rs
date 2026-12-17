//! Envelope encryption: seal data here with a key of its own, used once,
//! that a key of the KMS protects. The KMS sees 32 bytes per message, never
//! the data, and its key never leaves it.
//!
//! The context (`table=users;column=iban`) is not stored: data opens only
//! with the context it was sealed with. docs/envelope.md says when to use
//! this, and how.
//!
//! ```text
//! cargo run --example envelope
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::envelope::{self, Envelope};
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::{Client, Error, ErrorKind};

fn main() -> ExitCode {
    common::run(|client| {
        let created = client
            .create_aes_key(256)
            .name(common::unique_name("envelope"))
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .send()?;
        let key = created.unique_identifier;
        client.activate(&key).send()?;

        let result = example(client, &key.to_string());
        common::retire(client, &key);
        result
    })
}

fn example(client: &mut Client, key: &str) -> Result<(), Error> {
    let envelope = Envelope::new(key);
    let iban = b"ES91 2100 0418 4502 0005 1332";
    let context = b"table=users;column=iban";

    // One Encrypt of the KMS: it encrypts the data key, not the data.
    let sealed = envelope.seal(client, iban, context)?;
    // What the sealed data says of itself, without the KMS.
    let info = envelope::info(&sealed)?;
    let named = if info.key == key {
        "created here"
    } else {
        &info.key
    };
    println!(
        "{} bytes sealed to {}, under the KMS key {named}",
        iban.len(),
        sealed.len()
    );

    // One Decrypt of the KMS. The data is a `Secret`, erased when dropped.
    let opened = envelope.open(client, &sealed, context)?;
    println!("opened: {}", String::from_utf8_lossy(&opened));

    // With another context it does not open.
    let moved = envelope.open(client, &sealed, b"table=users;column=name");
    match moved {
        Err(error) if error.kind() == ErrorKind::Integrity => {
            println!("with another context: {}", error.kind());
            Ok(())
        }
        _ => panic!("sealed data opened with another context"),
    }
}
