//! The first request: connect, have the server make a key, read it back and
//! destroy it.
//!
//! This file is a whole program and uses nothing of the other examples, so
//! that it can be copied as the `src/main.rs` of a new project.
//!
//! ```text
//! KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//!     cargo run --example quickstart
//! ```

use std::env;
use std::process::ExitCode;

use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // An error says what happened; its hint, what may fix it.
            eprintln!("error: {error}");
            if let Some(hint) = error.hint() {
                eprintln!("hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Error> {
    // Where the server is, from the environment.
    let host = env::var("KMIP_HOST").unwrap_or_else(|_| "localhost".into());
    let port = match env::var("KMIP_PORT") {
        Ok(port) => port.parse().expect("KMIP_PORT is a number"),
        Err(_) => 5696,
    };

    // Whom to trust (the authority that signed the server's certificate)
    // and who we are (a client certificate and its private key).
    let mut tls = TlsConfig::new();
    if let Ok(ca) = env::var("KMIP_CA") {
        tls = tls.ca_file(ca);
    }
    if let (Ok(certificate), Ok(key)) = (env::var("KMIP_CERT"), env::var("KMIP_KEY")) {
        tls = tls.identity_files(certificate, key);
    }

    // Connecting agrees on the newest KMIP version both ends speak.
    let mut client = Client::builder(host).port(port).tls(tls).connect()?;
    println!("connected, speaking KMIP {}", client.version());

    // The server makes a 256-bit AES key and answers with its identifier.
    let created = client
        .create_aes_key(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()?;
    let id = created.unique_identifier;
    println!("created {id}");

    // Get returns the object. Its bytes are erased from memory when `got`
    // is dropped.
    let got = client.get(&id).send()?;
    let bytes = got.object.key_bytes().map_or(0, <[u8]>::len);
    println!("read it back: {bytes} bytes of key");

    client.destroy(&id).send()?;
    println!("destroyed {id}");
    Ok(())
}
