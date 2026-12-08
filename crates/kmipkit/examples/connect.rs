//! Connect to a KMIP server with mutual TLS and ask it what it can do.
//!
//! This is the first thing to run against a new server: if it works, the
//! certificates are right, and it prints which KMIP versions and operations
//! the server offers.
//!
//! ```text
//! KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//!     cargo run --example connect
//! ```

mod common;

use std::env;
use std::process::ExitCode;

use kmipkit::spec::QueryFunction;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    match example() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn example() -> Result<(), Error> {
    let host = env::var("KMIP_HOST").unwrap_or_else(|_| "localhost".into());

    // Mutual TLS: the client checks the server's certificate against an
    // authority, and proves who it is with a certificate of its own. Most
    // KMIP servers identify the user by that certificate.
    let mut tls = TlsConfig::new();
    if let Ok(ca) = env::var("KMIP_CA") {
        tls = tls.ca_file(ca); // otherwise, the authorities of the system
    }
    if let (Ok(certificate), Ok(key)) = (env::var("KMIP_CERT"), env::var("KMIP_KEY")) {
        tls = tls.identity_files(certificate, key);
    }

    // TTLV over TLS on port 5696 is what every KMIP server offers. Others:
    //   .port(9998).https()                 messages in HTTPS requests
    //   .encoding(Encoding::Json)           JSON instead of TTLV
    //   .version(Version::V2_1)             do not ask, speak this version
    //   .credential(Credential::...)        a user name and password too
    let mut builder = Client::builder(&host).tls(tls);
    if let Ok(port) = env::var("KMIP_PORT") {
        builder = builder.port(port.parse().expect("KMIP_PORT is a number"));
    }

    // Connecting agrees on the newest KMIP version both ends speak.
    let mut client = builder.connect()?;
    println!("connected to {host}, speaking KMIP {}", client.version());

    let versions = client.discover_versions().send()?;
    let versions: Vec<String> = versions
        .protocol_versions
        .iter()
        .map(|version| format!("{}.{}", version.major, version.minor))
        .collect();
    println!("the server speaks KMIP {}", versions.join(", "));

    let answer = client
        .query([
            QueryFunction::QueryServerInformation,
            QueryFunction::QueryOperations,
            QueryFunction::QueryObjects,
        ])
        .send()?;
    if let Some(vendor) = &answer.vendor_identification {
        println!("vendor: {vendor}");
    }
    let list = |items: Vec<String>| items.join(", ");
    println!(
        "operations: {}",
        list(answer.operations.iter().map(ToString::to_string).collect())
    );
    println!(
        "object types: {}",
        list(
            answer
                .object_types
                .iter()
                .map(ToString::to_string)
                .collect()
        )
    );
    Ok(())
}
