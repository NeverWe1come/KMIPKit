//! What every example shares: where the server is, and what to do when a
//! call fails. Not an example itself.
//!
//! The server is named with environment variables, so that the examples run
//! against any KMIP server without editing them:
//!
//! | Variable | Meaning | Default |
//! |---|---|---|
//! | `KMIP_HOST` | Host name of the server. | `localhost` |
//! | `KMIP_PORT` | Port. | 5696 |
//! | `KMIP_CA` | PEM file with the authority that signed the server's certificate. | the system's |
//! | `KMIP_CERT`, `KMIP_KEY` | PEM files with the client certificate and its key. | none |
//! | `KMIP_TRACE` | Set to anything to print every message exchanged. | off |
#![allow(dead_code)]

use std::env;
use std::process::ExitCode;

use kmipkit::client::ClientBuilder;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::RevocationReasonCode;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};

/// A variable of the environment, or `None` if it is not set or is empty.
pub fn variable(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

/// How to connect to the server the environment names. `connect.rs` does
/// the same step by step.
pub fn builder() -> ClientBuilder {
    let mut tls = TlsConfig::new();
    if let Some(ca) = variable("KMIP_CA") {
        tls = tls.ca_file(ca);
    }
    if let (Some(certificate), Some(key)) = (variable("KMIP_CERT"), variable("KMIP_KEY")) {
        tls = tls.identity_files(certificate, key);
    }
    let host = variable("KMIP_HOST").unwrap_or_else(|| "localhost".into());
    let mut builder = Client::builder(host).tls(tls);
    if let Some(port) = variable("KMIP_PORT") {
        builder = builder.port(port.parse().expect("KMIP_PORT is a number"));
    }
    if variable("KMIP_TRACE").is_some() {
        builder = builder.trace(|event| eprintln!("{event}"));
    }
    builder
}

/// Says why an example failed and, when the library knows, what may fix it.
pub fn report(error: &Error) -> ExitCode {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
    ExitCode::FAILURE
}

/// Connects and runs an example, reporting its error if it fails.
pub fn run(example: impl FnOnce(&mut Client) -> Result<(), Error>) -> ExitCode {
    match builder()
        .connect()
        .and_then(|mut client| example(&mut client))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report(&error),
    }
}

/// Removes an object from the server whatever state it is in, so that an
/// example leaves nothing behind. `key_lifecycle.rs` explains the steps.
pub fn retire(client: &mut Client, id: &Identifier) {
    let reason = RevocationReason {
        code: RevocationReasonCode::CessationOfOperation.into(),
        message: None,
    };
    // Only an active object needs revoking: the result does not matter.
    let _ = client.revoke(id, reason).send();
    if let Err(error) = client.destroy(id).send() {
        eprintln!("could not destroy {id}: {error}");
    }
}

/// A name no other run of the examples uses.
pub fn unique_name(what: &str) -> String {
    format!("kmipkit-example-{what}-{}", std::process::id())
}
