//! What the examples of a central server share: a folder of the server's
//! own, and the program that listens to it.
#![allow(dead_code)] // each example uses a different part

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use kmipkit::Client;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsConfig;
use kmipkit_agility::{CentralServer, Change, Guard, Mode, Source, Store};

use crate::common;

/// Runs `run` with a new folder for the central server, removed after; a
/// real server is given a folder of its own.
pub fn in_folder(
    name: &str,
    run: impl FnOnce(&Path) -> Result<(), Box<dyn std::error::Error>>,
) -> ExitCode {
    let folder = std::env::temp_dir().join(common::unique_name(name));
    let outcome = run(&folder);
    let _ = std::fs::remove_dir_all(&folder);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The variable `name`, which must be set.
pub fn variable(name: &str) -> Result<String, String> {
    common::variable(name).ok_or_else(|| format!("{name} is not set"))
}

/// The central server's certificate for `localhost` and its key
/// (`CENTRAL_CERT`, `CENTRAL_KEY`); it asks the programs for certificates
/// signed by the authority of `KMIP_CA`.
pub fn listener() -> Result<ListenerConfig, String> {
    Ok(ListenerConfig::new()
        .identity_files(variable("CENTRAL_CERT")?, variable("CENTRAL_KEY")?)
        .ca_file(variable("KMIP_CA")?))
}

/// The program: a store of the central server on `port` of `localhost`,
/// which reads each policy from it and listens to what it pushes, on a
/// connection of its own with the certificate of `KMIP_CERT`; a guard of
/// it, in Enforce mode; and every change it tells.
pub fn listen(port: u16) -> Result<(Store, Guard, Receiver<Change>), Box<dyn std::error::Error>> {
    let tls = TlsConfig::new()
        .ca_file(variable("KMIP_CA")?)
        .identity_files(variable("KMIP_CERT")?, variable("KMIP_KEY")?);
    let store = Store::builder(Source::central(move || {
        Client::builder("localhost")
            .port(port)
            .tls(tls.clone())
            .connect()
    }))
    .build();
    let guard = store.guard(Mode::Enforce)?;
    let (told, changes) = mpsc::channel();
    store.on_change(move |change| {
        let _ = told.send(change.clone());
    });
    Ok((store, guard, changes))
}

/// Waits until the program listens to the server.
pub fn wait_listening(server: &CentralServer) -> Result<(), Box<dyn std::error::Error>> {
    for _ in 0..100 {
        if server.clients().iter().any(|client| client.listening) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the program does not listen".into())
}
