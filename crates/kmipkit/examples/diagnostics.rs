//! Find out why something does not work: see the messages, check a request
//! before sending it, and read what an error suggests.
//!
//! ```text
//! cargo run --example diagnostics
//! ```

mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    // 1. A trace: every message, as it is exchanged. The text has no
    //    secrets in it (keys, data and passwords are shown as their size),
    //    so it can go to a log.
    let builder = common::builder().trace(|event| eprintln!("{event}\n"));
    match builder
        .connect()
        .and_then(|mut client| example(&mut client))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn example(client: &mut Client) -> Result<(), Error> {
    // 2. A request can be seen and checked before it is sent. `preview` is
    //    the message as it would travel; `validate` says whether it can be
    //    written in the KMIP version of the connection.
    let call = client
        .create_aes_key(256)
        .name(common::unique_name("diagnostics"))
        .usage(CryptographicUsageMask::ENCRYPT);
    println!("--- what would be sent ---\n{}", call.preview()?);
    call.validate()?;
    let key = call.send()?.unique_identifier;

    // Something this version of KMIP does not have is found without the
    // server: before KMIP 3.0 an object cannot be fetched by its name.
    let by_name = client.get(Identifier::Name("backups".into()));
    if let Err(error) = by_name.validate() {
        println!("--- not valid in KMIP {} ---\n{error}\n", client.version());
    }

    // 3. An error says what happened; its hint, when there is one, what to
    //    try. The trace has printed both already.
    if let Err(error) = client.get("there is no such object").send() {
        println!("--- an error ---\n{error}");
        if let Some(hint) = error.hint() {
            println!("hint: {hint}");
        }
        // Errors are data, too: a program can tell them apart.
        if let Error::Server { reason, .. } = &error {
            println!("result reason: {reason:?}");
        }
        println!("connection failure: {}", error.is_connection_failure());
    }

    // 4. A response keeps the message it was read from, exactly as it
    //    arrived, for when even the trace is not enough.
    let got = client.get(&key).send()?;
    println!(
        "\n--- the raw response: {} bytes of TTLV ---",
        got.raw_ttlv.bytes().len()
    );

    common::retire(client, &key);
    Ok(())
}
