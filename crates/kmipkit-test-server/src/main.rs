//! The fake servers of the Rust tests on the loopback interface, as a
//! program: what the tests of every binding (Java, Python, Go) run against.
//! KMIP 2.1 over TLS, and KMIP 3.0 (and 2.1) over HTTPS; the same ones
//! `crates/kmipkit-ffi/tests/c.rs` runs the C program of the C ABI against.
//!
//! `kmipkit-test-server <directory>` writes the certificates there (ca.pem,
//! client.pem, client.key, server.pem, server.key, and the client's key
//! encrypted with the passphrase `kmipkit test passphrase`,
//! client-encrypted.key), prints one line
//! `ready <tls port> <https port>`, and then answers each line it reads on
//! its standard input with `stored <n>`: how many objects the TLS server
//! holds (a test that cleans up after itself leaves none). It ends when its
//! standard input is closed.
//!
//! `kmipkit-test-server <directory> --echo` also starts the server that
//! answers each JSON or XML request straight over TLS with a failure whose
//! message is the request as it arrived (`servers::serve_echo`, KMIP 2.1,
//! which answers *Discover Versions* with a failure too: its clients name
//! one version), and prints its port on a second line, `echo <port>`, right
//! after the first: what the tests of the settings of every binding look at
//! to see what their client wrote on the wire. The first line is the same
//! with or without it.
//!
//! A test builds it with `cargo build -p kmipkit-test-server` and runs
//! `target/debug/kmipkit-test-server`.

// The modules are the tests' own: they have more than this program uses.
#![allow(missing_docs, dead_code, unreachable_pub)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::{env, fs, io};

fn main() {
    const USAGE: &str = "usage: kmipkit-test-server <directory> [--echo]";
    let mut arguments = env::args().skip(1);
    let directory = PathBuf::from(arguments.next().expect(USAGE));
    let echo = match arguments.next().as_deref() {
        None => false,
        Some("--echo") => true,
        Some(_) => panic!("{USAGE}"),
    };
    fs::create_dir_all(&directory).unwrap();
    let certificates = certificates::Certificates::new();
    let write = |name: &str, contents: Vec<u8>| fs::write(directory.join(name), contents).unwrap();
    write("ca.pem", certificates.authority.certificate_pem());
    write("client.pem", certificates.client.certificate_pem());
    write("client.key", certificates.client.key_pem());
    write(
        "client-encrypted.key",
        certificates.client.encrypted_key_pem(),
    );
    write("server.pem", certificates.server.certificate_pem());
    write("server.key", certificates.server.key_pem());

    let server = servers::serve(&certificates, 0);
    let (https_port, _seen) = servers::serve_https(&certificates, servers::Reply::KeepAlive);
    let mut out = io::stdout().lock();
    writeln!(out, "ready {} {https_port}", server.port).unwrap();
    if echo {
        writeln!(out, "echo {}", servers::serve_echo(&certificates)).unwrap();
    }
    out.flush().unwrap();
    for line in io::stdin().lock().lines() {
        if line.is_err() {
            break;
        }
        let stored = server.state.lock().unwrap().stored();
        writeln!(out, "stored {stored}").unwrap();
        out.flush().unwrap();
    }
}
