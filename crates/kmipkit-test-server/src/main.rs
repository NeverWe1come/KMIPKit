//! The fake servers of the Rust tests on the loopback interface, as a
//! program: what the tests of every binding (Java, Python, Go) run against.
//! KMIP 2.1 over TLS, and KMIP 3.0 (and 2.1) over HTTPS; the same ones
//! `crates/kmipkit-ffi/tests/c.rs` runs the C program of the C ABI against.
//! What they answer, and how (objects in memory, no rule of the states but
//! an Active key to encrypt with, an Encrypt that is a XOR with the key),
//! is in the documentation of `crates/kmipkit/tests/fake/mod.rs`: Create,
//! Register, Get, Get Attributes, Locate, Activate, Revoke, Destroy, Add,
//! Set, Modify and Delete Attribute, Encrypt, Decrypt, Discover Versions
//! and Query.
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
//! `kmipkit-test-server <directory> --unreadable` (with or without
//! `--echo`) also starts the server that answers every request straight
//! over TLS, in the encoding of the request, with a message that arrives
//! whole and cannot be read (`servers::serve_unreadable`: in JSON and XML a
//! tag KMIP does not have, `NoSuchTag`, with the value `hunter2`; in TTLV an
//! item of a type TTLV does not have), and prints its port on a line of its
//! own, `unreadable <port>`, after the others: what the tests of keeping
//! such an answer in the error (`keep_unread_answer`) send to.
//!
//! `kmipkit-test-server <directory> --other-identifier` (with or without the
//! others) also starts a server like the first, over TLS, whose answers name
//! another object than their request did: a *Unique Identifier* `id` the
//! request named comes back as `id-other` (`fake::about_another_object`;
//! Create and Register are answered as they are). It prints its port on a
//! line of its own, `other-identifier <port>`, last: what the tests of
//! `identifier_check` send to.
//!
//! `kmipkit-test-server <directory> --identity 'VENDOR|NAME|VERSION'`
//! (with or without the others, as many times as wanted) also starts, for
//! each, a server like the first, over TLS, whose answer to *Query* says it
//! is `VENDOR` (*Vendor Identification*), named `NAME` at `VERSION`
//! (*Server Name* and *Server Version* of *Server Information*); an empty
//! part is left out of the answer. It prints the port of each on a line of
//! its own, `identity <port>`, last, in the order they were given: what
//! the tests of detecting a server's profile send to. The first server
//! answers *Query* without saying who it is.
//!
//! `kmipkit-test-server <directory> --deviant LIST` (with or without the
//! others) also starts a server that departs from KMIP in the ways `LIST`
//! names, separated by commas (`deviant::Deviation::ALL`:
//! `masks-as-numbers`, `no-underscores`...; `cosmian` is those of Cosmian
//! KMS 5.30.0), over TLS and over HTTPS, and which says it is Cosmian KMS
//! 5.30.0. It prints its ports on a line of its own,
//! `deviant <tls port> <https port>`, last; and answers the line `deviant`
//! on its standard input with `deviant <live> <records>`, how many objects
//! it holds and how many records of destroyed ones: what the tests of the
//! probe (`kmipkit-probe`) run against.
//!
//! A test builds it with `cargo build -p kmipkit-test-server` and runs
//! `target/debug/kmipkit-test-server`.

// The modules are the tests' own: they have more than this program uses.
#![allow(missing_docs, dead_code, unreachable_pub)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/deviant/mod.rs"]
mod deviant;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::{env, fs, io};

fn main() {
    const USAGE: &str = "usage: kmipkit-test-server <directory> [--echo] [--unreadable] \
                         [--other-identifier] [--identity 'VENDOR|NAME|VERSION']... \
                         [--deviant LIST]";
    let mut arguments = env::args().skip(1);
    let directory = PathBuf::from(arguments.next().expect(USAGE));
    let (mut echo, mut unreadable, mut other) = (false, false, false);
    let mut identities: Vec<[String; 3]> = Vec::new();
    let mut deviations = None;
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--echo" => echo = true,
            "--unreadable" => unreadable = true,
            "--other-identifier" => other = true,
            "--identity" => {
                let identity = arguments.next().expect(USAGE);
                let parts: Vec<String> = identity.split('|').map(str::to_string).collect();
                identities.push(parts.try_into().expect(USAGE));
            }
            "--deviant" => {
                let list = arguments.next().expect(USAGE);
                deviations = Some(deviant::Deviation::parse(&list).expect(USAGE));
            }
            _ => panic!("{USAGE}"),
        }
    }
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
    if unreadable {
        let port = servers::serve_unreadable(&certificates);
        writeln!(out, "unreadable {port}").unwrap();
    }
    // Kept until the end: its port is served for as long as this runs.
    let other = other.then(|| servers::serve_other_identifier(&certificates));
    if let Some(other) = &other {
        writeln!(out, "other-identifier {}", other.port).unwrap();
    }
    // Kept until the end, as above.
    let identified: Vec<servers::Server> = identities
        .iter()
        .map(|[vendor, name, version]| {
            let server = servers::serve(&certificates, 0);
            server.state.lock().unwrap().identity(vendor, name, version);
            server
        })
        .collect();
    for server in &identified {
        writeln!(out, "identity {}", server.port).unwrap();
    }
    let deviant = deviations.map(|list| deviant::Deviant::start(&certificates, &list));
    if let Some(deviant) = &deviant {
        deviant.state().identity("cosmian", "Cosmian KMS", "5.30.0");
        writeln!(out, "deviant {} {}", deviant.tls_port, deviant.https_port).unwrap();
    }
    out.flush().unwrap();
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if let Some(deviant) = deviant.as_ref().filter(|_| line == "deviant") {
            let state = deviant.state();
            let (live, records) = (state.live().len(), state.records().len());
            writeln!(out, "deviant {live} {records}").unwrap();
            out.flush().unwrap();
            continue;
        }
        let stored = server.state.lock().unwrap().stored();
        writeln!(out, "stored {stored}").unwrap();
        out.flush().unwrap();
    }
}
