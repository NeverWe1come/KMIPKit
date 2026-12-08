//! Starts the servers of the Rust tests for the Python tests: KMIP 2.1 over
//! TLS, and KMIP 3.0 and 2.1 over HTTPS, on loopback ports, with
//! certificates made for the run. Writes the certificates into the directory
//! given, prints `<tls port> <https port>` and serves until its standard
//! input closes. A line `stored` on it is answered with how many objects the
//! TLS server holds.

#[path = "../../../../../crates/kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../../../../crates/kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../../../../crates/kmipkit/tests/servers/mod.rs"]
mod servers;

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::{env, fs, io};

use certificates::Certificates;

fn main() {
    let directory = PathBuf::from(env::args().nth(1).expect("a directory for the certificates"));
    let certificates = Certificates::new();
    let write = |name: &str, contents: Vec<u8>| fs::write(directory.join(name), contents).unwrap();
    write("ca.pem", certificates.authority.certificate_pem());
    write("client.pem", certificates.client.certificate_pem());
    write("client.key", certificates.client.key_pem());
    write("server.pem", certificates.server.certificate_pem());
    write("server.key", certificates.server.key_pem());

    let server = servers::serve(&certificates, 0);
    let (https_port, _seen) = servers::serve_https(&certificates, servers::Reply::KeepAlive);
    let mut out = io::stdout();
    writeln!(out, "{} {https_port}", server.port).unwrap();
    out.flush().unwrap();

    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.trim() == "stored" {
            writeln!(out, "{}", server.state.lock().unwrap().stored()).unwrap();
            out.flush().unwrap();
        }
    }
}
