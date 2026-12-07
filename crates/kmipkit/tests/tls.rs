//! The client over real TLS: a listener on the loopback interface, with
//! certificates made for the test, in front of the fake server
//! (`fake/mod.rs`).
//!
//! Covers what `docs/decisions/0008-tls-with-openssl.md` asks to be tested:
//! verification of the server's certificate and name, client certificates,
//! the minimum protocol version and timeouts.

mod fake;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use fake::FakeServer;
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit::transport::{self, Transport};
use kmipkit::{Client, Error, Version, ttlv};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    SslAcceptor, SslConnector, SslMethod, SslOptions, SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};

/// A certificate and its private key.
struct Identity {
    certificate: X509,
    key: PKey<Private>,
}

impl Identity {
    fn certificate_pem(&self) -> Vec<u8> {
        self.certificate.to_pem().unwrap()
    }

    fn key_pem(&self) -> Vec<u8> {
        self.key.private_key_to_pem_pkcs8().unwrap()
    }
}

/// Makes a certificate for `name`, signed by `issuer` (or by itself, as a
/// certificate authority). `dns` is the host name it is valid for.
fn identity(name: &str, issuer: Option<&Identity>, dns: Option<&str>) -> Identity {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(name.len() as u32 + 1).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&subject).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    match issuer {
        Some(issuer) => {
            builder
                .set_issuer_name(issuer.certificate.subject_name())
                .unwrap();
            if let Some(dns) = dns {
                let context = builder.x509v3_context(Some(&issuer.certificate), None);
                let names = SubjectAlternativeName::new()
                    .dns(dns)
                    .build(&context)
                    .unwrap();
                builder.append_extension(names).unwrap();
            }
            builder.sign(&issuer.key, MessageDigest::sha256()).unwrap();
        }
        None => {
            builder.set_issuer_name(&subject).unwrap();
            let authority = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(authority).unwrap();
            builder.sign(&key, MessageDigest::sha256()).unwrap();
        }
    }
    Identity {
        certificate: builder.build(),
        key,
    }
}

/// The certificates of one test: an authority, a server certificate for
/// `localhost` and a client certificate.
struct Certificates {
    authority: Identity,
    server: Identity,
    client: Identity,
}

impl Certificates {
    fn new() -> Certificates {
        let authority = identity("Test CA", None, None);
        Certificates {
            server: identity("server", Some(&authority), Some("localhost")),
            client: identity("client", Some(&authority), None),
            authority,
        }
    }

    /// Settings that trust the authority and present the client certificate.
    fn config(&self) -> TlsConfig {
        TlsConfig::new()
            .ca_pem(self.authority.certificate_pem())
            .identity_pem(self.client.certificate_pem(), self.client.key_pem())
            .timeout(Some(Duration::from_secs(10)))
    }
}

/// Starts a KMIP server on a free loopback port and returns the port. It
/// requires a client certificate signed by the authority and serves
/// connections one after another until the test process ends.
fn serve(certificates: &Certificates, tls: SslVersion) -> u16 {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_min_proto_version(Some(tls)).unwrap();
    acceptor.set_max_proto_version(Some(tls)).unwrap();
    acceptor
        .set_certificate(&certificates.server.certificate)
        .unwrap();
    acceptor.set_private_key(&certificates.server.key).unwrap();
    acceptor
        .cert_store_mut()
        .add_cert(certificates.authority.certificate.clone())
        .unwrap();
    acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    let acceptor = acceptor.build();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut server = FakeServer::new(&[Version::V3_0, Version::V2_1]);
        for connection in listener.incoming() {
            if let Ok(mut stream) = acceptor.accept(connection.unwrap()) {
                while let Some(request) = read_message(&mut stream) {
                    stream.write_all(&server.handle(&request)).unwrap();
                }
            }
        }
    });
    port
}

fn read_message(stream: &mut SslStream<TcpStream>) -> Option<Vec<u8>> {
    let mut header = [0; ttlv::HEADER_LEN];
    stream.read_exact(&mut header).ok()?;
    let length = ttlv::message_length(&header, &ttlv::Limits::default()).ok()?;
    let mut message = vec![0; length];
    message[..ttlv::HEADER_LEN].copy_from_slice(&header);
    stream.read_exact(&mut message[ttlv::HEADER_LEN..]).ok()?;
    Some(message)
}

#[test]
fn create_get_destroy_over_tls() {
    let certificates = Certificates::new();
    for (tls, name) in [
        (SslVersion::TLS1_3, "TLSv1.3"),
        (SslVersion::TLS1_2, "TLSv1.2"),
    ] {
        let port = serve(&certificates, tls);
        let transport = TlsTransport::connect("localhost", port, &certificates.config()).unwrap();
        assert_eq!(transport.tls_version(), name);
        assert!(transport.cipher_suite().is_some());
        drop(transport);

        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .connect()
            .unwrap();
        assert_eq!(client.version(), Version::V3_0);
        let created = client.create_aes_key(256).name("over tls").send().unwrap();
        let key = client.get(&created.unique_identifier).send().unwrap();
        assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
        client.destroy(&created.unique_identifier).send().unwrap();
        assert!(matches!(
            client.get(&created.unique_identifier).send(),
            Err(Error::Server { .. })
        ));
    }
}

#[test]
fn the_client_identity_can_be_a_pkcs12_archive_or_files() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let trust = || TlsConfig::new().ca_pem(certificates.authority.certificate_pem());
    let connect = |config: TlsConfig| {
        Client::builder("localhost")
            .port(port)
            .tls(config)
            .version(Version::V2_1)
            .connect()
            .and_then(|mut client| client.discover_versions().send())
    };

    let archive = Pkcs12::builder()
        .name("client")
        .pkey(&certificates.client.key)
        .cert(&certificates.client.certificate)
        .build2("password")
        .unwrap()
        .to_der()
        .unwrap();
    connect(trust().identity_pkcs12(archive.clone(), "password")).unwrap();
    assert!(matches!(
        connect(trust().identity_pkcs12(archive, "wrong")),
        Err(Error::Transport(transport::Error::Configuration(_)))
    ));

    let directory = std::env::temp_dir().join(format!("kmipkit-tls-test-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = |name: &str, contents: Vec<u8>| {
        let path = directory.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    };
    let files = TlsConfig::new()
        .ca_file(file("ca.pem", certificates.authority.certificate_pem()))
        .identity_files(
            file("cert.pem", certificates.client.certificate_pem()),
            file("key.pem", certificates.client.key_pem()),
        );
    connect(files).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();

    let missing = trust().identity_files("/nonexistent/cert.pem", "/nonexistent/key.pem");
    let error = connect(missing).unwrap_err();
    assert!(
        error.to_string().contains("/nonexistent/cert.pem"),
        "{error}"
    );
    // A key that is not the certificate's.
    let mismatched = trust().identity_pem(
        certificates.client.certificate_pem(),
        certificates.server.key_pem(),
    );
    assert!(matches!(
        connect(mismatched),
        Err(Error::Transport(transport::Error::Configuration(_)))
    ));
}

#[test]
fn the_server_certificate_must_be_trusted_and_match_the_name() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let connect = |host: &str, config: TlsConfig| TlsTransport::connect(host, port, &config);
    let handshake_failed =
        |result: Result<TlsTransport, _>| matches!(result, Err(transport::Error::Handshake(_)));

    // An authority that did not sign the server's certificate; then the
    // system's authorities, which did not either.
    let other = Certificates::new();
    let untrusting = certificates
        .config()
        .ca_pem(other.authority.certificate_pem());
    let only_other = TlsConfig::new()
        .ca_pem(other.authority.certificate_pem())
        .identity_pem(
            certificates.client.certificate_pem(),
            certificates.client.key_pem(),
        );
    assert!(
        connect("localhost", untrusting).is_ok(),
        "any of the authorities given"
    );
    assert!(handshake_failed(connect("localhost", only_other)));
    let system = TlsConfig::new().identity_pem(
        certificates.client.certificate_pem(),
        certificates.client.key_pem(),
    );
    assert!(handshake_failed(connect("localhost", system.clone())));

    // The certificate is for "localhost", not for the address.
    assert!(handshake_failed(connect(
        "127.0.0.1",
        certificates.config()
    )));
    assert!(connect("127.0.0.1", certificates.config().server_name("localhost")).is_ok());

    // Verification can be turned off, explicitly.
    assert!(connect("127.0.0.1", system.insecure_skip_verification()).is_ok());
}

#[test]
fn the_server_can_require_a_client_certificate() {
    let certificates = Certificates::new();
    let trust = || TlsConfig::new().ca_pem(certificates.authority.certificate_pem());
    let other = Certificates::new();
    let stranger = trust().identity_pem(other.client.certificate_pem(), other.client.key_pem());
    for tls in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
        let port = serve(&certificates, tls);
        // In TLS 1.3 the server's refusal arrives after the client's
        // handshake is over, so it may surface in the first exchange.
        for config in [trust(), stranger.clone()] {
            let result = Client::builder("localhost")
                .port(port)
                .tls(config)
                .connect();
            assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
        }
    }
}

#[test]
fn tls_older_than_1_2_is_refused() {
    let certificates = Certificates::new();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    // OpenSSL only allows TLS 1.1 at security level 0.
    acceptor.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
    acceptor.clear_options(SslOptions::NO_TLSV1_1);
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    acceptor
        .set_certificate(&certificates.server.certificate)
        .unwrap();
    acceptor.set_private_key(&certificates.server.key).unwrap();
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let _ = acceptor.accept(connection.unwrap());
        }
    });
    // The server works: a client that allows TLS 1.1 connects.
    let mut lenient = SslConnector::builder(SslMethod::tls_client()).unwrap();
    lenient.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
    lenient
        .set_min_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    lenient.set_verify(SslVerifyMode::NONE);
    let tcp = TcpStream::connect(("localhost", port)).unwrap();
    let stream = lenient.build().connect("localhost", tcp).unwrap();
    assert_eq!(stream.ssl().version_str(), "TLSv1.1");

    let config = certificates.config().cipher_list("ALL:@SECLEVEL=0");
    let result = TlsTransport::connect("localhost", port, &config);
    assert!(
        matches!(result, Err(transport::Error::Handshake(_))),
        "{result:?}"
    );
}

#[test]
fn a_silent_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        // Accepts and never answers the handshake.
        let connections: Vec<_> = listener.incoming().collect();
        drop(connections);
    });
    let config = TlsConfig::new().timeout(Some(Duration::from_millis(300)));
    let started = Instant::now();
    let result = TlsTransport::connect("localhost", port, &config);
    assert!(
        matches!(result, Err(transport::Error::Handshake(_))),
        "{result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn invalid_settings_are_reported_before_connecting() {
    // Port 9 would refuse the connection; the settings fail first.
    let connect = |config: TlsConfig| TlsTransport::connect("localhost", 9, &config);
    for config in [
        TlsConfig::new().ca_pem("not a certificate"),
        TlsConfig::new().ca_file("/nonexistent/ca.pem"),
        TlsConfig::new().cipher_list("NO-SUCH-CIPHER"),
        TlsConfig::new().identity_pkcs12(vec![1, 2, 3], ""),
    ] {
        let result = connect(config);
        assert!(
            matches!(result, Err(transport::Error::Configuration(_))),
            "{result:?}"
        );
    }
    let refused = connect(TlsConfig::new());
    assert!(
        matches!(refused, Err(transport::Error::Io(_))),
        "{refused:?}"
    );

    let debug = format!("{:?}", TlsConfig::new().identity_pkcs12(vec![1], "hunter2"));
    assert!(!debug.contains("hunter2"), "{debug}");
}

#[test]
fn oversized_responses_are_refused() {
    let certificates = Certificates::new();
    let port = serve(&certificates, SslVersion::TLS1_3);
    let limits = ttlv::Limits {
        max_message_size: 64,
        ..ttlv::Limits::default()
    };
    let mut transport =
        TlsTransport::connect("localhost", port, &certificates.config().limits(limits)).unwrap();
    // Any request: the fake server's answer is longer than 64 bytes.
    let result = transport.exchange(&[0x42, 0x00, 0x78, 0x01, 0, 0, 0, 0]);
    assert!(
        matches!(result, Err(transport::Error::Framing(_))),
        "{result:?}"
    );
}
