//! What a client does about its connection, over real TLS on the loopback
//! interface: opening it again when it is lost, repeating what is safe to
//! repeat, sharing connections between threads, and telling what happens.

mod certificates;
mod fake;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use certificates::Certificates;
use fake::FakeServer;
use kmipkit::client::{ClientBuilder, Connection, Event, Retry};
use kmipkit::protocol::credential::Credential;
use kmipkit::{Client, Error, Version, ttlv};
use openssl::ssl::{SslStream, SslVersion};

/// A server on a loopback port, whose state the test can look at.
struct Server {
    port: u16,
    state: Arc<Mutex<FakeServer>>,
    /// How many connections it has accepted.
    connections: Arc<AtomicUsize>,
}

/// Starts a server that serves every connection on a thread of its own and
/// closes each after `requests_per_connection` requests, as a server does
/// with a connection it considers idle. Zero means it never closes one.
fn serve(certificates: &Certificates, requests_per_connection: usize) -> Server {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(FakeServer::new(&[Version::V2_1])));
    let connections = Arc::new(AtomicUsize::new(0));
    let (shared, counter) = (Arc::clone(&state), Arc::clone(&connections));
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut stream) = acceptor.accept(connection.unwrap()) else {
                continue;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let state = Arc::clone(&shared);
            thread::spawn(move || {
                let mut served = 0;
                while let Some(request) = read_message(&mut stream) {
                    let response = state.lock().unwrap().handle(&request);
                    stream.write_all(&response).unwrap();
                    served += 1;
                    if served == requests_per_connection {
                        break;
                    }
                }
                let _ = stream.shutdown();
            });
        }
    });
    Server {
        port,
        state,
        connections,
    }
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

fn builder(certificates: &Certificates, server: &Server) -> ClientBuilder {
    Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
}

#[test]
fn a_lost_connection_is_opened_again_and_reads_are_repeated() {
    let certificates = Certificates::new();
    // Every connection serves one request and is closed.
    let server = serve(&certificates, 1);
    let mut client = builder(&certificates, &server).connect().unwrap();

    let created = client.create_aes_key(256).send().unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);

    // The connection is gone, which the client finds out when it asks. A
    // Get only reads: it is sent again on a new connection, and the call
    // never knows.
    for _ in 0..3 {
        let key = client.get(&created.unique_identifier).send().unwrap();
        assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 4);
}

#[test]
fn a_request_that_changes_the_server_is_not_repeated() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 1);
    let mut client = builder(&certificates, &server).connect().unwrap();
    client.create_aes_key(256).send().unwrap();

    // The server may have performed a Create whose answer was lost: the
    // client says the connection failed and repeats nothing.
    let lost = client.create_aes_key(256).send().unwrap_err();
    assert!(lost.is_connection_failure(), "{lost:?}");
    assert!(lost.hint().is_some());
    assert_eq!(server.state.lock().unwrap().stored(), 1);

    // It is not left unusable: the next call opens a connection.
    client.create_aes_key(256).send().unwrap();
    assert_eq!(server.state.lock().unwrap().stored(), 2);
}

#[test]
fn retries_can_be_turned_off_and_a_client_over_a_transport_never_retries() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 1);
    let mut client = builder(&certificates, &server)
        .retry(Retry::never())
        .connect()
        .unwrap();
    let created = client.create_aes_key(256).send().unwrap();
    let id = &created.unique_identifier;
    assert!(client.get(id).send().unwrap_err().is_connection_failure());
    // Reconnecting does not depend on retrying.
    client.get(id).send().unwrap();

    let transport = kmipkit::transport::tls::TlsTransport::connect(
        "localhost",
        server.port,
        &certificates.config(),
    )
    .unwrap();
    let mut client = Client::over(transport, Version::V2_1);
    client.get(id).send().unwrap();
    assert!(client.get(id).send().is_err());
    assert!(client.get(id).send().is_err(), "it cannot connect again");
}

#[test]
fn nothing_is_repeated_when_the_server_is_gone() {
    let certificates = Certificates::new();
    // A port nothing listens on.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let error = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .connect()
        .unwrap_err();
    assert!(error.is_connection_failure(), "{error:?}");
    assert!(error.hint().unwrap().contains("port"));
}

#[test]
fn a_connection_can_be_opened_and_closed_for_each_request() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let mut client = builder(&certificates, &server)
        .connection(Connection::PerRequest)
        .trace(move |event| log.lock().unwrap().push(event.clone()))
        .connect()
        .unwrap();
    // Connecting checked that the server is there, and kept nothing open.

    let created = client.create_aes_key(256).send().unwrap();
    client.get(&created.unique_identifier).send().unwrap();
    client.destroy(&created.unique_identifier).send().unwrap();
    // One connection each, although the server would have kept one open.
    assert_eq!(server.connections.load(Ordering::SeqCst), 4);
    // Nothing was lost, so nothing is reported as reconnecting.
    let reconnections = events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| matches!(event, Event::Reconnecting { .. }))
        .count();
    assert_eq!(reconnections, 0);

    // By default the same three requests share one connection.
    let mut client = builder(&certificates, &server).connect().unwrap();
    let created = client.create_aes_key(256).send().unwrap();
    client.get(&created.unique_identifier).send().unwrap();
    client.destroy(&created.unique_identifier).send().unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 5);
}

#[test]
fn a_pool_shares_its_connections_between_threads() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool(2);
    assert_eq!((pool.size(), pool.idle()), (2, 0));

    let workers: Vec<_> = (0..8)
        .map(|_| {
            let pool = pool.clone();
            thread::spawn(move || {
                for _ in 0..5 {
                    let mut client = pool.get().unwrap();
                    let created = client.create_aes_key(256).send().unwrap();
                    client.get(&created.unique_identifier).send().unwrap();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(server.state.lock().unwrap().stored(), 40);
    // Forty keys over at most two connections, both back in the pool.
    let opened = server.connections.load(Ordering::SeqCst);
    assert!((1..=2).contains(&opened), "{opened} connections");
    assert_eq!(pool.idle(), opened);

    // A pool that is full does not wait when asked not to.
    let first = pool.get().unwrap();
    let second = pool.get().unwrap();
    assert!(pool.try_get().is_none());
    drop(first);
    assert!(pool.try_get().is_some());
    drop(second);
}

#[test]
fn a_pool_that_cannot_connect_says_so_and_recovers() {
    let certificates = Certificates::new();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let pool = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool(1);
    // Each failure gives its place back: the pool never fills with nothing.
    for _ in 0..3 {
        assert!(matches!(pool.get(), Err(Error::Transport(_))));
    }
}

#[test]
fn a_trace_shows_every_exchange_without_its_secrets() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 2);
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let mut client = builder(&certificates, &server)
        .credential(Credential::UsernameAndPassword {
            username: "ana".into(),
            password: Some("hunter2".into()),
        })
        .trace(move |event| log.lock().unwrap().push(event.clone()))
        .connect()
        .unwrap();

    let created = client.create_aes_key(256).name("traced").send().unwrap();
    let key = client.get(&created.unique_identifier).send().unwrap();
    // The server closed the connection after two requests.
    client.get(&created.unique_identifier).send().unwrap();
    client.get("no such object").send().unwrap_err();

    let events = events.lock().unwrap();
    let kinds: Vec<&str> = events
        .iter()
        .map(|event| match event {
            Event::Request { .. } => "request",
            Event::Response { .. } => "response",
            Event::Reconnecting { .. } => "reconnecting",
            Event::Retrying { .. } => "retrying",
            Event::Failed { .. } => "failed",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "request",
            "response", // Create
            "request",
            "response", // Get
            "request",
            "retrying",
            "reconnecting",
            "response", // Get, on a lost connection
            "request",
            "response",
            "failed", // Get of nothing
        ]
    );

    let text: String = events.iter().map(|event| format!("{event}\n")).collect();
    // What happened can be followed...
    for shown in [
        "Operation: Create",
        "Operation: Get",
        "Name",
        "traced",
        "ana",
        "ItemNotFound",
    ] {
        assert!(text.contains(shown), "{shown} is not in:\n{text}");
    }
    // ...and no secret is in it: not the password, not the key.
    assert!(text.contains("Password: (hidden)"), "{text}");
    assert!(!text.contains("hunter2"));
    assert!(text.contains("KeyMaterial: (32 bytes, hidden)"), "{text}");
    let key_hex: String = key
        .object
        .key_bytes()
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    assert!(!text.to_uppercase().contains(&key_hex));
}
