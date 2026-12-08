//! The client over HTTPS, and in the JSON and XML encodings: the listeners
//! of `servers/mod.rs` in front of the fake server.

mod certificates;
mod fake;
mod servers;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use certificates::Certificates;
use kmipkit::protocol::message::ResponseMessage;
use kmipkit::protocol::operations::{GetResponse, Payload};
use kmipkit::transport::https::HttpsTransport;
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::{Client, Error, Version, codec, ttlv};
use openssl::ssl::SslVersion;
use servers::{Reply, serve_https, serve_text};

/// Creates, fetches and destroys a key.
fn use_a_key(client: &mut Client, encoding: Encoding) {
    let created = client.create_aes_key(256).name("a key").send().unwrap();
    let key = client.get(&created.unique_identifier).send().unwrap();
    assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
    the_raw_message_is_the_one_received(&key, client.version(), encoding);
    client.destroy(&created.unique_identifier).send().unwrap();
    assert!(matches!(
        client.get(&created.unique_identifier).send(),
        Err(Error::Server { .. })
    ));
}

/// Only the field of the connection's encoding is filled, with the message
/// as the server sent it: reading it again gives the same response.
fn the_raw_message_is_the_one_received(key: &GetResponse, version: Version, encoding: Encoding) {
    let filled = [
        !key.raw_ttlv.is_empty(),
        !key.raw_json.is_empty(),
        !key.raw_xml.is_empty(),
    ];
    let tree = match encoding {
        Encoding::Ttlv => {
            assert_eq!(filled, [true, false, false]);
            assert_eq!(key.raw_ttlv.text(), None);
            ttlv::decode(key.raw_ttlv.bytes()).unwrap()
        }
        Encoding::Json => {
            assert_eq!(filled, [false, true, false]);
            codec::json::decode(key.raw_json.text().unwrap()).unwrap()
        }
        Encoding::Xml => {
            assert_eq!(filled, [false, false, true]);
            codec::xml::decode(key.raw_xml.text().unwrap()).unwrap()
        }
    };
    let message = ResponseMessage::decode(&tree).unwrap();
    let payload = message.batch_items[0].payload.as_ref().unwrap();
    assert_eq!(&GetResponse::decode(payload, version).unwrap(), key);
}

#[test]
fn create_get_destroy_over_https_in_every_encoding() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::KeepAlive);
    for (connection, encoding) in [Encoding::Ttlv, Encoding::Json, Encoding::Xml]
        .into_iter()
        .enumerate()
    {
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .https()
            .encoding(encoding)
            .connect()
            .unwrap();
        assert_eq!(client.version(), Version::V3_0);
        use_a_key(&mut client, encoding);

        // Discover Versions and four requests, all on one connection and
        // with the Content-Type of the encoding.
        let seen: Vec<_> = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(seen.len(), 5);
        for request in seen {
            assert_eq!(request, (connection, encoding.content_type().to_string()));
        }
    }
}

#[test]
fn the_connection_is_reopened_when_the_server_closes_it() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Close);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .https()
        .connect()
        .unwrap();
    use_a_key(&mut client, Encoding::Ttlv);
    let connections: Vec<_> = seen.lock().unwrap().iter().map(|(c, _)| *c).collect();
    assert_eq!(connections, [0, 1, 2, 3, 4]);
}

#[test]
fn chunked_responses_are_read() {
    let certificates = Certificates::new();
    let (port, seen) = serve_https(&certificates, Reply::Chunked);
    let transport = HttpsTransport::connect("localhost", port, &certificates.config())
        .unwrap()
        .with_encoding(Encoding::Xml);
    assert!(format!("{transport:?}").contains("path: \"/kmip\""));
    let mut client = Client::negotiate(transport).unwrap();
    use_a_key(&mut client, Encoding::Xml);
    assert!(seen.lock().unwrap().iter().all(|(c, _)| *c == 0));
}

#[test]
fn an_http_refusal_is_a_transport_error() {
    let certificates = Certificates::new();
    let (port, _) = serve_https(&certificates, Reply::KeepAlive);
    let connect = |path: &str| {
        Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .https_path(path)
            .version(Version::V2_1)
            .connect()
            .unwrap()
    };
    let error = connect("/elsewhere")
        .discover_versions()
        .send()
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "HTTP request failed: the server answered 404 Not Found"
    );
    assert!(matches!(error, Error::Transport(transport::Error::Http(_))));

    // A path cannot smuggle headers into the request.
    for path in ["kmip", "/kmip\r\nX-Injected: 1", "/k mip"] {
        let error = connect(path).discover_versions().send().unwrap_err();
        assert!(
            matches!(error, Error::Transport(transport::Error::Configuration(_))),
            "{path:?}"
        );
    }

    // A server that does not speak HTTP on that port.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    thread::spawn(move || {
        let mut stream = acceptor.accept(listener.accept().unwrap().0).unwrap();
        let mut request = [0; 16];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(b"220 not an HTTP server\r\n").unwrap();
    });
    let mut transport = HttpsTransport::connect("localhost", port, &certificates.config()).unwrap();
    match transport.exchange(&[]) {
        Err(transport::Error::Http(reason)) => assert!(reason.starts_with("not an HTTP response")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn json_and_xml_straight_over_tls() {
    let certificates = Certificates::new();
    for encoding in [Encoding::Json, Encoding::Xml] {
        let port = serve_text(&certificates, encoding);
        let mut client = Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .encoding(encoding)
            .connect()
            .unwrap();
        assert_eq!(client.version(), Version::V2_1);
        use_a_key(&mut client, encoding);
    }
}
