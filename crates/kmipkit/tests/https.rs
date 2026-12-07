//! The client over HTTPS, and in the JSON and XML encodings: listeners on
//! the loopback interface in front of the fake server (`fake/mod.rs`).
//!
//! The HTTP server here is as small as the client's side of it, but written
//! separately: it checks that requests are what the *HTTPS Profiles* of the
//! KMIP profiles ask for and answers in the ways a real server may (keeping
//! the connection, closing it, in chunks).

mod certificates;
mod fake;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use certificates::Certificates;
use fake::FakeServer;
use kmipkit::protocol::message::ResponseMessage;
use kmipkit::protocol::operations::{GetResponse, Payload};
use kmipkit::transport::https::HttpsTransport;
use kmipkit::transport::{self, Encoding, Transport};
use kmipkit::{Client, Error, Version, codec, ttlv};
use openssl::ssl::SslVersion;

/// How the test server ends its responses.
#[derive(Clone, Copy)]
enum Reply {
    /// With a `Content-Length`, keeping the connection open.
    KeepAlive,
    /// With a `Content-Length`, closing the connection after each one.
    Close,
    /// In chunks.
    Chunked,
}

/// What the server saw: the connection and `Content-Type` of each request.
type Seen = Arc<Mutex<Vec<(usize, String)>>>;

/// Translates a message between an encoding and TTLV.
fn to_ttlv(encoding: Encoding, message: &[u8]) -> Option<Vec<u8>> {
    let text = || std::str::from_utf8(message).ok();
    let tree = match encoding {
        Encoding::Ttlv => return Some(message.to_vec()),
        Encoding::Json => codec::json::decode(text()?).ok()?,
        Encoding::Xml => codec::xml::decode(text()?).ok()?,
    };
    ttlv::encode(&tree).ok()
}

fn from_ttlv(encoding: Encoding, message: Vec<u8>) -> Vec<u8> {
    let tree = || ttlv::decode(&message).unwrap();
    match encoding {
        Encoding::Ttlv => message,
        Encoding::Json => codec::json::encode(&tree()).unwrap().into_bytes(),
        Encoding::Xml => codec::xml::encode(&tree()).unwrap().into_bytes(),
    }
}

/// Starts an HTTPS KMIP server on a free loopback port. It serves
/// connections one after another until the test process ends.
fn serve_https(certificates: &Certificates, reply: Reply) -> (u16, Seen) {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();
    thread::spawn(move || {
        let mut server = FakeServer::new(&[Version::V3_0, Version::V2_1]);
        for (connection, tcp) in listener.incoming().enumerate() {
            let Ok(stream) = acceptor.accept(tcp.unwrap()) else {
                continue;
            };
            let mut stream = BufReader::new(stream);
            while let Some(request) = read_request(&mut stream) {
                let (status, body) = match answer(&mut server, &request) {
                    Ok(body) => ("200 OK", body),
                    Err(status) => (status, Vec::new()),
                };
                log.lock()
                    .unwrap()
                    .push((connection, request.content_type.clone()));
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {}\r\nCache-Control: no-cache\r\n",
                    request.content_type
                );
                let stream = stream.get_mut();
                stream.write_all(head.as_bytes()).unwrap();
                match reply {
                    Reply::KeepAlive | Reply::Close => {
                        let close = matches!(reply, Reply::Close);
                        let connection = if close { "Connection: close\r\n" } else { "" };
                        let head = format!("Content-Length: {}\r\n{connection}\r\n", body.len());
                        stream.write_all(head.as_bytes()).unwrap();
                        stream.write_all(&body).unwrap();
                    }
                    Reply::Chunked => {
                        stream
                            .write_all(b"Transfer-Encoding: chunked\r\n\r\n")
                            .unwrap();
                        for chunk in body.chunks(100) {
                            write!(stream, "{:x}\r\n", chunk.len()).unwrap();
                            stream.write_all(chunk).unwrap();
                            stream.write_all(b"\r\n").unwrap();
                        }
                        stream.write_all(b"0\r\n\r\n").unwrap();
                    }
                }
                if matches!(reply, Reply::Close) {
                    break;
                }
            }
        }
    });
    (port, seen)
}

/// An HTTP request, as far as this server cares.
struct Request {
    line: String,
    content_type: String,
    cache_control: String,
    body: Vec<u8>,
}

fn read_request(stream: &mut impl BufRead) -> Option<Request> {
    let mut line = || {
        let mut line = String::new();
        let read = stream.read_line(&mut line).ok()?;
        (read > 0).then(|| line.trim_end().to_string())
    };
    let mut request = Request {
        line: line()?,
        content_type: String::new(),
        cache_control: String::new(),
        body: Vec::new(),
    };
    loop {
        let header = line()?;
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(": ")?;
        match name {
            "Content-Type" => request.content_type = value.to_string(),
            "Cache-Control" => request.cache_control = value.to_string(),
            "Content-Length" => request.body = vec![0; value.parse().ok()?],
            _ => {}
        }
    }
    stream.read_exact(&mut request.body).ok()?;
    Some(request)
}

/// The body of the response to `request`, or the HTTP status that refuses
/// it.
fn answer(server: &mut FakeServer, request: &Request) -> Result<Vec<u8>, &'static str> {
    if request.line != "POST /kmip HTTP/1.1" {
        return Err("404 Not Found");
    }
    let encoding = [Encoding::Ttlv, Encoding::Json, Encoding::Xml]
        .into_iter()
        .find(|encoding| encoding.content_type() == request.content_type)
        .ok_or("415 Unsupported Media Type")?;
    if request.cache_control != "no-cache" {
        return Err("400 Bad Request");
    }
    let message = to_ttlv(encoding, &request.body).ok_or("400 Bad Request")?;
    Ok(from_ttlv(encoding, server.handle(&message)))
}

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

/// Starts a server that speaks `encoding` straight over TLS: a message ends
/// where its document does.
fn serve_text(certificates: &Certificates, encoding: Encoding) -> u16 {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut server = FakeServer::new(&[Version::V2_1]);
        for tcp in listener.incoming() {
            let Ok(mut stream) = acceptor.accept(tcp.unwrap()) else {
                continue;
            };
            let mut received = Vec::new();
            let mut chunk = [0; 4096];
            while let Ok(read @ 1..) = stream.read(&mut chunk) {
                received.extend_from_slice(&chunk[..read]);
                // A document that is not complete does not decode.
                if let Some(request) = to_ttlv(encoding, &received) {
                    let mut response = from_ttlv(encoding, server.handle(&request));
                    response.push(b'\n');
                    stream.write_all(&response).unwrap();
                    received.clear();
                }
            }
        }
    });
    port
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
