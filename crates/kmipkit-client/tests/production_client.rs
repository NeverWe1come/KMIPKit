//! Validates the public production client interface and execution contracts.
//!
//! The loopback peers require verified TLS 1.3 mutual authentication. Client
//! construction is deliberately performed only from immutable client and
//! validated transport configuration; direct adapter cases exercise their
//! bounded byte API separately.
//!
//! The typed Discover Versions exchange follows OASIS KMIP Specification
//! v2.1 §6.1.16, Tables 211–212. The TLS profile context is OASIS KMIP
//! Profiles v2.1 Operating System Profile §5.3.1 items 3–4. Direct adapter
//! tests use opaque TTLV frames and make no profile-conformance claim. The
//! Message Extension structure follows OASIS KMIP Specification v2.1 §9.13,
//! Table 418. Response roots use Response Message (`0x42007B`) under OASIS
//! KMIP Specification v2.1 §8.4 Table 397 and §11.56.
//! Request and response boundaries additionally trace to OASIS KMIP
//! Specification v2.1 §9.12, Table 417, and §§10.1.1–10.1.5; byte-limit and
//! typed-decoding acceptance follows configured transport limits and typed response models.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use kmipkit_client::extension_registry::{
    ClientConfiguration, client_extension_registry, client_request_message_extension,
    validate_extension_value,
};
use kmipkit_client::{
    Client, ClientBatch, ClientBatchItem, ClientBatchOutcome, ClientCauseCategory, ClientOperation,
    ClientRequest, CryptographicUsageMask, RequestOptions,
};
use kmipkit_protocol::extension;
use kmipkit_protocol::{
    CancelRequest, PollRequest, ProcessRequest, QueryAsyncRequestsRequest, UniqueIdentifier,
};
use kmipkit_test_support::{EphemeralPki, LoopbackTcpListener};
use kmipkit_transport::{
    CertificateInput, ClientIdentity, Endpoint, HttpsTransport, PrivateKeyInput, RawTlsTransport,
    RequestDeliveryState, TimeoutLimit, TimeoutPolicy, TransportConfig, TrustSource,
};
use kmipkit_ttlv::{Item, ItemType, RawTag, Structure, Value};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use tokio::runtime::Builder;

const SERVER_NAME: &str = "server.kmipkit.test";
const REQUEST_FRAME: [u8; 8] = [0x42, 0x00, 0x78, 0x01, 0, 0, 0, 0];
const SIMPLE_RESPONSE_FRAME: [u8; 8] = [0x42, 0x00, 0x7B, 0x01, 0, 0, 0, 0];
const PEER_TIMEOUT: Duration = Duration::from_secs(5);
const FLUENT_LIFECYCLE_IDENTIFIER: &str = "fluent-key-42";

#[derive(Clone, Copy)]
enum PeerProtocol {
    RawTtlv,
    Https,
}

#[test]
fn validated_raw_tls_and_https_clients_construct_without_network_activity() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let raw_listener = LoopbackTcpListener::bind()
        .expect("raw-TLS loopback port binds")
        .into_inner();
    raw_listener
        .set_nonblocking(true)
        .expect("raw-TLS listener switches to nonblocking mode");
    let raw_port = raw_listener
        .local_addr()
        .expect("raw port is available")
        .port();
    let raw_client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", raw_port),
            TimeoutPolicy::default(),
        ),
    )
    .expect("validated raw-TLS client construction succeeds");
    assert!(
        matches!(raw_listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    drop(raw_client);

    let https_listener = LoopbackTcpListener::bind()
        .expect("HTTPS loopback port binds")
        .into_inner();
    https_listener
        .set_nonblocking(true)
        .expect("HTTPS listener switches to nonblocking mode");
    let https_port = https_listener
        .local_addr()
        .expect("HTTPS port is available")
        .port();
    let https_client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::https(format!("https://127.0.0.1:{https_port}")),
            TimeoutPolicy::default(),
        ),
    )
    .expect("validated HTTPS client construction succeeds");
    assert!(
        matches!(https_listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    drop(https_client);
}

#[test]
fn raw_tls_typed_client_executes_synchronously_inside_tokio_with_options() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let peer = spawn_peer(
        listener.into_inner(),
        server_configuration(&pki),
        PeerProtocol::RawTtlv,
        discover_versions_response(),
    );
    let config = transport_configuration(
        &pki,
        Endpoint::raw_tls("127.0.0.1", port),
        TimeoutPolicy::default().with_total(TimeoutLimit::Bounded(Duration::ZERO)),
    );
    let mut client = Client::new(empty_client_configuration(), config)
        .expect("validated raw-TLS client construction succeeds");
    let options = RequestOptions::default().with_total(TimeoutLimit::Bounded(PEER_TIMEOUT));
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the caller runtime builds");

    let response = runtime.block_on(async {
        client.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions())),
            &kmipkit_ttlv::codec::CodecLimits::defaults(),
            &options,
        )
    });

    let response = response.expect("the synchronous client call works inside Tokio");
    assert_eq!(response.len(), 1);
    let captured_request = peer.join().expect("the raw-TLS peer completes");
    assert_discover_versions_request(&captured_request);
}

#[test]
fn https_typed_client_executes_synchronously_inside_tokio_with_options() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let peer = spawn_peer(
        listener.into_inner(),
        server_configuration(&pki),
        PeerProtocol::Https,
        discover_versions_response(),
    );
    let config = transport_configuration(
        &pki,
        Endpoint::https(format!("https://127.0.0.1:{port}")),
        TimeoutPolicy::default().with_total(TimeoutLimit::Bounded(Duration::ZERO)),
    );
    let mut client = Client::new(empty_client_configuration(), config)
        .expect("validated HTTPS client construction succeeds");
    let options = RequestOptions::default().with_total(TimeoutLimit::Bounded(PEER_TIMEOUT));
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the caller runtime builds");

    let response = runtime.block_on(async {
        client.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions())),
            &kmipkit_ttlv::codec::CodecLimits::defaults(),
            &options,
        )
    });

    let response = response.expect("the synchronous client call works inside Tokio");
    assert_eq!(response.len(), 1);
    let captured_request = peer.join().expect("the HTTPS peer completes");
    assert_discover_versions_request(&captured_request);
}

#[test]
fn fluent_client_completes_create_get_destroy_over_mutual_tls() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let (port, peer) = spawn_fluent_lifecycle_peer(&pki);
    let config = transport_configuration(
        &pki,
        Endpoint::raw_tls("127.0.0.1", port),
        TimeoutPolicy::default(),
    );
    let mut client = Client::new(empty_client_configuration(), config)
        .expect("validated fluent TLS client construction succeeds");
    let limits = kmipkit_ttlv::codec::CodecLimits::defaults();
    let create = client
        .request()
        .create_symmetric_key()
        .aes_256()
        .usage_mask(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .name(FLUENT_LIFECYCLE_IDENTIFIER)
        .execute(&limits)
        .expect("the typed Create request completes over TLS");
    assert_eq!(create.outcome().operation(), ClientOperation::Create);
    let identifier = match create.outcome() {
        ClientBatchOutcome::CreateCompleted(response) => response
            .unique_identifier()
            .expect("Create returns its generated identifier")
            .clone(),
        outcome => panic!("expected a successful typed Create outcome, got {outcome:?}"),
    };
    assert_eq!(
        identifier,
        UniqueIdentifier::TextString(FLUENT_LIFECYCLE_IDENTIFIER.to_owned())
    );

    let get = client
        .request()
        .get(identifier.clone())
        .execute(&limits)
        .expect("the typed Get request completes over TLS");
    assert_eq!(get.outcome().operation(), ClientOperation::Get);
    match get.outcome() {
        ClientBatchOutcome::GetCompleted(response) => {
            assert_eq!(response.result().status().raw(), 0);
            assert_eq!(response.unique_identifier(), Some(&identifier));
            assert!(response.object().is_some());
        }
        outcome => panic!("expected a successful typed Get outcome, got {outcome:?}"),
    }

    let destroy = client
        .request()
        .destroy(identifier.clone())
        .execute(&limits)
        .expect("the typed Destroy request completes over TLS");
    assert_eq!(destroy.outcome().operation(), ClientOperation::Destroy);
    match destroy.outcome() {
        ClientBatchOutcome::Destroy(response) => {
            assert_eq!(response.result().status().raw(), 0);
            assert_eq!(response.unique_identifier(), Some(&identifier));
        }
        outcome => panic!("expected a successful typed Destroy outcome, got {outcome:?}"),
    }
    assert_eq!(
        peer.join().expect("the TLS lifecycle peer completes").len(),
        3
    );
}

fn spawn_fluent_lifecycle_peer(pki: &EphemeralPki) -> (u16, JoinHandle<Vec<Vec<u8>>>) {
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let server_config = server_configuration(pki);
    let peer = thread::spawn(move || {
        let listener = listener.into_inner();
        listener
            .set_nonblocking(true)
            .expect("the lifecycle fixture accepts with bounded waits");
        let deadline = std::time::Instant::now() + PEER_TIMEOUT;
        let mut captured_requests = Vec::with_capacity(3);
        for operation in [1_u32, 10, 20] {
            let (stream, _) = loop {
                match listener.accept() {
                    Ok(accepted) => break accepted,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => {
                        panic!("the fluent client connects to the lifecycle peer: {error}")
                    }
                }
            };
            stream
                .set_nonblocking(false)
                .expect("the accepted lifecycle stream uses blocking TLS I/O");
            stream
                .set_read_timeout(Some(PEER_TIMEOUT))
                .expect("the lifecycle peer read timeout is configured");
            stream
                .set_write_timeout(Some(PEER_TIMEOUT))
                .expect("the lifecycle peer write timeout is configured");
            let connection = ServerConnection::new(Arc::clone(&server_config))
                .expect("the TLS 1.3 mutual-TLS server is configured");
            let mut tls = StreamOwned::new(connection, stream);
            let request = read_ttlv_frame(&mut tls);
            assert_ttlv_operation(&request, operation);
            if operation != 1 {
                assert!(
                    request
                        .windows(FLUENT_LIFECYCLE_IDENTIFIER.len())
                        .any(|window| window == FLUENT_LIFECYCLE_IDENTIFIER.as_bytes()),
                    "Get and Destroy use the identifier returned by Create"
                );
            }
            captured_requests.push(request);
            tls.write_all(&fluent_lifecycle_response(operation))
                .expect("the fixture returns the typed operation response");
            tls.flush().expect("the fixture flushes each response");
            let _ = tls.get_ref().shutdown(Shutdown::Both);
        }
        captured_requests
    });
    (port, peer)
}

fn assert_ttlv_operation(request: &[u8], expected: u32) {
    let encoded_operation = [0x42, 0x00, 0x5C, 0x05, 0, 0, 0, 4];
    assert!(request.windows(encoded_operation.len() + 4).any(|window| {
        window[..encoded_operation.len()] == encoded_operation
            && window[encoded_operation.len()..] == expected.to_be_bytes()
    }));
}

fn fluent_lifecycle_response(operation: u32) -> Vec<u8> {
    const IDENTIFIER: &[u8] = b"fluent-key-42";
    let protocol_version = structure(
        0x0042_0069,
        [integer(0x0042_006A, 2), integer(0x0042_006B, 1)],
    );
    let header = structure(
        0x0042_007A,
        [
            protocol_version,
            date_time(0x0042_0092, 1),
            integer(0x0042_000D, 1),
        ],
    );
    let payload = match operation {
        1 => structure(
            0x0042_007C,
            [
                enumeration(0x0042_0057, 2),
                ttlv_item(0x0042_0094, 0x07, IDENTIFIER),
            ],
        ),
        10 => {
            let key_block = structure(
                0x0042_0040,
                [
                    enumeration(0x0042_0042, 1),
                    structure(0x0042_0045, [ttlv_item(0x0042_0043, 0x08, &[0xA5; 32])]),
                    enumeration(0x0042_0028, 3),
                    integer(0x0042_002A, 256),
                ],
            );
            structure(
                0x0042_007C,
                [
                    enumeration(0x0042_0057, 2),
                    ttlv_item(0x0042_0094, 0x07, IDENTIFIER),
                    structure(0x0042_008F, [key_block]),
                ],
            )
        }
        20 => structure(0x0042_007C, [ttlv_item(0x0042_0094, 0x07, IDENTIFIER)]),
        _ => unreachable!("the fixture only handles Create, Get, and Destroy"),
    };
    structure(
        0x0042_007B,
        [
            header,
            structure(
                0x0042_000F,
                [
                    enumeration(0x0042_005C, operation),
                    enumeration(0x0042_007F, 0),
                    payload,
                ],
            ),
        ],
    )
}

#[test]
fn raw_tls_adapter_timeout_override_wins_and_preserves_exact_bytes() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let peer = spawn_peer(
        listener.into_inner(),
        server_configuration(&pki),
        PeerProtocol::RawTtlv,
        SIMPLE_RESPONSE_FRAME.to_vec(),
    );
    let config = transport_configuration(
        &pki,
        Endpoint::raw_tls("127.0.0.1", port),
        TimeoutPolicy::default().with_total(TimeoutLimit::Bounded(Duration::ZERO)),
    );
    let mut adapter = RawTlsTransport::new(config).expect("raw-TLS adapter is valid");
    let options = RequestOptions::default().with_total(TimeoutLimit::Bounded(PEER_TIMEOUT));

    let response = adapter
        .exchange_with_options(&REQUEST_FRAME, SIMPLE_RESPONSE_FRAME.len(), &options)
        .expect("the per-exchange timeout overrides the zero client default");

    assert_eq!(response.as_bytes(), SIMPLE_RESPONSE_FRAME);
    assert_eq!(
        peer.join().expect("the raw-TLS peer completes"),
        REQUEST_FRAME
    );
}

#[test]
fn https_adapter_timeout_override_wins_and_preserves_exact_bytes() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let peer = spawn_peer(
        listener.into_inner(),
        server_configuration(&pki),
        PeerProtocol::Https,
        SIMPLE_RESPONSE_FRAME.to_vec(),
    );
    let config = transport_configuration(
        &pki,
        Endpoint::https(format!("https://127.0.0.1:{port}")),
        TimeoutPolicy::default().with_total(TimeoutLimit::Bounded(Duration::ZERO)),
    );
    let mut adapter = HttpsTransport::new(config).expect("HTTPS adapter is valid");
    let options = RequestOptions::default().with_total(TimeoutLimit::Bounded(PEER_TIMEOUT));

    let response = adapter
        .exchange_with_options(&REQUEST_FRAME, SIMPLE_RESPONSE_FRAME.len(), &options)
        .expect("the per-exchange timeout overrides the zero client default");

    assert_eq!(response.as_bytes(), SIMPLE_RESPONSE_FRAME);
    assert_eq!(
        peer.join().expect("the HTTPS peer completes"),
        REQUEST_FRAME
    );
}

#[test]
fn raw_tls_adapter_rejects_oversized_request_before_connect() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind()
        .expect("loopback listener binds")
        .into_inner();
    listener
        .set_nonblocking(true)
        .expect("listener switches to nonblocking mode");
    let port = listener
        .local_addr()
        .expect("loopback port is available")
        .port();
    let config = transport_configuration_with_request_limit(
        &pki,
        Endpoint::raw_tls("127.0.0.1", port),
        TimeoutPolicy::default(),
        7,
    );
    let mut adapter = RawTlsTransport::new(config).expect("raw-TLS adapter is valid");

    let error = adapter
        .exchange_with_options(
            &REQUEST_FRAME,
            SIMPLE_RESPONSE_FRAME.len(),
            &RequestOptions::default(),
        )
        .expect_err("an oversized request is rejected before connection");

    assert_eq!(error.delivery_state(), RequestDeliveryState::NotSent);
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn https_adapter_rejects_oversized_request_before_connect() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind()
        .expect("loopback listener binds")
        .into_inner();
    listener
        .set_nonblocking(true)
        .expect("listener switches to nonblocking mode");
    let port = listener
        .local_addr()
        .expect("loopback port is available")
        .port();
    let config = transport_configuration_with_request_limit(
        &pki,
        Endpoint::https(format!("https://127.0.0.1:{port}")),
        TimeoutPolicy::default(),
        7,
    );
    let mut adapter = HttpsTransport::new(config).expect("HTTPS adapter is valid");

    let error = adapter
        .exchange_with_options(
            &REQUEST_FRAME,
            SIMPLE_RESPONSE_FRAME.len(),
            &RequestOptions::default(),
        )
        .expect_err("an oversized request is rejected before connection");

    assert_eq!(error.delivery_state(), RequestDeliveryState::NotSent);
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn typed_client_rejects_encoded_request_over_codec_limit_before_connect() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind()
        .expect("loopback listener binds")
        .into_inner();
    listener
        .set_nonblocking(true)
        .expect("listener switches to nonblocking mode");
    let port = listener
        .local_addr()
        .expect("loopback port is available")
        .port();
    let mut client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", port),
            TimeoutPolicy::default(),
        ),
    )
    .expect("validated raw-TLS client construction succeeds");
    let limits = kmipkit_ttlv::codec::CodecLimits::new(
        8,
        kmipkit_ttlv::codec::CodecLimits::DEFAULT_MAX_STRUCTURE_DEPTH,
        kmipkit_ttlv::codec::CodecLimits::DEFAULT_MAX_ELEMENTS,
    )
    .expect("a positive message-byte limit is valid");

    let error = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions())),
            &limits,
        )
        .expect_err("the encoded typed request exceeds the per-call limit");

    assert_eq!(error.delivery_state(), Some(RequestDeliveryState::NotSent));
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn typed_client_accepts_a_valid_response_at_the_exact_codec_limit() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let response_bytes = discover_versions_response();
    let response_cap = response_bytes.len();
    let peer = spawn_peer(
        listener.into_inner(),
        server_configuration(&pki),
        PeerProtocol::RawTtlv,
        response_bytes,
    );
    let mut client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", port),
            TimeoutPolicy::default(),
        ),
    )
    .expect("validated raw-TLS client construction succeeds");
    let limits = kmipkit_ttlv::codec::CodecLimits::new(
        response_cap,
        kmipkit_ttlv::codec::CodecLimits::DEFAULT_MAX_STRUCTURE_DEPTH,
        kmipkit_ttlv::codec::CodecLimits::DEFAULT_MAX_ELEMENTS,
    )
    .expect("the exact response-byte limit is positive");

    let response = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions())),
            &limits,
        )
        .expect("a valid response exactly at the configured limit is accepted");

    assert_eq!(response.len(), 1);
    assert_discover_versions_request(&peer.join().expect("the raw-TLS peer completes"));
}

#[test]
fn typed_client_rejects_invalid_response_without_exposing_response_bytes() {
    const RESPONSE_SENTINEL: &[u8] = b"SENTINEL";
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let malformed_response = structure(
        0x0042_007B,
        [ttlv_item(0x0042_0069, 0x07, RESPONSE_SENTINEL)],
    );
    let peer = spawn_peer(
        listener.into_inner(),
        server_configuration(&pki),
        PeerProtocol::RawTtlv,
        malformed_response,
    );
    let mut client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", port),
            TimeoutPolicy::default(),
        ),
    )
    .expect("validated raw-TLS client construction succeeds");

    let error = client
        .execute(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions())),
            &kmipkit_ttlv::codec::CodecLimits::defaults(),
        )
        .expect_err("a response with an invalid typed message shape is rejected");

    assert_eq!(
        error.delivery_state(),
        Some(RequestDeliveryState::ResponseStarted)
    );
    let diagnostics = format!("{error}\n{error:?}");
    assert!(!diagnostics.contains("SENTINEL"));
    assert_discover_versions_request(&peer.join().expect("the raw-TLS peer completes"));
}

#[test]
fn every_typed_operation_has_a_per_exchange_options_variant() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    drop(listener);
    let config = transport_configuration(
        &pki,
        Endpoint::raw_tls("127.0.0.1", port),
        TimeoutPolicy::default(),
    );
    let mut client = Client::new(empty_client_configuration(), config)
        .expect("validated raw-TLS client construction succeeds");
    let limits = kmipkit_ttlv::codec::CodecLimits::defaults();
    let no_time = RequestOptions::default().with_total(TimeoutLimit::Bounded(Duration::ZERO));

    for result in [
        client
            .execute_with_options(
                ClientBatch::new(ClientBatchItem::new(ClientRequest::discover_versions())),
                &limits,
                &no_time,
            )
            .map(|_| ()),
        client
            .execute_poll_with_options(PollRequest::new(b"poll-correlation"), &limits, &no_time)
            .map(|_| ()),
        client
            .execute_cancel_with_options(
                CancelRequest::new(b"cancel-correlation"),
                &limits,
                &no_time,
            )
            .map(|_| ()),
        client
            .execute_process_with_options(
                ProcessRequest::new(b"process-correlation"),
                None,
                &limits,
                &no_time,
            )
            .map(|_| ()),
        client
            .execute_query_async_requests_with_options(
                QueryAsyncRequestsRequest::new(),
                None,
                &limits,
                &no_time,
            )
            .map(|_| ()),
    ] {
        let error = result.expect_err("the immediate total deadline expires before dispatch");
        assert_eq!(error.delivery_state(), Some(RequestDeliveryState::NotSent));
        assert_eq!(
            error.cause_category(),
            Some(ClientCauseCategory::Transport(
                kmipkit_transport::TransportCauseCategory::Timeout
            ))
        );
    }
}

#[test]
fn production_client_rejects_foreign_client_request_message_extension_as_invalid_input_not_sent() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind()
        .expect("loopback listener binds")
        .into_inner();
    listener
        .set_nonblocking(true)
        .expect("listener switches to nonblocking mode");
    let port = listener
        .local_addr()
        .expect("loopback port is available")
        .port();
    let source_configuration = extension_client_configuration();
    let foreign_extension = registered_request_extension(&source_configuration);
    let mut client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", port),
            TimeoutPolicy::default(),
        ),
    )
    .expect("validated raw-TLS client construction succeeds");

    let error = client
        .execute_with_options(
            ClientBatch::new(
                ClientBatchItem::new(ClientRequest::discover_versions())
                    .with_extension(foreign_extension),
            ),
            &kmipkit_ttlv::codec::CodecLimits::defaults(),
            &RequestOptions::default(),
        )
        .expect_err("an extension from another client configuration is rejected");

    assert_eq!(
        error.cause_category(),
        Some(ClientCauseCategory::InvalidInput)
    );
    assert_eq!(error.delivery_state(), Some(RequestDeliveryState::NotSent));
    let diagnostics = format!("{error}\n{error:?}");
    for sentinel in [VENDOR_IDENTIFIER, EXTENSION_NAME, EXTENSION_PAYLOAD] {
        assert!(!diagnostics.contains(sentinel));
    }
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn production_client_accepts_client_request_message_extension_from_its_own_configuration() {
    let pki = EphemeralPki::generate().expect("ephemeral PKI generation succeeds");
    let listener = LoopbackTcpListener::bind().expect("loopback peer binds");
    let port = listener.local_addr().port();
    let peer = spawn_peer(
        listener.into_inner(),
        server_configuration(&pki),
        PeerProtocol::RawTtlv,
        discover_versions_response(),
    );
    let client_configuration = extension_client_configuration();
    let request_extension = registered_request_extension(&client_configuration);
    let mut client = Client::new(
        client_configuration,
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", port),
            TimeoutPolicy::default(),
        ),
    )
    .expect("validated raw-TLS client construction succeeds");

    let response = client
        .execute_with_options(
            ClientBatch::new(
                ClientBatchItem::new(ClientRequest::discover_versions())
                    .with_extension(request_extension),
            ),
            &kmipkit_ttlv::codec::CodecLimits::defaults(),
            &RequestOptions::default(),
        )
        .expect("the same configuration's extension is valid for execution");

    assert_eq!(response.len(), 1);
    let request = peer.join().expect("the raw-TLS peer completes");
    let expected_extension = request_message_extension_wire();
    assert!(
        request
            .windows(expected_extension.len())
            .any(|window| window == expected_extension),
        "the registered extension's exact TTLV representation reaches the peer"
    );
}

#[test]
fn production_constructor_does_not_accept_a_caller_transport() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/production_transport_injection.rs");
    cases.compile_fail("tests/ui/typed_response_raw_bytes.rs");
}

fn empty_client_configuration() -> ClientConfiguration {
    let registry = client_extension_registry(Vec::new(), kmipkit_protocol::extension::defaults())
        .expect("an empty extension registry is valid");
    ClientConfiguration::new(registry)
}

const VENDOR_IDENTIFIER: &str = "extension.vendor.sentinel";
const EXTENSION_NAME: &str = "registry.identity.sentinel";
const EXTENSION_VERSION: &str = "1";
const EXTENSION_PAYLOAD: &str = "request.payload.sentinel";
const EXTENSION_DISCRIMINATOR_TAG: u32 = 0x0054_0173;

fn extension_client_configuration() -> ClientConfiguration {
    let identity =
        extension::extension_identity(VENDOR_IDENTIFIER, EXTENSION_NAME, EXTENSION_VERSION)
            .expect("extension identity is valid");
    let compatibility = extension::compatibility(2, 1, 2, 1, "0.0.0", "99.0.0")
        .expect("extension is compatible with KMIP 2.1");
    let tag = vendor_extension_tag(EXTENSION_DISCRIMINATOR_TAG);
    let path = extension::ttlv_path(tag).expect("extension discriminator path is valid");
    let discriminator =
        extension::discriminator(path, Value::text_string(EXTENSION_PAYLOAD.to_owned()))
            .expect("extension discriminator is a text value");
    let schema = extension::structure(
        vec![
            extension::required(
                tag,
                extension::scalar(ItemType::TextString).expect("Text String schema is valid"),
            )
            .expect("required discriminator field is valid"),
        ],
        Vec::new(),
        false,
    )
    .expect("extension schema is valid");
    let definition =
        extension::extension_definition(identity, compatibility, discriminator, schema)
            .expect("extension definition is valid");
    let information =
        extension::extension_information("fixture").expect("extension metadata is valid");
    let definition =
        extension::with_information(definition, information).expect("extension metadata attaches");
    let registry = client_extension_registry(vec![definition], extension::defaults())
        .expect("single extension registry is valid");
    ClientConfiguration::new(registry)
}

fn registered_request_extension(
    configuration: &ClientConfiguration,
) -> kmipkit_client::extension_registry::ClientRequestMessageExtension {
    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                vendor_extension_tag(EXTENSION_DISCRIMINATOR_TAG),
                Value::text_string(EXTENSION_PAYLOAD.to_owned()),
            )
            .expect("request discriminator model item is valid"),
        )
        .expect("request extension payload is valid");
    let registered = validate_extension_value(
        configuration.extension_registry(),
        extension::extension_identity(VENDOR_IDENTIFIER, EXTENSION_NAME, EXTENSION_VERSION)
            .expect("extension identity is valid"),
        payload,
        &kmipkit_ttlv::codec::CodecLimits::defaults(),
    )
    .expect("extension value matches its client's registry");
    client_request_message_extension(registered, false)
        .expect("validated extension can be attached to a request")
}

fn vendor_extension_tag(raw: u32) -> kmipkit_ttlv::Tag {
    RawTag::new(raw)
        .expect("test extension tag fits the raw tag representation")
        .try_checked()
        .expect("test extension tag uses the vendor allocation")
}

fn request_message_extension_wire() -> Vec<u8> {
    let discriminator = ttlv_item(
        EXTENSION_DISCRIMINATOR_TAG,
        0x07,
        EXTENSION_PAYLOAD.as_bytes(),
    );
    let vendor_extension = ttlv_item(0x0042_009C, 0x01, &discriminator);
    let vendor = ttlv_item(0x0042_009D, 0x07, VENDOR_IDENTIFIER.as_bytes());
    let criticality = ttlv_item(0x0042_0026, 0x06, &[0, 0, 0, 0, 0, 0, 0, 0]);
    ttlv_item(
        0x0042_0051,
        0x01,
        &[vendor, criticality, vendor_extension].concat(),
    )
}

fn transport_configuration(
    pki: &EphemeralPki,
    endpoint: Endpoint,
    timeouts: TimeoutPolicy,
) -> TransportConfig {
    transport_configuration_with_request_limit(pki, endpoint, timeouts, 16 * 1024 * 1024)
}

fn transport_configuration_with_request_limit(
    pki: &EphemeralPki,
    endpoint: Endpoint,
    timeouts: TimeoutPolicy,
    max_request_bytes: usize,
) -> TransportConfig {
    let client_identity = pki.client_identity();
    let certificates = client_identity
        .certificate_chain_der()
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect();
    TransportConfig::builder(endpoint)
        .client_identity(ClientIdentity::new(
            CertificateInput::from_der(certificates),
            PrivateKeyInput::from_der(client_identity.private_key_der().to_vec()),
        ))
        .trust_source(TrustSource::certificate_authorities(vec![
            CertificateInput::from_der(vec![pki.authority_certificate_der().to_vec()]),
        ]))
        .tls_server_name(SERVER_NAME)
        .timeouts(timeouts)
        .max_request_bytes(max_request_bytes)
        .build()
        .expect("ephemeral certificate inputs produce a valid transport configuration")
}

fn server_configuration(pki: &EphemeralPki) -> Arc<ServerConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            pki.authority_certificate_der().to_vec(),
        ))
        .expect("the ephemeral authority is accepted");
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls_openssl::default_provider()),
    )
    .build()
    .expect("the mTLS client verifier builds");
    let provider = Arc::new(rustls_openssl::default_provider());
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server policy builds");
    let identity = pki.server_identity();
    let certificates = identity
        .certificate_chain_der()
        .into_iter()
        .map(|certificate| CertificateDer::from(certificate.to_vec()))
        .collect();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        identity.private_key_der().to_vec(),
    ));
    Arc::new(
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificates, private_key)
            .expect("the ephemeral server identity is valid"),
    )
}

fn spawn_peer(
    listener: TcpListener,
    configuration: Arc<ServerConfig>,
    protocol: PeerProtocol,
    response: Vec<u8>,
) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        listener
            .set_nonblocking(false)
            .expect("peer listener switches to blocking mode");
        let (stream, _) = listener.accept().expect("client connects to the peer");
        stream
            .set_read_timeout(Some(PEER_TIMEOUT))
            .expect("peer read timeout is configured");
        stream
            .set_write_timeout(Some(PEER_TIMEOUT))
            .expect("peer write timeout is configured");
        let connection = ServerConnection::new(configuration)
            .expect("the ephemeral TLS server connection is created");
        let mut tls = StreamOwned::new(connection, stream);
        let captured = match protocol {
            PeerProtocol::RawTtlv => read_ttlv_frame(&mut tls),
            PeerProtocol::Https => read_https_body(&mut tls),
        };
        match protocol {
            PeerProtocol::RawTtlv => tls
                .write_all(&response)
                .expect("raw response bytes are written"),
            PeerProtocol::Https => {
                write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                )
                .expect("HTTPS response headers are written");
                tls.write_all(&response)
                    .expect("HTTPS response body is written");
            }
        }
        tls.flush().expect("TLS response is flushed");
        let _ = tls.get_ref().shutdown(Shutdown::Both);
        captured
    })
}

fn read_ttlv_frame(stream: &mut impl Read) -> Vec<u8> {
    let mut frame = [0_u8; 8];
    stream
        .read_exact(&mut frame)
        .expect("request TTLV header is received");
    let value_length = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
    let padded_length = value_length.div_ceil(8) * 8;
    let mut value = vec![0; padded_length];
    stream
        .read_exact(&mut value)
        .expect("request TTLV value is received");
    let mut captured = frame.to_vec();
    captured.extend(value);
    captured
}

fn read_https_body(stream: &mut impl Read) -> Vec<u8> {
    let mut request = Vec::new();
    let body_start = loop {
        let mut buffer = [0_u8; 512];
        let count = stream.read(&mut buffer).expect("HTTP request is received");
        assert_ne!(count, 0, "the client closes before completing its request");
        request.extend_from_slice(&buffer[..count]);
        if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
        assert!(request.len() < 16 * 1024, "HTTP headers remain bounded");
    };
    let headers =
        std::str::from_utf8(&request[..body_start]).expect("HTTP headers are ASCII-compatible");
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length").then(|| {
                value
                    .trim()
                    .parse::<usize>()
                    .expect("content length is numeric")
            })
        })
        .expect("HTTP request has a content length");
    while request.len() < body_start + content_length {
        let mut buffer = [0_u8; 512];
        let count = stream
            .read(&mut buffer)
            .expect("HTTP request body is received");
        assert_ne!(count, 0, "the client closes before completing its body");
        request.extend_from_slice(&buffer[..count]);
        assert!(request.len() <= body_start + content_length);
    }
    request[body_start..].to_vec()
}

fn assert_discover_versions_request(request: &[u8]) {
    assert!(
        request.len() >= 8,
        "request contains its TTLV message header"
    );
    assert_eq!(&request[..3], &[0x42, 0x00, 0x78]);
    assert!(request.windows(4).any(|window| window == [0, 0, 0, 30]));
}

fn discover_versions_response() -> Vec<u8> {
    let protocol_version = structure(
        0x0042_0069,
        [integer(0x0042_006A, 2), integer(0x0042_006B, 1)],
    );
    let header = structure(
        0x0042_007A,
        [
            protocol_version.clone(),
            date_time(0x0042_0092, 1),
            integer(0x0042_000D, 1),
        ],
    );
    let response_payload = structure(0x0042_007C, [protocol_version]);
    let batch_item = structure(
        0x0042_000F,
        [
            enumeration(0x0042_005C, 30),
            enumeration(0x0042_007F, 0),
            response_payload,
        ],
    );
    structure(0x0042_007B, [header, batch_item])
}

fn structure<const N: usize>(tag: u32, children: [Vec<u8>; N]) -> Vec<u8> {
    let value = children.into_iter().flatten().collect::<Vec<_>>();
    ttlv_item(tag, 0x01, &value)
}

fn integer(tag: u32, value: i32) -> Vec<u8> {
    ttlv_item(tag, 0x02, &value.to_be_bytes())
}

fn enumeration(tag: u32, value: u32) -> Vec<u8> {
    ttlv_item(tag, 0x05, &value.to_be_bytes())
}

fn date_time(tag: u32, value: i64) -> Vec<u8> {
    ttlv_item(tag, 0x09, &value.to_be_bytes())
}

fn ttlv_item(tag: u32, item_type: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(8 + value.len().div_ceil(8) * 8);
    encoded.extend_from_slice(&tag.to_be_bytes()[1..]);
    encoded.push(item_type);
    encoded.extend_from_slice(
        &u32::try_from(value.len())
            .expect("test value length fits the TTLV field")
            .to_be_bytes(),
    );
    encoded.extend_from_slice(value);
    encoded.resize(8 + value.len().div_ceil(8) * 8, 0);
    encoded
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the complete bidirectional TLS session contract together.
fn endpoint_role_reversal_uses_the_same_tls_connection() {
    let pki = EphemeralPki::generate().unwrap();
    let listener = LoopbackTcpListener::bind().unwrap().into_inner();
    let port = listener.local_addr().unwrap().port();
    let server = server_configuration(&pki);
    let peer = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(PEER_TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(PEER_TIMEOUT)).unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(server).unwrap(), socket);
        assert_ttlv_operation(&read_ttlv_frame(&mut tls), 0x32);

        let version = ttlv_item(
            0x0042_0069,
            1,
            &[
                ttlv_item(0x0042_006A, 2, &2_u32.to_be_bytes()),
                ttlv_item(0x0042_006B, 2, &1_u32.to_be_bytes()),
            ]
            .concat(),
        );
        let batch_count = ttlv_item(0x0042_000D, 2, &1_u32.to_be_bytes());
        let response_header = ttlv_item(
            0x0042_007A,
            1,
            &[
                version.clone(),
                ttlv_item(0x0042_0092, 9, &0_i64.to_be_bytes()),
                batch_count.clone(),
            ]
            .concat(),
        );
        let response_item = ttlv_item(
            0x0042_000F,
            1,
            &[
                ttlv_item(0x0042_005C, 5, &0x32_u32.to_be_bytes()),
                ttlv_item(0x0042_007F, 5, &0_u32.to_be_bytes()),
                ttlv_item(
                    0x0042_007C,
                    1,
                    &ttlv_item(0x0042_0151, 5, &1_u32.to_be_bytes()),
                ),
            ]
            .concat(),
        );
        let response = ttlv_item(0x0042_007B, 1, &[response_header, response_item].concat());
        let notification = ttlv_item(
            0x0042_0078,
            1,
            &[
                ttlv_item(
                    0x0042_0077,
                    1,
                    &[version.clone(), batch_count.clone()].concat(),
                ),
                ttlv_item(
                    0x0042_000F,
                    1,
                    &[
                        ttlv_item(0x0042_005C, 5, &0x1B_u32.to_be_bytes()),
                        ttlv_item(0x0042_0079, 1, &ttlv_item(0x0042_0094, 7, b"test-object")),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        tls.write_all(&[response, notification].concat()).unwrap();
        tls.flush().unwrap();
        let acknowledgement = kmipkit_ttlv::codec::decode(&read_ttlv_frame(&mut tls)).unwrap();
        let acknowledgement = kmipkit_protocol::ResponseMessage::try_from_ttlv(
            acknowledgement.as_structure().unwrap().try_clone().unwrap(),
        )
        .unwrap();
        let item = acknowledgement.batch_items().next().unwrap();
        assert_eq!(item.operation(), Some(0x1B));
        assert!(item.raw().is_none());
        let restore = ttlv_item(
            0x0042_0078,
            1,
            &[
                ttlv_item(0x0042_0077, 1, &[version, batch_count].concat()),
                ttlv_item(
                    0x0042_000F,
                    1,
                    &[
                        ttlv_item(0x0042_005C, 5, &0x32_u32.to_be_bytes()),
                        ttlv_item(
                            0x0042_0079,
                            1,
                            &ttlv_item(0x0042_0151, 5, &1_u32.to_be_bytes()),
                        ),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        tls.write_all(&restore).unwrap();
        tls.flush().unwrap();
        assert_ttlv_operation(&read_ttlv_frame(&mut tls), 0x32);
        assert_ttlv_operation(&read_ttlv_frame(&mut tls), 0x1E);
        tls.write_all(&discover_versions_response()).unwrap();
        tls.flush().unwrap();
    });

    let client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", port),
            TimeoutPolicy::default(),
        ),
    )
    .unwrap();
    let limits = kmipkit_ttlv::codec::CodecLimits::defaults();
    let mut session = client
        .reverse_endpoint_role(&limits, &RequestOptions::default())
        .unwrap();
    let notification = session.recv_batch(&limits, Some(PEER_TIMEOUT)).unwrap();
    assert_eq!(notification.items()[0].operation(), 0x1B);

    let mut acknowledgement = kmipkit_protocol::ServerResponseBuilder::new();
    acknowledgement.add_acknowledgement(0x1B, None).unwrap();
    session
        .send_response(&acknowledgement.build().unwrap(), Some(PEER_TIMEOUT))
        .unwrap();
    let mut client = session.resume_client(&limits, Some(PEER_TIMEOUT)).unwrap();
    session.close().unwrap();
    client
        .discover_versions(kmipkit_protocol::DiscoverVersionsRequest::new(), &limits)
        .unwrap();
    peer.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn reverse_role_resume_client_verifies_hashed_password_and_emits_server_proof() {
    use openssl::hash::{Hasher, MessageDigest};

    let s1 = [0xA5_u8; 32];
    let s2 = [0x73_u8; 32];
    let req_timestamp = 1234_i64;
    let mut prefix_hasher = Hasher::new(MessageDigest::sha256()).unwrap();
    prefix_hasher.update(&s1).unwrap();
    prefix_hasher.update(&req_timestamp.to_be_bytes()).unwrap();
    let req_prefix = prefix_hasher.finish().unwrap();
    let valid_hash = [req_prefix.as_ref(), &s2].concat();
    let invalid_hash = vec![0x11_u8; 64];

    for accept in [false, true] {
        let pki = EphemeralPki::generate().unwrap();
        let listener = LoopbackTcpListener::bind().unwrap().into_inner();
        let port = listener.local_addr().unwrap().port();
        let server = server_configuration(&pki);
        let cred_hash = if accept {
            valid_hash.clone()
        } else {
            invalid_hash.clone()
        };
        let peer = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(PEER_TIMEOUT)).unwrap();
            socket.set_write_timeout(Some(PEER_TIMEOUT)).unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(server).unwrap(), socket);
            assert_ttlv_operation(&read_ttlv_frame(&mut tls), 0x32);

            let version = structure(
                0x0042_0069,
                [integer(0x0042_006A, 2), integer(0x0042_006B, 1)],
            );
            let batch_count = ttlv_item(0x0042_000D, 2, &1_u32.to_be_bytes());
            let response_header = structure(
                0x0042_007A,
                [
                    version.clone(),
                    date_time(0x0042_0092, 0),
                    batch_count.clone(),
                ],
            );
            let response_item = structure(
                0x0042_000F,
                [
                    enumeration(0x0042_005C, 0x32),
                    enumeration(0x0042_007F, 0),
                    structure(0x0042_007C, [enumeration(0x0042_0151, 1)]),
                ],
            );
            let role_ok = structure(0x0042_007B, [response_header, response_item]);
            let notify = structure(
                0x0042_0078,
                [
                    structure(0x0042_0077, [version.clone(), batch_count.clone()]),
                    structure(
                        0x0042_000F,
                        [
                            enumeration(0x0042_005C, 0x1B),
                            structure(0x0042_0079, [ttlv_item(0x0042_0094, 7, b"test-object")]),
                        ],
                    ),
                ],
            );
            tls.write_all(&[role_ok, notify].concat()).unwrap();
            tls.flush().unwrap();

            let ack = kmipkit_ttlv::codec::decode(&read_ttlv_frame(&mut tls)).unwrap();
            let ack = kmipkit_protocol::ResponseMessage::try_from_ttlv(
                ack.as_structure().unwrap().try_clone().unwrap(),
            )
            .unwrap();
            assert_eq!(ack.batch_items().next().unwrap().operation(), Some(0x1B));

            let auth = structure(
                0x0042_000C,
                [structure(
                    0x0042_0023,
                    [
                        enumeration(0x0042_0024, 5),
                        structure(
                            0x0042_0025,
                            [
                                ttlv_item(0x0042_0099, 7, b"test-peer"),
                                ttlv_item(0x0042_0092, 0x0B, &req_timestamp.to_be_bytes()),
                                ttlv_item(0x0042_0157, 8, &cred_hash),
                            ],
                        ),
                    ],
                )],
            );
            let restore = structure(
                0x0042_0078,
                [
                    ttlv_item(0x0042_0077, 1, &[version, auth, batch_count].concat()),
                    structure(
                        0x0042_000F,
                        [
                            enumeration(0x0042_005C, 0x32),
                            structure(0x0042_0079, [enumeration(0x0042_0151, 1)]),
                        ],
                    ),
                ],
            );
            tls.write_all(&restore).unwrap();
            tls.flush().unwrap();

            let confirm_raw = kmipkit_ttlv::codec::decode(&read_ttlv_frame(&mut tls)).unwrap();
            let confirm = kmipkit_protocol::ResponseMessage::try_from_ttlv(
                confirm_raw.as_structure().unwrap().try_clone().unwrap(),
            )
            .unwrap();
            let confirm_item = confirm.batch_items().next().unwrap();
            assert_eq!(confirm_item.operation(), Some(0x32));
            if accept {
                assert_eq!(confirm_item.result_status().unwrap().raw(), 0);
                let header = confirm.header();
                let ts = header.time_stamp();
                let mut s2_hash = Hasher::new(MessageDigest::sha256()).unwrap();
                s2_hash.update(&s2).unwrap();
                let s2_digest = s2_hash.finish().unwrap();
                let mut proof_hash = Hasher::new(MessageDigest::sha256()).unwrap();
                proof_hash.update(&ts.to_be_bytes()).unwrap();
                proof_hash.update(&s1).unwrap();
                proof_hash.update(&s2_digest).unwrap();
                let expected = proof_hash.finish().unwrap();
                assert_eq!(
                    header.with_server_hashed_password(|val| val == expected.as_ref()),
                    Some(true)
                );

                assert_ttlv_operation(&read_ttlv_frame(&mut tls), 0x1E);
                tls.write_all(&discover_versions_response()).unwrap();
                tls.flush().unwrap();
            } else {
                assert_eq!(confirm_item.result_status().unwrap().raw(), 1);
                assert_eq!(confirm_item.result_reason().unwrap().raw(), 3);
                assert_eq!(confirm.header().with_server_hashed_password(|_| true), None);
            }
        });

        let client = Client::new(
            empty_client_configuration(),
            transport_configuration(
                &pki,
                Endpoint::raw_tls("127.0.0.1", port),
                TimeoutPolicy::default(),
            ),
        )
        .unwrap();
        let limits = kmipkit_ttlv::codec::CodecLimits::defaults();
        let mut session = client
            .reverse_endpoint_role(&limits, &RequestOptions::default())
            .unwrap();
        session
            .set_hashed_password(
                "test-peer".to_owned(),
                6,
                kmipkit_protocol::SecretBytes::new(s1.to_vec()),
                kmipkit_protocol::SecretBytes::new(s2.to_vec()),
                true,
            )
            .unwrap();
        let notification = session.recv_batch(&limits, Some(PEER_TIMEOUT)).unwrap();
        assert_eq!(notification.items()[0].operation(), 0x1B);

        let mut acknowledgement = kmipkit_protocol::ServerResponseBuilder::new();
        acknowledgement.add_acknowledgement(0x1B, None).unwrap();
        session
            .send_response(&acknowledgement.build().unwrap(), Some(PEER_TIMEOUT))
            .unwrap();
        let resumed = session.resume_client(&limits, Some(PEER_TIMEOUT));
        if accept {
            let mut client = resumed.unwrap();
            session.close().unwrap();
            client
                .discover_versions(kmipkit_protocol::DiscoverVersionsRequest::new(), &limits)
                .unwrap();
        } else {
            assert!(resumed.is_err());
            session.close().unwrap();
        }
        peer.join().unwrap();
    }
}

#[test]
fn s2c_initiator_e2e_all_five_operations_and_return_to_c2s() {
    use kmipkit_client::{ClientListener, ServerRequestDispatcher, ServerRequestHandler};
    use kmipkit_protocol::server_to_client::{
        PutFunction, ServerCapabilities, ServerDiscoverVersionsRequest,
        ServerDiscoverVersionsResponse, ServerNotifyRequest, ServerNotifyResponse,
        ServerPutRequest, ServerPutResponse, ServerQueryRequest, ServerQueryResponse,
    };
    use kmipkit_protocol::{
        EndpointRole, KmipOperationResult, OperationCode, ProtocolVersion, QueryFunction,
        ServerResponseBuilder, SetEndpointRoleRequest, SetEndpointRoleResponse,
    };
    use kmipkit_transport::{
        CertificateInput, ClientIdentity, ListenerTransportConfig, PrivateKeyInput, TrustSource,
    };
    use kmipkit_ttlv::{Item, RawTag, Structure, Value};

    let item = |raw: u32, v: Value| {
        Item::new(RawTag::new(raw).unwrap().try_checked().unwrap(), v).unwrap()
    };
    let structure = |items: Vec<Item>| {
        let mut s = Structure::new();
        for i in items {
            s.try_push(i).unwrap();
        }
        s
    };

    let pki = EphemeralPki::generate().unwrap();
    let server = pki.server_identity();
    let listener_cfg = ListenerTransportConfig::builder("127.0.0.1", 0)
        .listener_identity(ClientIdentity::new(
            CertificateInput::from_der(vec![server.certificate_der().to_vec()]),
            PrivateKeyInput::from_der(server.private_key_der().to_vec()),
        ))
        .trust_source(TrustSource::certificate_authorities(vec![
            CertificateInput::from_der(vec![pki.authority_certificate_der().to_vec()]),
        ]))
        .build()
        .unwrap();
    let mut listener = ClientListener::bind_raw_tls(listener_cfg).unwrap();
    let port = listener.port().unwrap();

    let server_thread = std::thread::spawn(move || {
        let mut conn = listener.accept(Some(PEER_TIMEOUT)).unwrap();
        let limits = kmipkit_ttlv::codec::CodecLimits::defaults();
        let batch = conn.recv_batch(&limits, Some(PEER_TIMEOUT)).unwrap();
        let items = batch.items();
        let req_item = &items[0];
        assert_eq!(req_item.operation(), 0x0000_0032);
        let resp_payload = SetEndpointRoleResponse::success(EndpointRole::CLIENT)
            .to_ttlv_payload_strict()
            .unwrap();
        let mut builder = ServerResponseBuilder::new();
        builder
            .add_success_item(
                0x0000_0032,
                req_item.unique_batch_item_id().map(<[u8]>::to_vec),
                resp_payload,
            )
            .unwrap();
        let resp = builder.build().unwrap();
        conn.send_response(&resp, Some(PEER_TIMEOUT)).unwrap();

        let mut initiator = conn.into_role_reversed().unwrap();
        for version in [
            ProtocolVersion::V2_0,
            ProtocolVersion::V2_1,
            ProtocolVersion::V3_0,
        ] {
            let dv = initiator
                .send_discover_versions(version, &[version], &limits, Some(PEER_TIMEOUT))
                .unwrap();
            assert_eq!(dv.result().status().raw(), 0);

            let notify_res = initiator
                .send_notify(
                    version,
                    &ServerNotifyRequest::new("n-uid".to_owned(), None, Vec::new()),
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .unwrap();
            assert_eq!(notify_res.status().raw(), 0);

            let sym_obj = item(
                0x0042_008F,
                Value::structure(structure(vec![item(
                    0x0042_0040,
                    Value::structure(structure(vec![
                        item(0x0042_0042, Value::enumeration(1)),
                        item(
                            0x0042_0045,
                            Value::structure(structure(vec![item(
                                0x0042_0043,
                                Value::byte_string(vec![0xAB; 16]),
                            )])),
                        ),
                        item(0x0042_0028, Value::enumeration(3)),
                        item(0x0042_002A, Value::integer(128)),
                    ])),
                )])),
            );
            let put_res = initiator
                .send_put(
                    version,
                    &ServerPutRequest::new(
                        PutFunction::NEW,
                        "put-uid".to_owned(),
                        None,
                        sym_obj,
                        None,
                    ),
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .unwrap();
            assert_eq!(put_res.status().raw(), 0);

            let q_res = initiator
                .send_query(
                    version,
                    &[QueryFunction::OPERATIONS],
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .unwrap();
            assert_eq!(q_res.result().status().raw(), 0);
        }

        let role_res = initiator
            .send_set_endpoint_role(
                ProtocolVersion::V2_1,
                EndpointRole::CLIENT,
                &limits,
                Some(PEER_TIMEOUT),
            )
            .unwrap();
        assert_eq!(role_res.result().status().raw(), 0);
    });

    let client = Client::new(
        empty_client_configuration(),
        transport_configuration(
            &pki,
            Endpoint::raw_tls("127.0.0.1", port),
            TimeoutPolicy::default(),
        ),
    )
    .unwrap();
    let limits = kmipkit_ttlv::codec::CodecLimits::defaults();
    let mut session = client
        .reverse_endpoint_role(&limits, &RequestOptions::default())
        .unwrap();

    struct Handler(ServerCapabilities);
    impl ServerRequestHandler for Handler {
        fn handle_discover_versions(
            &mut self,
            request: &ServerDiscoverVersionsRequest,
        ) -> Result<ServerDiscoverVersionsResponse, KmipOperationResult> {
            Ok(ServerDiscoverVersionsResponse::negotiate(
                request,
                &[
                    ProtocolVersion::V2_0,
                    ProtocolVersion::V2_1,
                    ProtocolVersion::V3_0,
                ],
            ))
        }
        fn handle_notify(
            &mut self,
            _request: &ServerNotifyRequest,
        ) -> Result<ServerNotifyResponse, KmipOperationResult> {
            Ok(ServerNotifyResponse::new())
        }
        fn handle_put(
            &mut self,
            _request: &ServerPutRequest,
        ) -> Result<ServerPutResponse, KmipOperationResult> {
            Ok(ServerPutResponse::new())
        }
        fn handle_query(
            &mut self,
            request: &ServerQueryRequest,
        ) -> Result<ServerQueryResponse, KmipOperationResult> {
            Ok(ServerQueryResponse::respond(request, &self.0))
        }
        fn handle_set_endpoint_role(
            &mut self,
            request: &SetEndpointRoleRequest,
        ) -> Result<SetEndpointRoleResponse, KmipOperationResult> {
            Ok(SetEndpointRoleResponse::success(request.endpoint_role()))
        }
    }

    let mut caps = ServerCapabilities::new();
    caps.set_operations(vec![OperationCode::Query.as_u32()]);
    let mut handler = Handler(caps);
    let mut dispatcher = ServerRequestDispatcher::new();
    for _ in 0..12 {
        let batch = session.recv_batch(&limits, Some(PEER_TIMEOUT)).unwrap();
        let resp = dispatcher.dispatch(&batch, &mut handler).unwrap();
        session.send_response(&resp, Some(PEER_TIMEOUT)).unwrap();
    }
    let mut resumed = session.resume_client(&limits, Some(PEER_TIMEOUT)).unwrap();
    session.close().unwrap();
    let _ = resumed.discover_versions(kmipkit_protocol::DiscoverVersionsRequest::new(), &limits);
    server_thread.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn s2c_initiator_enforces_critical_extensions_empty_notify_put_payloads_query_server_info_and_v3_put_replace()
 {
    use kmipkit_client::ClientListener;
    use kmipkit_protocol::server_to_client::{PutFunction, ServerNotifyRequest, ServerPutRequest};
    use kmipkit_protocol::{
        EndpointRole, ProtocolVersion, QueryFunction, ServerResponseBuilder,
        SetEndpointRoleResponse, UniqueIdentifier,
    };
    use kmipkit_transport::{
        CertificateInput, ClientIdentity, ListenerTransportConfig, PrivateKeyInput, TrustSource,
    };
    use kmipkit_ttlv::codec::CodecLimits;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection};

    let pki = EphemeralPki::generate().unwrap();
    let server_id = pki.server_identity();
    let listener_cfg = ListenerTransportConfig::builder("127.0.0.1", 0)
        .listener_identity(ClientIdentity::new(
            CertificateInput::from_der(vec![server_id.certificate_der().to_vec()]),
            PrivateKeyInput::from_der(server_id.private_key_der().to_vec()),
        ))
        .trust_source(TrustSource::certificate_authorities(vec![
            CertificateInput::from_der(vec![pki.authority_certificate_der().to_vec()]),
        ]))
        .build()
        .unwrap();
    let mut listener = ClientListener::bind_raw_tls(listener_cfg).unwrap();
    let port = listener.port().unwrap();

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            pki.authority_certificate_der().to_vec(),
        ))
        .unwrap();
    let client_id = pki.client_identity();
    let client_certs: Vec<CertificateDer<'static>> = client_id
        .certificate_chain_der()
        .into_iter()
        .map(|d| CertificateDer::from(d.to_vec()))
        .collect();
    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_id.private_key_der().to_vec(),
    ));
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(rustls_openssl::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .unwrap(),
    );

    let peer = thread::spawn(move || {
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(PEER_TIMEOUT)).unwrap();
        tcp.set_write_timeout(Some(PEER_TIMEOUT)).unwrap();
        let conn = ClientConnection::new(
            client_cfg,
            ServerName::try_from("server.kmipkit.test").unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, tcp);

        // Send initial SetEndpointRole request to enter role reversal
        let ver = structure(
            0x0042_0069,
            [integer(0x0042_006A, 2), integer(0x0042_006B, 1)],
        );
        let req_hdr = structure(0x0042_0077, [ver, integer(0x0042_000D, 1)]);
        let req_bi = structure(
            0x0042_000F,
            [
                enumeration(0x0042_005C, 0x32),
                structure(0x0042_0079, [enumeration(0x0042_0157, 2)]),
            ],
        );
        tls.write_all(&structure(0x0042_0078, [req_hdr, req_bi]))
            .unwrap();
        tls.flush().unwrap();
        let _role_resp = read_ttlv_frame(&mut tls);

        let build_raw_resp =
            |version: ProtocolVersion, op: u32, extra_batch_items: Vec<Vec<u8>>| {
                let ver = structure(
                    0x0042_0069,
                    [
                        integer(0x0042_006A, version.major()),
                        integer(0x0042_006B, version.minor()),
                    ],
                );
                let hdr = if version.major() >= 3 {
                    structure(0x0042_007A, [ver, date_time(0x0042_0092, 1)])
                } else {
                    structure(
                        0x0042_007A,
                        [ver, date_time(0x0042_0092, 1), integer(0x0042_000D, 1)],
                    )
                };
                let mut bi = vec![enumeration(0x0042_005C, op), enumeration(0x0042_007F, 0)];
                bi.extend(extra_batch_items);
                structure(
                    0x0042_007B,
                    [hdr, ttlv_item(0x0042_000F, 0x01, &bi.concat())],
                )
            };
        let msg_ext = |critical: bool| {
            let vendor = ttlv_item(0x0042_009D, 0x07, b"Vendor");
            let crit = ttlv_item(
                0x0042_0026,
                0x06,
                &[0, 0, 0, 0, 0, 0, 0, u8::from(critical)],
            );
            let v_ext = structure(0x0042_009C, [integer(0x0054_0001, 1)]);
            structure(0x0042_0051, [vendor, crit, v_ext])
        };

        // 1. Notify with critical extension -> rejected
        let _ = read_ttlv_frame(&mut tls);
        tls.write_all(&build_raw_resp(
            ProtocolVersion::V2_1,
            0x1B,
            vec![msg_ext(true)],
        ))
        .unwrap();
        tls.flush().unwrap();

        // 2. Notify with non-critical extension -> accepted
        let _ = read_ttlv_frame(&mut tls);
        tls.write_all(&build_raw_resp(
            ProtocolVersion::V2_1,
            0x1B,
            vec![msg_ext(false)],
        ))
        .unwrap();
        tls.flush().unwrap();

        // 3. Notify with empty <ResponsePayload/> -> rejected
        let _ = read_ttlv_frame(&mut tls);
        tls.write_all(&build_raw_resp(
            ProtocolVersion::V2_1,
            0x1B,
            vec![structure(0x0042_007C, [])],
        ))
        .unwrap();
        tls.flush().unwrap();

        // 4. Put with empty <ResponsePayload/> -> rejected
        let _ = read_ttlv_frame(&mut tls);
        tls.write_all(&build_raw_resp(
            ProtocolVersion::V2_1,
            0x1C,
            vec![structure(0x0042_007C, [])],
        ))
        .unwrap();
        tls.flush().unwrap();

        // 5. Query Server Information with VendorIdentification only -> rejected
        let _ = read_ttlv_frame(&mut tls);
        tls.write_all(&build_raw_resp(
            ProtocolVersion::V2_1,
            0x18,
            vec![structure(
                0x0042_007C,
                [ttlv_item(0x0042_009D, 0x07, b"ClientVendor")],
            )],
        ))
        .unwrap();
        tls.flush().unwrap();

        // 6. Query Server Information with both VendorIdentification and ServerInformation -> accepted
        let _ = read_ttlv_frame(&mut tls);
        tls.write_all(&build_raw_resp(
            ProtocolVersion::V2_1,
            0x18,
            vec![structure(
                0x0042_007C,
                [
                    ttlv_item(0x0042_009D, 0x07, b"ClientVendor"),
                    structure(0x0042_0088, [integer(0x0054_0001, 1)]),
                ],
            )],
        ))
        .unwrap();
        tls.flush().unwrap();

        // 7. Put Replace in KMIP 3.0 with ReplacedUniqueIdentifier = Reference (0x0D)
        let req_bytes = read_ttlv_frame(&mut tls);
        assert!(
            req_bytes.windows(4).any(|w| w == [0x42, 0x00, 0x76, 0x0D]),
            "Put Replace in KMIP 3.0 must emit Replaced Unique Identifier with ItemType Reference (0x0D)"
        );
        tls.write_all(&build_raw_resp(ProtocolVersion::V3_0, 0x1C, vec![]))
            .unwrap();
        tls.flush().unwrap();
    });

    let limits = CodecLimits::defaults();
    let mut conn = listener.accept(Some(PEER_TIMEOUT)).unwrap();
    let batch = conn.recv_batch(&limits, Some(PEER_TIMEOUT)).unwrap();
    let req_item = &batch.items()[0];
    let resp_payload = SetEndpointRoleResponse::success(EndpointRole::CLIENT)
        .to_ttlv_payload_strict()
        .unwrap();
    let mut builder = ServerResponseBuilder::new();
    builder
        .add_success_item(
            0x0000_0032,
            req_item.unique_batch_item_id().map(<[u8]>::to_vec),
            resp_payload,
        )
        .unwrap();
    conn.send_response(&builder.build().unwrap(), Some(PEER_TIMEOUT))
        .unwrap();

    let mut session = conn.into_role_reversed().unwrap();
    let notify = ServerNotifyRequest::new("obj-1".to_owned(), None, Vec::new());
    // 1. Critical extension rejected
    assert!(
        session
            .send_notify(ProtocolVersion::V2_1, &notify, &limits, Some(PEER_TIMEOUT))
            .is_err()
    );
    // 2. Non-critical extension accepted
    assert!(
        session
            .send_notify(ProtocolVersion::V2_1, &notify, &limits, Some(PEER_TIMEOUT))
            .is_ok()
    );
    // 3. Notify empty ResponsePayload rejected
    assert!(
        session
            .send_notify(ProtocolVersion::V2_1, &notify, &limits, Some(PEER_TIMEOUT))
            .is_err()
    );

    let mut opaque_struct = Structure::new();
    opaque_struct
        .try_push(
            Item::new(
                RawTag::new(0x0042_0059).unwrap().try_checked().unwrap(),
                Value::enumeration(1),
            )
            .unwrap(),
        )
        .unwrap();
    opaque_struct
        .try_push(
            Item::new(
                RawTag::new(0x0042_005A).unwrap().try_checked().unwrap(),
                Value::byte_string(vec![1, 2]),
            )
            .unwrap(),
        )
        .unwrap();
    let opaque_obj = Item::new(
        RawTag::new(0x0042_005B).unwrap().try_checked().unwrap(),
        Value::structure(opaque_struct),
    )
    .unwrap();
    let put_new = ServerPutRequest::new(
        PutFunction::NEW,
        "obj-1".to_owned(),
        None,
        opaque_obj.try_clone().unwrap(),
        None,
    );
    // 4. Put empty ResponsePayload rejected
    assert!(
        session
            .send_put(ProtocolVersion::V2_1, &put_new, &limits, Some(PEER_TIMEOUT))
            .is_err()
    );

    // 5 & 6. Query Server Information requires both VendorIdentification and ServerInformation
    assert!(
        session
            .send_query(
                ProtocolVersion::V2_1,
                &[QueryFunction::SERVER_INFORMATION],
                &limits,
                Some(PEER_TIMEOUT)
            )
            .is_err()
    );
    session
        .send_query(
            ProtocolVersion::V2_1,
            &[QueryFunction::SERVER_INFORMATION],
            &limits,
            Some(PEER_TIMEOUT),
        )
        .unwrap_or_else(|e| panic!("step 6 failed: {e}"));

    // 7. Put Replace Reference in KMIP 3.0
    let put_replace = ServerPutRequest::new(
        PutFunction::REPLACE,
        "obj-2".to_owned(),
        None,
        opaque_obj,
        None,
    )
    .with_replaced_unique_identifier_value(UniqueIdentifier::Reference("ref-1".to_owned()));
    assert!(
        session
            .send_put(
                ProtocolVersion::V3_0,
                &put_replace,
                &limits,
                Some(PEER_TIMEOUT)
            )
            .is_ok()
    );

    session.close().unwrap();
    peer.join().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn s2c_initiator_handles_recognized_critical_extensions_rejects_pending_empty_query_and_v3_notify_uids()
 {
    use kmipkit_client::ClientListener;
    use kmipkit_protocol::server_to_client::ServerNotifyRequest;
    use kmipkit_protocol::{
        EndpointRole, ProtocolVersion, QueryFunction, ServerResponseBuilder,
        SetEndpointRoleResponse, UniqueIdentifier,
    };
    use kmipkit_transport::{
        CertificateInput, ClientIdentity, ListenerTransportConfig, PrivateKeyInput, TrustSource,
    };
    use kmipkit_ttlv::codec::{CodecLimits, decode_with_limits};
    use kmipkit_ttlv::{ItemType, Value};
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection};

    let identity =
        extension::extension_identity(VENDOR_IDENTIFIER, EXTENSION_NAME, EXTENSION_VERSION)
            .unwrap();
    let compatibility = extension::compatibility(2, 0, 3, 0, "0.0.0", "99.0.0").unwrap();
    let tag = vendor_extension_tag(EXTENSION_DISCRIMINATOR_TAG);
    let path = extension::ttlv_path(tag).unwrap();
    let discriminator =
        extension::discriminator(path, Value::text_string(EXTENSION_PAYLOAD.to_owned())).unwrap();
    let schema = extension::structure(
        vec![extension::required(tag, extension::scalar(ItemType::TextString).unwrap()).unwrap()],
        Vec::new(),
        false,
    )
    .unwrap();
    let def =
        extension::extension_definition(identity, compatibility, discriminator, schema).unwrap();
    let registry = Arc::new(client_extension_registry(vec![def], extension::defaults()).unwrap());

    let pki = EphemeralPki::generate().unwrap();
    let server_id = pki.server_identity();
    let listener_cfg = ListenerTransportConfig::builder("127.0.0.1", 0)
        .listener_identity(ClientIdentity::new(
            CertificateInput::from_der(vec![server_id.certificate_der().to_vec()]),
            PrivateKeyInput::from_der(server_id.private_key_der().to_vec()),
        ))
        .trust_source(TrustSource::certificate_authorities(vec![
            CertificateInput::from_der(vec![pki.authority_certificate_der().to_vec()]),
        ]))
        .build()
        .unwrap();
    let mut listener = ClientListener::bind_raw_tls(listener_cfg).unwrap();
    listener.set_extension_registry(Some(registry));
    let port = listener.port().unwrap();

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            pki.authority_certificate_der().to_vec(),
        ))
        .unwrap();
    let client_id = pki.client_identity();
    let client_certs: Vec<CertificateDer<'static>> = client_id
        .certificate_chain_der()
        .into_iter()
        .map(|d| CertificateDer::from(d.to_vec()))
        .collect();
    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_id.private_key_der().to_vec(),
    ));
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(rustls_openssl::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .unwrap(),
    );

    let limits = CodecLimits::defaults();
    let peer = thread::spawn(move || {
        let peer_limits = CodecLimits::defaults();
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let conn = ClientConnection::new(
            client_cfg,
            ServerName::try_from("server.kmipkit.test").unwrap(),
        )
        .unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);

        let read_frame = |s: &mut rustls::StreamOwned<ClientConnection, std::net::TcpStream>| {
            let mut hdr = [0u8; 8];
            s.read_exact(&mut hdr).unwrap();
            let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            let pad = (8 - (len % 8)) % 8;
            let mut body = vec![0u8; len + pad];
            s.read_exact(&mut body).unwrap();
            let mut full = Vec::with_capacity(8 + body.len());
            full.extend_from_slice(&hdr);
            full.extend_from_slice(&body);
            full
        };
        let encode_resp = |version: ProtocolVersion, op: u32, status: u32, extra_bytes: Vec<u8>| {
            let pv = [
                ttlv_item(0x0042_006A, 0x02, &i32::from(version.major()).to_be_bytes()),
                ttlv_item(0x0042_006B, 0x02, &i32::from(version.minor()).to_be_bytes()),
            ]
            .concat();
            let mut header = ttlv_item(0x0042_0069, 0x01, &pv);
            header.extend_from_slice(&ttlv_item(0x0042_0092, 0x09, &1i64.to_be_bytes()));
            if version.major() < 3 {
                header.extend_from_slice(&ttlv_item(0x0042_000D, 0x02, &1i32.to_be_bytes()));
            }
            let mut bi = Vec::new();
            bi.extend_from_slice(&ttlv_item(0x0042_005C, 0x05, &op.to_be_bytes()));
            bi.extend_from_slice(&ttlv_item(0x0042_007F, 0x05, &status.to_be_bytes()));
            bi.extend_from_slice(&extra_bytes);
            let body = [
                ttlv_item(0x0042_007A, 0x01, &header),
                ttlv_item(0x0042_000F, 0x01, &bi),
            ]
            .concat();
            ttlv_item(0x0042_007B, 0x01, &body)
        };
        let make_msg_ext = |vendor: &str, critical: bool| {
            let v_ext = ttlv_item(
                EXTENSION_DISCRIMINATOR_TAG,
                0x07,
                EXTENSION_PAYLOAD.as_bytes(),
            );
            let ext = [
                ttlv_item(0x0042_009D, 0x07, vendor.as_bytes()),
                ttlv_item(
                    0x0042_0026,
                    0x06,
                    &u64::from(u8::from(critical)).to_be_bytes(),
                ),
                ttlv_item(0x0042_009C, 0x01, &v_ext),
            ]
            .concat();
            ttlv_item(0x0042_0051, 0x01, &ext)
        };

        // Initial SetEndpointRole(Client) handshake to enter RoleReversedSession
        let pv = [
            ttlv_item(0x0042_006A, 0x02, &2i32.to_be_bytes()),
            ttlv_item(0x0042_006B, 0x02, &1i32.to_be_bytes()),
        ]
        .concat();
        let req_hdr = [
            ttlv_item(0x0042_0069, 0x01, &pv),
            ttlv_item(0x0042_000D, 0x02, &1i32.to_be_bytes()),
        ]
        .concat();
        let ser_bi = [
            ttlv_item(0x0042_005C, 0x05, &0x32u32.to_be_bytes()),
            ttlv_item(
                0x0042_0079,
                0x01,
                &ttlv_item(0x0042_00DB, 0x05, &2u32.to_be_bytes()),
            ),
        ]
        .concat();
        let req_bytes = ttlv_item(
            0x0042_0078,
            0x01,
            &[
                ttlv_item(0x0042_0077, 0x01, &req_hdr),
                ttlv_item(0x0042_000F, 0x01, &ser_bi),
            ]
            .concat(),
        );
        tls.write_all(&req_bytes).unwrap();
        tls.flush().unwrap();
        let _ = read_frame(&mut tls);

        for version in [
            ProtocolVersion::V2_0,
            ProtocolVersion::V2_1,
            ProtocolVersion::V3_0,
        ] {
            // 1. Recognized critical extension on Notify -> accepted
            let _ = read_frame(&mut tls);
            tls.write_all(&encode_resp(
                version,
                0x1B,
                0,
                make_msg_ext(VENDOR_IDENTIFIER, true),
            ))
            .unwrap();
            tls.flush().unwrap();

            // 2. Unknown critical extension on Notify -> rejected
            let _ = read_frame(&mut tls);
            tls.write_all(&encode_resp(
                version,
                0x1B,
                0,
                make_msg_ext("com.example.unknown.s2c", true),
            ))
            .unwrap();
            tls.flush().unwrap();

            // 3. Unknown non-critical extension on Notify -> accepted
            let _ = read_frame(&mut tls);
            tls.write_all(&encode_resp(
                version,
                0x1B,
                0,
                make_msg_ext("com.example.unknown.s2c", false),
            ))
            .unwrap();
            tls.flush().unwrap();

            // 4. Synchronous Notify receiving Operation Pending (with & without correlation) -> rejected
            let _ = read_frame(&mut tls);
            tls.write_all(&encode_resp(
                version,
                0x1B,
                2,
                ttlv_item(0x0042_0006, 0x08, &[1, 2, 3]),
            ))
            .unwrap();
            tls.flush().unwrap();

            let _ = read_frame(&mut tls);
            tls.write_all(&encode_resp(version, 0x1B, 2, Vec::new()))
                .unwrap();
            tls.flush().unwrap();

            // 5. Synchronous SetEndpointRole / Query / DiscoverVersions receiving Operation Pending -> rejected
            for op in [0x32u32, 0x18u32, 0x1Eu32] {
                let _ = read_frame(&mut tls);
                tls.write_all(&encode_resp(
                    version,
                    op,
                    2,
                    ttlv_item(0x0042_0006, 0x08, &[9]),
                ))
                .unwrap();
                tls.flush().unwrap();
            }
        }

        // 6. KMIP 3.0 Notify end-to-end with Identifier (0x0C), Reference (0x0D), NameReference (0x0E)
        for expected_type in [
            ItemType::Identifier,
            ItemType::Reference,
            ItemType::NameReference,
        ] {
            let req_bytes = read_frame(&mut tls);
            let decoded = decode_with_limits(&req_bytes, &peer_limits).unwrap();
            let mut found_type = None;
            decoded.with_value(|v| {
                if let kmipkit_ttlv::ValueView::Structure(msg) = v {
                    for child in msg.children() {
                        if child.tag().raw() == 0x0042_000F {
                            child.with_value(|bi| {
                                if let kmipkit_ttlv::ValueView::Structure(bi_st) = bi {
                                    for f in bi_st.children() {
                                        if f.tag().raw() == 0x0042_0079 {
                                            f.with_value(|rp| {
                                                if let kmipkit_ttlv::ValueView::Structure(rp_st) =
                                                    rp
                                                {
                                                    for pf in rp_st.children() {
                                                        if pf.tag().raw() == 0x0042_0094 {
                                                            found_type = Some(pf.item_type());
                                                        }
                                                    }
                                                }
                                            });
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            });
            assert_eq!(found_type, Some(expected_type));
            tls.write_all(&encode_resp(ProtocolVersion::V3_0, 0x1B, 0, Vec::new()))
                .unwrap();
            tls.flush().unwrap();
        }
    });

    let mut conn = listener.accept(Some(PEER_TIMEOUT)).unwrap();
    let batch = conn.recv_batch(&limits, Some(PEER_TIMEOUT)).unwrap();
    let req_item = &batch.items()[0];
    let resp_payload = SetEndpointRoleResponse::success(EndpointRole::CLIENT)
        .to_ttlv_payload_strict()
        .unwrap();
    let mut builder = ServerResponseBuilder::new();
    builder
        .add_success_item(
            0x0000_0032,
            req_item.unique_batch_item_id().map(<[u8]>::to_vec),
            resp_payload,
        )
        .unwrap();
    conn.send_response(&builder.build().unwrap(), Some(PEER_TIMEOUT))
        .unwrap();

    let mut session = conn.into_role_reversed().unwrap();

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // Empty Query rejected locally before touching socket
        assert!(
            session
                .send_query(version, &[], &limits, Some(PEER_TIMEOUT))
                .is_err()
        );

        let notify_ok = ServerNotifyRequest::new("obj-1".to_owned(), None, Vec::new());
        session
            .send_notify(version, &notify_ok, &limits, Some(PEER_TIMEOUT))
            .unwrap_or_else(|e| panic!("recognized critical ext failed for {version:?}: {e}"));
        assert!(
            session
                .send_notify(version, &notify_ok, &limits, Some(PEER_TIMEOUT))
                .is_err()
        );
        assert!(
            session
                .send_notify(version, &notify_ok, &limits, Some(PEER_TIMEOUT))
                .is_ok()
        );
        assert!(
            session
                .send_notify(version, &notify_ok, &limits, Some(PEER_TIMEOUT))
                .is_err()
        );
        assert!(
            session
                .send_notify(version, &notify_ok, &limits, Some(PEER_TIMEOUT))
                .is_err()
        );
        assert!(
            session
                .send_set_endpoint_role(version, EndpointRole::SERVER, &limits, Some(PEER_TIMEOUT))
                .is_err()
        );
        assert!(
            session
                .send_query(
                    version,
                    &[QueryFunction::OPERATIONS],
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .is_err()
        );
        assert!(
            session
                .send_discover_versions(version, &[version], &limits, Some(PEER_TIMEOUT))
                .is_err()
        );
    }

    for uid in [
        UniqueIdentifier::Identifier("id-v3".to_owned()),
        UniqueIdentifier::Reference("ref-v3".to_owned()),
        UniqueIdentifier::NameReference("name-v3".to_owned()),
    ] {
        let req = ServerNotifyRequest::new("fallback".to_owned(), None, Vec::new())
            .with_unique_identifier_value(uid);
        assert!(
            session
                .send_notify(ProtocolVersion::V3_0, &req, &limits, Some(PEER_TIMEOUT))
                .is_ok()
        );
    }

    session.close().unwrap();
    peer.join().unwrap();
}

#[test]
fn s2c_typed_put_notify_endpoint_role_and_operation_undone_end_to_end() {
    use kmipkit_client::ClientListener;
    use kmipkit_protocol::{
        AttributeReference, AttributeSet, EndpointRole, ManagedObject, ObjectType, OpaqueObject,
        ProtocolVersion, PutFunction, QueryFunction, ServerResponseBuilder,
        SetEndpointRoleResponse, UniqueIdentifier,
    };
    use kmipkit_transport::ListenerTransportConfig;
    use kmipkit_ttlv::codec::{CodecLimits, decode as decode_ttlv};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use std::io::{Read as _, Write as _};
    use std::thread;

    let pki = EphemeralPki::generate().unwrap();
    let server_id = pki.server_identity();
    let listener_cfg = ListenerTransportConfig::builder("127.0.0.1", 0)
        .listener_identity(ClientIdentity::new(
            CertificateInput::from_der(vec![server_id.certificate_der().to_vec()]),
            PrivateKeyInput::from_der(server_id.private_key_der().to_vec()),
        ))
        .trust_source(TrustSource::certificate_authorities(vec![
            CertificateInput::from_der(vec![pki.authority_certificate_der().to_vec()]),
        ]))
        .build()
        .unwrap();
    let mut listener = ClientListener::bind_raw_tls(listener_cfg).unwrap();
    let port = listener.port().unwrap();

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            pki.authority_certificate_der().to_vec(),
        ))
        .unwrap();
    let client_id = pki.client_identity();
    let client_certs: Vec<CertificateDer<'static>> = client_id
        .certificate_chain_der()
        .into_iter()
        .map(|d| CertificateDer::from(d.to_vec()))
        .collect();
    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_id.private_key_der().to_vec(),
    ));
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(rustls_openssl::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .unwrap(),
    );

    let limits = CodecLimits::defaults();
    let peer = thread::spawn(move || {
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let conn = ClientConnection::new(
            client_cfg,
            ServerName::try_from("server.kmipkit.test").unwrap(),
        )
        .unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);

        let read_frame = |s: &mut rustls::StreamOwned<ClientConnection, std::net::TcpStream>| {
            let mut hdr = [0u8; 8];
            s.read_exact(&mut hdr).unwrap();
            let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            let pad = (8 - (len % 8)) % 8;
            let mut body = vec![0u8; len + pad];
            s.read_exact(&mut body).unwrap();
            let mut full = Vec::with_capacity(8 + body.len());
            full.extend_from_slice(&hdr);
            full.extend_from_slice(&body);
            full
        };
        let encode_resp = |version: ProtocolVersion, op: u32, status: u32, extra_bytes: Vec<u8>| {
            let pv = [
                ttlv_item(0x0042_006A, 0x02, &i32::from(version.major()).to_be_bytes()),
                ttlv_item(0x0042_006B, 0x02, &i32::from(version.minor()).to_be_bytes()),
            ]
            .concat();
            let mut header = ttlv_item(0x0042_0069, 0x01, &pv);
            header.extend_from_slice(&ttlv_item(0x0042_0092, 0x09, &1i64.to_be_bytes()));
            if version.major() < 3 {
                header.extend_from_slice(&ttlv_item(0x0042_000D, 0x02, &1i32.to_be_bytes()));
            }
            let mut bi = Vec::new();
            bi.extend_from_slice(&ttlv_item(0x0042_005C, 0x05, &op.to_be_bytes()));
            bi.extend_from_slice(&ttlv_item(0x0042_007F, 0x05, &status.to_be_bytes()));
            bi.extend_from_slice(&extra_bytes);
            let body = [
                ttlv_item(0x0042_007A, 0x01, &header),
                ttlv_item(0x0042_000F, 0x01, &bi),
            ]
            .concat();
            ttlv_item(0x0042_007B, 0x01, &body)
        };

        // Initial SetEndpointRole(Client) handshake
        let pv = [
            ttlv_item(0x0042_006A, 0x02, &2i32.to_be_bytes()),
            ttlv_item(0x0042_006B, 0x02, &1i32.to_be_bytes()),
        ]
        .concat();
        let req_hdr = [
            ttlv_item(0x0042_0069, 0x01, &pv),
            ttlv_item(0x0042_000D, 0x02, &1i32.to_be_bytes()),
        ]
        .concat();
        let ser_bi = [
            ttlv_item(0x0042_005C, 0x05, &0x32u32.to_be_bytes()),
            ttlv_item(
                0x0042_0079,
                0x01,
                &ttlv_item(0x0042_0151, 0x05, &2u32.to_be_bytes()),
            ),
        ]
        .concat();
        let req_bytes = ttlv_item(
            0x0042_0078,
            0x01,
            &[
                ttlv_item(0x0042_0077, 0x01, &req_hdr),
                ttlv_item(0x0042_000F, 0x01, &ser_bi),
            ]
            .concat(),
        );
        tls.write_all(&req_bytes).unwrap();
        tls.flush().unwrap();
        let _ = read_frame(&mut tls);

        for version in [
            ProtocolVersion::V2_0,
            ProtocolVersion::V2_1,
            ProtocolVersion::V3_0,
        ] {
            // 1. Valid EndpointRole (SERVER = 2) -> Success
            let _ = read_frame(&mut tls);
            tls.write_all(&encode_resp(
                version,
                0x32,
                0,
                ttlv_item(
                    0x0042_007C,
                    0x01,
                    &ttlv_item(0x0042_0151, 0x05, &2u32.to_be_bytes()),
                ),
            ))
            .unwrap();
            tls.flush().unwrap();

            // 2. Single S2C OperationUndone (status=3) rejected on all 5 S2C operations
            for op in [0x1Bu32, 0x1Cu32, 0x18u32, 0x1Eu32, 0x32u32] {
                let _ = read_frame(&mut tls);
                tls.write_all(&encode_resp(version, op, 3, Vec::new()))
                    .unwrap();
                tls.flush().unwrap();
            }

            // 3. send_put_typed (New & Replace) -> verify decoded wire request & return Success
            for _ in 0..2 {
                let frame = read_frame(&mut tls);
                let decoded = decode_ttlv(&frame).unwrap();
                assert_eq!(decoded.tag().raw(), 0x0042_0078);
                tls.write_all(&encode_resp(version, 0x1C, 0, Vec::new()))
                    .unwrap();
                tls.flush().unwrap();
            }

            // 4. send_notify_typed -> verify decoded wire request & return Success
            let frame = read_frame(&mut tls);
            let decoded = decode_ttlv(&frame).unwrap();
            assert_eq!(decoded.tag().raw(), 0x0042_0078);
            tls.write_all(&encode_resp(version, 0x1B, 0, Vec::new()))
                .unwrap();
            tls.flush().unwrap();
        }
    });

    let mut conn = listener.accept(Some(PEER_TIMEOUT)).unwrap();
    let batch = conn.recv_batch(&limits, Some(PEER_TIMEOUT)).unwrap();
    let req_item = &batch.items()[0];
    let resp_payload = SetEndpointRoleResponse::success(EndpointRole::CLIENT)
        .to_ttlv_payload_strict()
        .unwrap();
    let mut builder = ServerResponseBuilder::new();
    builder
        .add_success_item(
            0x0000_0032,
            req_item.unique_batch_item_id().map(<[u8]>::to_vec),
            resp_payload,
        )
        .unwrap();
    conn.send_response(&builder.build().unwrap(), Some(PEER_TIMEOUT))
        .unwrap();

    let mut session = conn.into_role_reversed().unwrap();

    for version in [
        ProtocolVersion::V2_0,
        ProtocolVersion::V2_1,
        ProtocolVersion::V3_0,
    ] {
        // 1. EndpointRole validation: 0 and 3 rejected locally before socket; SERVER (2) succeeds
        assert!(
            session
                .send_set_endpoint_role(
                    version,
                    EndpointRole::from_raw(0),
                    &limits,
                    Some(PEER_TIMEOUT)
                )
                .is_err()
        );
        assert!(
            session
                .send_set_endpoint_role(
                    version,
                    EndpointRole::from_raw(3),
                    &limits,
                    Some(PEER_TIMEOUT)
                )
                .is_err()
        );
        session
            .send_set_endpoint_role(version, EndpointRole::SERVER, &limits, Some(PEER_TIMEOUT))
            .unwrap();

        let uid = if version == ProtocolVersion::V3_0 {
            UniqueIdentifier::Identifier("obj-s2c".to_owned())
        } else {
            UniqueIdentifier::TextString("obj-s2c".to_owned())
        };
        let make_opaque = || {
            ManagedObject::try_from_item(
                ObjectType::from_raw(8),
                OpaqueObject::try_new(0x8000_0001, vec![0xAA, 0xBB])
                    .unwrap()
                    .into_item(),
            )
            .unwrap()
        };

        // 2. Single S2C OperationUndone rejected on Notify, Put, Query, DiscoverVersions, SetEndpointRole
        assert!(
            session
                .send_notify_typed(
                    version,
                    uid.clone(),
                    None,
                    Vec::new(),
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .is_err()
        );
        assert!(
            session
                .send_put_typed(
                    version,
                    PutFunction::NEW,
                    uid.clone(),
                    None,
                    make_opaque(),
                    None,
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .is_err()
        );
        assert!(
            session
                .send_query(
                    version,
                    &[QueryFunction::OPERATIONS],
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .is_err()
        );
        assert!(
            session
                .send_discover_versions(version, &[version], &limits, Some(PEER_TIMEOUT))
                .is_err()
        );
        assert!(
            session
                .send_set_endpoint_role(version, EndpointRole::SERVER, &limits, Some(PEER_TIMEOUT))
                .is_err()
        );

        // 3. send_put_typed (New with AttributeSet & Replace with ReplacedUniqueIdentifier)
        let mut put_attrs = AttributeSet::new();
        put_attrs
            .try_push_typed(
                kmipkit_protocol::Attribute::<
                    kmipkit_protocol::attribute::typed::CryptographicUsageMask,
                >::new(0x0C)
                .unwrap(),
            )
            .unwrap();
        session
            .send_put_typed(
                version,
                PutFunction::NEW,
                uid.clone(),
                None,
                make_opaque(),
                Some(put_attrs),
                &limits,
                Some(PEER_TIMEOUT),
            )
            .unwrap();

        let rep_uid = if version == ProtocolVersion::V3_0 {
            UniqueIdentifier::Reference("rep-s2c".to_owned())
        } else {
            UniqueIdentifier::TextString("rep-s2c".to_owned())
        };
        session
            .send_put_typed(
                version,
                PutFunction::REPLACE,
                uid.clone(),
                Some(rep_uid),
                make_opaque(),
                None,
                &limits,
                Some(PEER_TIMEOUT),
            )
            .unwrap();

        // 4. send_notify_typed: missing LastChangeDate rejected locally; with LastChangeDate + AttributeReference succeeds
        let mut bad_notify_attrs = AttributeSet::new();
        bad_notify_attrs
            .try_push_typed(
                kmipkit_protocol::Attribute::<
                    kmipkit_protocol::attribute::typed::CryptographicUsageMask,
                >::new(0x04)
                .unwrap(),
            )
            .unwrap();
        assert!(
            session
                .send_notify_typed(
                    version,
                    uid.clone(),
                    Some(bad_notify_attrs),
                    Vec::new(),
                    &limits,
                    Some(PEER_TIMEOUT),
                )
                .is_err()
        );

        let mut ok_notify_attrs = AttributeSet::new();
        ok_notify_attrs
            .try_push_typed(
                kmipkit_protocol::Attribute::<kmipkit_protocol::attribute::typed::LastChangeDate>::new(
                    1_700_000_000,
                )
                .unwrap(),
            )
            .unwrap();
        ok_notify_attrs
            .try_push_typed(
                kmipkit_protocol::Attribute::<
                    kmipkit_protocol::attribute::typed::CryptographicUsageMask,
                >::new(0x04)
                .unwrap(),
            )
            .unwrap();
        let attr_refs = vec![
            AttributeReference::tag(0x0042_002A),
            AttributeReference::name("x", "custom-attr"),
        ];
        session
            .send_notify_typed(
                version,
                uid,
                Some(ok_notify_attrs),
                attr_refs,
                &limits,
                Some(PEER_TIMEOUT),
            )
            .unwrap();
    }

    session.close().unwrap();
    peer.join().unwrap();
}
