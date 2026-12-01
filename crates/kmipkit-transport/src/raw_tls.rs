//! Synchronous raw TTLV over TLS 1.3.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{TransportConfigError, WireEncoding};
use crate::resolver::{ResolveFailure, Resolver};
use crate::secret::SecretBuffer;
#[cfg(test)]
use crate::secret::SecretBufferObserver;
use crate::timeout::{DeadlineIo, DeadlineIoControl};
use crate::tls::{self, TlsClientConfig};
#[path = "wire_framing.rs"]
pub(crate) mod wire_framing;
#[cfg(test)]
use crate::worker::WorkerSpawnerForTest;
#[cfg(test)]
use crate::worker::WorkerTask;
use crate::worker::{ClientWorker, ExchangeControl, WorkerError, ensure_client_worker};
use crate::{
    RequestDeliveryState, RequestOptions, TimeoutLimit, TimeoutPolicy, Transport,
    TransportCauseCategory, TransportConfig, TransportError, TransportResponse,
};

#[cfg(test)]
#[path = "../tests/unit/raw_tls_error_mapping_tests.rs"]
mod error_mapping_tests;

#[cfg(test)]
#[path = "../tests/unit/raw_tls_text_buffer_tests.rs"]
mod text_buffer_tests;

#[cfg(test)]
#[path = "../tests/unit/raw_tls_text_response_tests.rs"]
mod text_response_tests;

#[cfg(test)]
use std::thread::JoinHandle;
#[cfg(test)]
use std::{
    net::SocketAddr,
    sync::{Mutex, MutexGuard},
};

const RESPONSE_HEADER_LEN: usize = 8;
// OASIS KMIP v2.1 §8.4 Table 397 uses Response Message, whose assigned tag is §11.56.
const RESPONSE_STRUCTURE_TAG: [u8; 3] = [0x42, 0x00, 0x7B];
const REQUEST_STRUCTURE_TAG: [u8; 3] = [0x42, 0x00, 0x78];
const TTLV_STRUCTURE_TYPE: u8 = 0x01;

/// A serialized synchronous adapter for raw TTLV over TLS 1.3 with mutual TLS.
///
/// Construct this adapter from a validated raw-TLS [`TransportConfig`]. The
/// adapter uses the selected trust roots, certificate validity and hostname
/// verification, and caller-supplied CRLs before it dispatches request bytes.
/// Each call sends the caller's bytes unchanged, performs no KMIP encoding or
/// automatic retry, reads at most one bounded response frame, and closes the
/// TLS connection after that frame. The configured timeout policy applies to
/// [`Transport::exchange`]; [`Self::exchange_with_options`] accepts per-call
/// overrides. The per-client worker is started lazily on the first exchange.
///
/// `KMIPKit` zeroizes initialized bytes in its temporary request owner and its
/// response allocation. This does not cover caller-owned bytes or copies made
/// by rustls, AWS-LC, the operating system, or other dependencies.
pub struct RawTlsTransport {
    configuration: TransportConfig,
    host: String,
    port: u16,
    tls: TlsClientConfig,
    resolver: Resolver,
    worker: Option<ClientWorker>,
    retained: Option<Arc<ReversalSlot>>,
    resumed: Option<Arc<ReversalSlot>>,
    #[cfg(test)]
    observer: Option<SecretBufferObserver>,
    #[cfg(test)]
    response_allocation_observer: Option<ResponseAllocationObserver>,
    #[cfg(test)]
    worker_spawner: Option<WorkerSpawnerForTest>,
    #[cfg(test)]
    candidate_event_observer: Option<CandidateEventObserver>,
}

impl RawTlsTransport {
    /// Creates a raw-TLS adapter from a validated raw-TLS configuration.
    ///
    /// TLS policy construction is completed before this method returns. No
    /// DNS lookup or socket is opened until the first exchange.
    ///
    /// # Errors
    ///
    /// Returns the fixed configuration error category if the configuration
    /// selects HTTPS or its TLS policy cannot be built.
    pub fn new(configuration: TransportConfig) -> Result<Self, TransportConfigError> {
        let (host, port) = configuration.endpoint().raw_tls_address()?;
        let tls = tls::build_client_config(&configuration)?;
        Ok(Self {
            configuration,
            host,
            port,
            tls,
            resolver: Resolver::system(),
            worker: None,
            retained: None,
            resumed: None,
            #[cfg(test)]
            observer: None,
            #[cfg(test)]
            response_allocation_observer: None,
            #[cfg(test)]
            worker_spawner: None,
            #[cfg(test)]
            candidate_event_observer: None,
        })
    }

    /// Preserves the raw TLS connection used by the next exchange for role reversal.
    ///
    /// Call this only for an explicit Set Endpoint Role exchange. After validating
    /// the response, consume this transport to take ownership of the connection.
    pub fn prepare_role_reversal(&mut self) {
        self.retained = Some(
            self.resumed
                .clone()
                .unwrap_or_else(|| Arc::new(std::sync::Mutex::new(None))),
        );
    }

    /// Takes ownership of the connection retained after an exchange.
    #[must_use]
    pub fn into_role_reversed(mut self) -> Option<RawTlsRoleReversedStream> {
        let connection = self.retained.take()?;
        connection.lock().ok()?.as_ref()?;
        Some(RawTlsRoleReversedStream::from_channel(
            ClientRoleReversedChannel {
                worker: self.worker.take(),
                connection,
                policy: self.configuration.timeouts(),
                transport: Some(self),
            },
        ))
    }

    /// Exchanges caller-supplied request bytes with per-call timeout overrides.
    ///
    /// Unspecified timeout phases inherit the validated configuration's
    /// [`TimeoutPolicy`]. The request-size limit comes from that configuration;
    /// `max_response_bytes` caps the complete TTLV response frame including its
    /// eight-byte header.
    ///
    /// # Errors
    ///
    /// Returns a redacted error with request-delivery state. A too-large
    /// request or response limit smaller than a TTLV header is rejected before
    /// request dispatch. No dependency or endpoint text is retained.
    pub fn exchange_with_options(
        &mut self,
        request: &[u8],
        max_response_bytes: usize,
        options: &RequestOptions,
    ) -> Result<TransportResponse, TransportError> {
        let exchange_started = Instant::now();
        let policy = self.configuration.timeouts().with_overrides(options);
        let wire_encoding = options.wire_encoding().unwrap_or_default();
        if request.len() > self.configuration.max_request_bytes() {
            return Err(safe_error(
                RequestDeliveryState::NotSent,
                TransportCauseCategory::Other,
                io::Error::other("request exceeds configured limit"),
            ));
        }
        let minimum_response_bytes = minimum_response_bytes(wire_encoding);
        if max_response_bytes < minimum_response_bytes {
            return Err(safe_error(
                RequestDeliveryState::NotSent,
                TransportCauseCategory::Other,
                io::Error::other("response limit is smaller than a response frame"),
            ));
        }

        let total_deadline =
            validated_total_deadline(policy, exchange_started).map_err(|error| {
                safe_error(
                    RequestDeliveryState::NotSent,
                    TransportCauseCategory::Other,
                    error,
                )
            })?;

        ensure_client_worker(
            &mut self.worker,
            #[cfg(test)]
            &mut self.worker_spawner,
            total_deadline,
        )?;

        #[cfg(test)]
        let request_owner = if let Some(observer) = self.observer.clone() {
            SecretBuffer::try_copy_from_slice_with_observer_for_test(request, observer)
        } else {
            SecretBuffer::try_copy_from_slice(request)
        };
        #[cfg(not(test))]
        let request_owner = SecretBuffer::try_copy_from_slice(request);
        let request_owner = request_owner.map_err(|error| {
            safe_error(
                RequestDeliveryState::NotSent,
                TransportCauseCategory::Other,
                error,
            )
        })?;

        if let Some(connection) = self.resumed.clone() {
            return self.exchange_resumed(
                connection,
                request_owner,
                wire_encoding,
                policy,
                total_deadline,
                max_response_bytes,
            );
        }

        self.exchange_fresh(
            request_owner,
            wire_encoding,
            policy,
            total_deadline,
            max_response_bytes,
        )
    }

    fn exchange_resumed(
        &mut self,
        connection: Arc<ReversalSlot>,
        request_owner: SecretBuffer,
        wire_encoding: WireEncoding,
        policy: TimeoutPolicy,
        total_deadline: Option<Instant>,
        max_response_bytes: usize,
    ) -> Result<TransportResponse, TransportError> {
        if wire_encoding != WireEncoding::Ttlv {
            return Err(reversal_unavailable());
        }
        let worker = self.worker.as_ref().ok_or_else(reversal_unavailable)?;
        worker
            .exchange(total_deadline, move |control| async move {
                let mut channel = connection
                    .lock()
                    .map_err(|_| reversal_unavailable())?
                    .take()
                    .ok_or_else(reversal_unavailable)?;
                channel
                    .deadlines
                    .begin_exchange(
                        timeout_duration(policy.read()),
                        timeout_duration(policy.write()),
                        total_deadline,
                        control.clone(),
                    )
                    .map_err(|error| io_error(error, control.delivery_state()))?;
                channel.control = control;
                let response = channel
                    .exchange(
                        request_owner.as_slice(),
                        WireEncoding::Ttlv,
                        max_response_bytes,
                        #[cfg(test)]
                        None,
                        #[cfg(test)]
                        None,
                    )
                    .await?;
                channel.deadlines.finish_exchange();
                *connection.lock().map_err(|_| reversal_unavailable())? = Some(channel);
                Ok(response)
            })
            .map_err(worker_error)
    }

    fn exchange_fresh(
        &mut self,
        request_owner: SecretBuffer,
        wire_encoding: WireEncoding,
        policy: TimeoutPolicy,
        total_deadline: Option<Instant>,
        max_response_bytes: usize,
    ) -> Result<TransportResponse, TransportError> {
        self.tls
            .refresh_if_changed(&mut self.configuration)
            .map_err(|error| {
                safe_error(
                    RequestDeliveryState::NotSent,
                    TransportCauseCategory::Other,
                    error,
                )
            })?;

        let retained = self.retained.clone();
        let host = self.host.clone();
        let port = self.port;
        let resolver = self.resolver.clone();
        let client_config = Arc::clone(self.tls.rustls_config_arc());
        let server_name = self.tls.server_name().clone();
        #[cfg(test)]
        let response_allocation_observer = self.response_allocation_observer.clone();
        #[cfg(test)]
        let candidate_event_observer = self.candidate_event_observer.clone();
        let worker = self.worker.as_ref().ok_or_else(|| {
            safe_error(
                RequestDeliveryState::NotSent,
                TransportCauseCategory::Other,
                io::Error::other("transport worker is unavailable"),
            )
        })?;

        worker
            .exchange(total_deadline, move |control| async move {
                exchange_on_worker(
                    request_owner,
                    host,
                    port,
                    resolver,
                    client_config,
                    server_name,
                    wire_encoding,
                    policy,
                    total_deadline,
                    max_response_bytes,
                    control,
                    retained,
                    #[cfg(test)]
                    response_allocation_observer,
                    #[cfg(test)]
                    candidate_event_observer,
                )
                .await
            })
            .map_err(worker_error)
    }
}

#[cfg(test)]
#[allow(dead_code)] // The source-including the implementation target is the only caller.
pub(crate) fn new_for_test(
    configuration: TransportConfig,
    observer: Option<SecretBufferObserver>,
) -> RawTlsTransport {
    let mut adapter = RawTlsTransport::new(configuration)
        .expect("the raw TLS contract supplies validated configuration");
    adapter.observer = observer;
    adapter
}

#[cfg(test)]
#[allow(dead_code)] // the implementation injects deterministic DNS and worker-readiness gates.
pub(crate) fn new_for_test_with_resolver(
    configuration: TransportConfig,
    observer: Option<SecretBufferObserver>,
    resolver: Resolver,
) -> RawTlsTransport {
    let mut adapter = new_for_test(configuration, observer);
    adapter.resolver = resolver;
    adapter
}

#[cfg(test)]
#[allow(dead_code)] // the implementation injects deterministic DNS and worker-readiness gates.
pub(crate) fn new_for_test_with_lifecycle_controls(
    configuration: TransportConfig,
    observer: Option<SecretBufferObserver>,
    resolver: Resolver,
    spawner: impl FnOnce(WorkerTask) -> io::Result<JoinHandle<()>> + Send + 'static,
) -> RawTlsTransport {
    let mut adapter = new_for_test_with_resolver(configuration, observer, resolver);
    adapter.worker_spawner = Some(Box::new(spawner));
    adapter
}

#[cfg(test)]
#[allow(dead_code)] // The implementation raw TLS target observes candidate-to-dispatch ordering.
pub(crate) fn new_for_test_with_candidate_observer(
    configuration: TransportConfig,
    resolver: Resolver,
    observer: CandidateEventObserver,
) -> RawTlsTransport {
    let mut adapter = new_for_test_with_resolver(configuration, None, resolver);
    adapter.candidate_event_observer = Some(observer);
    adapter
}

#[cfg(test)]
#[allow(dead_code)] // The implementation integration target is the only caller.
pub(crate) fn new_for_test_with_response_allocation_observer(
    configuration: TransportConfig,
    observer: ResponseAllocationObserver,
) -> RawTlsTransport {
    let mut adapter = RawTlsTransport::new(configuration)
        .expect("the raw TLS contract supplies validated configuration");
    adapter.response_allocation_observer = Some(observer);
    adapter
}

impl Transport for RawTlsTransport {
    fn exchange(
        &mut self,
        request: &[u8],
        max_response_bytes: usize,
    ) -> Result<TransportResponse, TransportError> {
        self.exchange_with_options(request, max_response_bytes, &RequestOptions::default())
    }
}

#[allow(clippy::too_many_arguments)]
async fn exchange_on_worker(
    request: SecretBuffer,
    host: String,
    port: u16,
    resolver: Resolver,
    client_config: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
    wire_encoding: WireEncoding,
    policy: TimeoutPolicy,
    total_deadline: Option<Instant>,
    max_response_bytes: usize,
    control: ExchangeControl,
    retained: Option<Arc<ReversalSlot>>,
    #[cfg(test)] response_allocation_observer: Option<ResponseAllocationObserver>,
    #[cfg(test)] candidate_event_observer: Option<CandidateEventObserver>,
) -> Result<TransportResponse, TransportError> {
    let connect_deadline = earlier_deadline(
        deadline_for(policy.connect(), Instant::now()).map_err(|error| {
            safe_error(
                control.delivery_state(),
                TransportCauseCategory::Other,
                error,
            )
        })?,
        total_deadline,
    );
    let tls_stream = connect_and_handshake(
        &host,
        port,
        resolver,
        client_config,
        server_name,
        connect_deadline,
        control.clone(),
        #[cfg(test)]
        candidate_event_observer.clone(),
    )
    .await?;

    let mut connection = RawTlsConnection::new(tls_stream, policy, total_deadline, control);
    let response = connection
        .exchange(
            request.as_slice(),
            wire_encoding,
            max_response_bytes,
            #[cfg(test)]
            response_allocation_observer,
            #[cfg(test)]
            candidate_event_observer,
        )
        .await?;
    if let Some(retained) = retained {
        connection.deadlines.finish_exchange();
        *retained.lock().map_err(|_| reversal_unavailable())? = Some(connection);
    }
    Ok(response)
}

/// Owns one raw TLS stream for one request/response exchange.
struct RawTlsConnection {
    io: DeadlineIo<TlsStream<TcpStream>>,
    deadlines: DeadlineIoControl,
    control: ExchangeControl,
}

impl RawTlsConnection {
    fn new(
        stream: TlsStream<TcpStream>,
        policy: TimeoutPolicy,
        total_deadline: Option<Instant>,
        control: ExchangeControl,
    ) -> Self {
        let (io, deadlines) = DeadlineIo::new_reusable(
            stream,
            timeout_duration(policy.read()),
            timeout_duration(policy.write()),
            total_deadline,
            control.clone(),
        );
        Self {
            io,
            deadlines,
            control,
        }
    }

    async fn exchange(
        &mut self,
        request: &[u8],
        wire_encoding: WireEncoding,
        max_response_bytes: usize,
        #[cfg(test)] response_allocation_observer: Option<ResponseAllocationObserver>,
        #[cfg(test)] candidate_event_observer: Option<CandidateEventObserver>,
    ) -> Result<TransportResponse, TransportError> {
        self.io.validate_phase_deadlines().map_err(|error| {
            safe_error(
                RequestDeliveryState::NotSent,
                TransportCauseCategory::Other,
                error,
            )
        })?;
        if !self.control.commit_dispatch() {
            return Err(safe_error(
                self.control.delivery_state(),
                TransportCauseCategory::Timeout,
                io::Error::new(io::ErrorKind::Interrupted, "request dispatch was canceled"),
            ));
        }

        #[cfg(test)]
        if let Some(observer) = candidate_event_observer {
            observer.record_request_dispatch_for_selected_candidate();
        }

        tokio::io::AsyncWriteExt::write_all(&mut self.io, request)
            .await
            .map_err(|error| io_error(error, self.control.delivery_state()))?;
        tokio::io::AsyncWriteExt::flush(&mut self.io)
            .await
            .map_err(|error| io_error(error, self.control.delivery_state()))?;

        read_response(
            &mut self.io,
            wire_encoding,
            max_response_bytes,
            &self.control,
            #[cfg(test)]
            response_allocation_observer,
        )
        .await
    }
}

pub(crate) trait RoleReversedChannel: Send {
    fn recv(
        &mut self,
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<TransportResponse, TransportError>;
    fn send(&mut self, bytes: &[u8], timeout: Option<Duration>) -> Result<(), TransportError>;
    fn close(&mut self) -> Result<(), TransportError>;
    fn resume_client(&mut self) -> Option<RawTlsTransport> {
        None
    }
}

/// An established TLS connection operating in role-reversed mode.
///
/// In this mode, the client listens for incoming Server-to-Client requests
/// over the established TLS channel and returns responses.
pub struct RawTlsRoleReversedStream {
    channel: Box<dyn RoleReversedChannel>,
}

impl RawTlsRoleReversedStream {
    pub(crate) fn from_channel(channel: impl RoleReversedChannel + 'static) -> Self {
        Self {
            channel: Box::new(channel),
        }
    }

    /// Reads one incoming server request from the stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if reading fails.
    pub fn recv_server_request(
        &mut self,
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<TransportResponse, TransportError> {
        self.channel.recv(max_bytes, timeout)
    }

    /// Sends a client response to the server.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if writing fails.
    pub fn send_client_response(
        &mut self,
        response_bytes: &[u8],
        timeout: Option<Duration>,
    ) -> Result<(), TransportError> {
        self.channel.send(response_bytes, timeout)
    }

    /// Reactivates an outbound raw TLS transport on this connection.
    #[must_use]
    pub fn resume_client(&mut self) -> Option<RawTlsTransport> {
        self.channel.resume_client()
    }

    /// Closes the role-reversed stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if closing fails.
    pub fn close(&mut self) -> Result<(), TransportError> {
        self.channel.close()
    }
}

type ReversalSlot = std::sync::Mutex<Option<RawTlsConnection>>;

struct ClientRoleReversedChannel {
    worker: Option<ClientWorker>,
    connection: Arc<ReversalSlot>,
    policy: TimeoutPolicy,
    transport: Option<RawTlsTransport>,
}

impl ClientRoleReversedChannel {
    fn exchange(
        &self,
        timeout: Option<Duration>,
        request: Option<SecretBuffer>,
        max_bytes: usize,
    ) -> Result<TransportResponse, TransportError> {
        let worker = self.worker.as_ref().ok_or_else(reversal_unavailable)?;
        let policy = self.policy;
        let deadline = if let Some(timeout) = timeout {
            Some(
                Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(reversal_unavailable)?,
            )
        } else {
            validated_total_deadline(policy, Instant::now())
                .map_err(|error| io_error(error, RequestDeliveryState::NotSent))?
        };
        let slot = Arc::clone(&self.connection);
        worker
            .exchange(deadline, move |control| async move {
                let mut connection = slot
                    .lock()
                    .map_err(|_| reversal_unavailable())?
                    .take()
                    .ok_or_else(reversal_unavailable)?;
                connection
                    .deadlines
                    .begin_exchange(
                        timeout_duration(policy.read()),
                        timeout_duration(policy.write()),
                        deadline,
                        control.clone(),
                    )
                    .map_err(|error| io_error(error, control.delivery_state()))?;
                if !control.commit_dispatch() {
                    return Err(reversal_unavailable());
                }
                let response = if let Some(bytes) = request {
                    tokio::io::AsyncWriteExt::write_all(&mut connection.io, bytes.as_slice())
                        .await
                        .map_err(|error| io_error(error, control.delivery_state()))?;
                    tokio::io::AsyncWriteExt::flush(&mut connection.io)
                        .await
                        .map_err(|error| io_error(error, control.delivery_state()))?;
                    TransportResponse::new(Vec::new())
                } else {
                    read_ttlv_frame(
                        &mut connection.io,
                        REQUEST_STRUCTURE_TAG,
                        max_bytes,
                        &control,
                        #[cfg(test)]
                        None,
                    )
                    .await?
                };
                connection.deadlines.finish_exchange();
                *slot.lock().map_err(|_| reversal_unavailable())? = Some(connection);
                Ok(response)
            })
            .map_err(worker_error)
    }
}

impl RoleReversedChannel for ClientRoleReversedChannel {
    fn recv(
        &mut self,
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<TransportResponse, TransportError> {
        self.exchange(timeout, None, max_bytes)
    }

    fn send(&mut self, bytes: &[u8], timeout: Option<Duration>) -> Result<(), TransportError> {
        let request = SecretBuffer::try_copy_from_slice(bytes)
            .map_err(|error| io_error(error, RequestDeliveryState::NotSent))?;
        self.exchange(timeout, Some(request), 0).map(|_| ())
    }

    fn resume_client(&mut self) -> Option<RawTlsTransport> {
        let mut transport = self.transport.take()?;
        transport.worker = self.worker.take();
        transport.resumed = Some(Arc::clone(&self.connection));
        Some(transport)
    }

    fn close(&mut self) -> Result<(), TransportError> {
        if self.worker.take().is_none() {
            return Ok(());
        }
        self.connection
            .lock()
            .map_err(|_| reversal_unavailable())?
            .take();
        Ok(())
    }
}

fn reversal_unavailable() -> TransportError {
    safe_error(
        RequestDeliveryState::NotSent,
        TransportCauseCategory::Other,
        io::Error::other("role-reversed connection is unavailable"),
    )
}

fn minimum_response_bytes(encoding: WireEncoding) -> usize {
    if encoding == WireEncoding::Ttlv {
        RESPONSE_HEADER_LEN
    } else {
        1
    }
}

async fn read_response<R>(
    reader: &mut R,
    wire_encoding: WireEncoding,
    max_response_bytes: usize,
    control: &ExchangeControl,
    #[cfg(test)] allocation_observer: Option<ResponseAllocationObserver>,
) -> Result<TransportResponse, TransportError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if wire_encoding != WireEncoding::Ttlv {
        return read_text_response(reader, wire_encoding, max_response_bytes, control).await;
    }

    read_ttlv_frame(
        reader,
        RESPONSE_STRUCTURE_TAG,
        max_response_bytes,
        control,
        #[cfg(test)]
        allocation_observer,
    )
    .await
}

async fn read_ttlv_frame<R>(
    reader: &mut R,
    expected_tag: [u8; 3],
    max_response_bytes: usize,
    control: &ExchangeControl,
    #[cfg(test)] allocation_observer: Option<ResponseAllocationObserver>,
) -> Result<TransportResponse, TransportError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut header = Zeroizing::new([0_u8; RESPONSE_HEADER_LEN]);
    tokio::io::AsyncReadExt::read_exact(reader, &mut header[..1])
        .await
        .map_err(|error| io_error(error, control.delivery_state()))?;
    if is_text_document_prefix(header[0]) {
        return Err(encoding_mismatch_error(control));
    }
    tokio::io::AsyncReadExt::read_exact(reader, &mut header[1..])
        .await
        .map_err(|error| io_error(error, control.delivery_state()))?;

    let response_value_len = ttlv_value_length(&header[..], expected_tag).ok_or_else(|| {
        safe_error(
            control.delivery_state(),
            TransportCauseCategory::Other,
            io::Error::new(io::ErrorKind::InvalidData, "invalid TTLV response header"),
        )
    })?;
    let response_len = RESPONSE_HEADER_LEN
        .checked_add(response_value_len)
        .filter(|length| *length <= max_response_bytes)
        .ok_or_else(|| {
            safe_error(
                control.delivery_state(),
                TransportCauseCategory::Other,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response exceeds configured limit",
                ),
            )
        })?;

    #[cfg(test)]
    let allocation = if let Some(observer) = allocation_observer {
        ResponseBuffer::with_header_and_allocation_observer_for_test(
            response_len,
            &header[..],
            &observer,
        )
    } else {
        ResponseBuffer::with_header(response_len, &header[..])
    };
    #[cfg(not(test))]
    let allocation = ResponseBuffer::with_header(response_len, &header[..]);
    let mut response = allocation.map_err(|error| {
        safe_error(
            control.delivery_state(),
            TransportCauseCategory::Other,
            error,
        )
    })?;
    if response_len > RESPONSE_HEADER_LEN {
        tokio::io::AsyncReadExt::read_exact(reader, &mut response.bytes[RESPONSE_HEADER_LEN..])
            .await
            .map_err(|error| io_error(error, control.delivery_state()))?;
    }
    Ok(response.into_transport_response())
}

async fn read_text_response<R>(
    reader: &mut R,
    wire_encoding: WireEncoding,
    max_response_bytes: usize,
    control: &ExchangeControl,
) -> Result<TransportResponse, TransportError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut framer = wire_framing::TextDocumentFramer::new(wire_encoding).map_err(|error| {
        safe_error(
            control.delivery_state(),
            TransportCauseCategory::Other,
            error,
        )
    })?;
    let mut response = ResponseBuffer::with_empty();
    let mut chunk = Zeroizing::new([0_u8; 4096]);
    loop {
        let bytes_read = tokio::io::AsyncReadExt::read(reader, &mut chunk[..])
            .await
            .map_err(|error| io_error(error, control.delivery_state()))?;
        if bytes_read == 0 {
            return Err(safe_error(
                control.delivery_state(),
                TransportCauseCategory::Other,
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "response document ended before its root was complete",
                ),
            ));
        }

        for byte in chunk.iter().copied().take(bytes_read) {
            response
                .append_text_byte(byte, max_response_bytes)
                .map_err(|error| {
                    safe_error(
                        control.delivery_state(),
                        TransportCauseCategory::Other,
                        error,
                    )
                })?;
            framer.feed(byte).map_err(|error| {
                let cause = if error.kind() == io::ErrorKind::Unsupported {
                    TransportCauseCategory::EncodingMismatch
                } else {
                    TransportCauseCategory::Other
                };
                safe_error(control.delivery_state(), cause, error)
            })?;
            if framer.is_complete() {
                // The first complete document is this exchange's response. Closing this
                // one-exchange connection discards any surplus, matching TTLV framing.
                return Ok(response.into_transport_response());
            }
        }
    }
}

fn is_text_document_prefix(byte: u8) -> bool {
    matches!(byte, b'{' | b'<' | b' ' | b'\t' | b'\r' | b'\n' | 0xef)
}

fn encoding_mismatch_error(control: &ExchangeControl) -> TransportError {
    safe_error(
        control.delivery_state(),
        TransportCauseCategory::EncodingMismatch,
        io::Error::other("response encoding did not match selected encoding"),
    )
}

#[allow(clippy::too_many_arguments)] // The cfg(test) candidate observer is per adapter.
async fn connect_and_handshake(
    host: &str,
    port: u16,
    resolver: Resolver,
    client_config: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
    deadline: Option<Instant>,
    control: ExchangeControl,
    #[cfg(test)] candidate_event_observer: Option<CandidateEventObserver>,
) -> Result<TlsStream<TcpStream>, TransportError> {
    let mut canceled = control.subscribe_cancel();
    let addresses = resolver
        .lookup_candidates_until(host, port, deadline, canceled.clone())
        .await
        .map_err(|failure| resolve_error(failure, control.delivery_state()))?;

    let connector = TlsConnector::from(client_config);
    let mut last_connect_error = None;
    let mut handshake_failed = false;
    for address in addresses.iter().copied() {
        let stream = tokio::select! {
            biased;
            () = wait_for_cancel(&mut canceled) => {
                return Err(canceled_error(control.delivery_state()));
            }
            () = wait_until(deadline) => {
                return Err(timeout_error(control.delivery_state()));
            }
            result = TcpStream::connect(address) => match result {
                Ok(stream) => stream,
                Err(error) => {
                    last_connect_error = Some(error);
                    continue;
                }
            },
        };

        let result = tokio::select! {
            biased;
            () = wait_for_cancel(&mut canceled) => {
                return Err(canceled_error(control.delivery_state()));
            }
            () = wait_until(deadline) => {
                return Err(timeout_error(control.delivery_state()));
            }
            result = connector.connect(server_name.clone(), stream) => result,
        };
        if let Ok(tls_stream) = result {
            #[cfg(test)]
            if let Some(observer) = &candidate_event_observer {
                observer.record_handshake_result(address, true);
            }
            return Ok(tls_stream);
        }

        handshake_failed = true;
        #[cfg(test)]
        if let Some(observer) = &candidate_event_observer {
            observer.record_handshake_result(address, false);
        }
    }

    if handshake_failed {
        Err(safe_error(
            control.delivery_state(),
            TransportCauseCategory::Tls,
            io::Error::other("TLS handshake failed"),
        ))
    } else {
        Err(io_error(
            last_connect_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no endpoint address")
            }),
            control.delivery_state(),
        ))
    }
}

#[cfg(test)]
#[allow(dead_code)] // Used by the source-including transport contract tests.
fn response_value_length(header: &[u8]) -> Option<usize> {
    ttlv_value_length(header, RESPONSE_STRUCTURE_TAG)
}

fn ttlv_value_length(header: &[u8], expected_tag: [u8; 3]) -> Option<usize> {
    if header.len() != RESPONSE_HEADER_LEN
        || header[..3] != expected_tag
        || header[3] != TTLV_STRUCTURE_TYPE
    {
        return None;
    }
    let value_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if !value_len.is_multiple_of(8) {
        return None;
    }
    Some(value_len)
}

struct ResponseBuffer {
    bytes: Vec<u8>,
    #[cfg(test)]
    drop_observer: Option<ResponseBufferDropObserver>,
}

impl ResponseBuffer {
    fn with_empty() -> Self {
        Self {
            bytes: Vec::new(),
            #[cfg(test)]
            drop_observer: None,
        }
    }

    #[cfg(test)]
    fn with_empty_and_observer_for_test(observer: ResponseBufferDropObserver) -> Self {
        Self {
            bytes: Vec::new(),
            drop_observer: Some(observer),
        }
    }

    fn append_text_byte(&mut self, byte: u8, limit: usize) -> io::Result<()> {
        let new_len = self
            .bytes
            .len()
            .checked_add(1)
            .filter(|length| *length <= limit)
            .ok_or_else(|| io::Error::other("response document exceeds configured limit"))?;
        if new_len > self.bytes.capacity() {
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(new_len)
                .min(limit);
            let mut replacement = Vec::new();
            replacement
                .try_reserve_exact(capacity)
                .map_err(|_| io::Error::other("response document allocation failed"))?;
            replacement.extend_from_slice(&self.bytes);
            self.bytes.as_mut_slice().zeroize();
            #[cfg(test)]
            if let Some(observer) = &self.drop_observer {
                observer.record_replaced_allocation(self.bytes.as_slice());
            }
            self.bytes = replacement;
        }
        self.bytes.push(byte);
        Ok(())
    }

    fn with_header(length: usize, header: &[u8]) -> io::Result<Self> {
        let header = header
            .get(..RESPONSE_HEADER_LEN)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid TTLV header"))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| io::Error::other("response allocation failed"))?;
        bytes.resize(length, 0);
        bytes[..RESPONSE_HEADER_LEN].copy_from_slice(header);
        Ok(Self {
            bytes,
            #[cfg(test)]
            drop_observer: None,
        })
    }

    #[cfg(test)]
    fn with_header_and_allocation_observer_for_test(
        _length: usize,
        _header: &[u8],
        observer: &ResponseAllocationObserver,
    ) -> io::Result<Self> {
        // Count the constructor attempt and stop before a regression can reserve an untrusted size.
        observer.record_allocation_attempt();
        Err(io::Error::other(
            "response allocation intercepted by test observer",
        ))
    }

    #[cfg(test)]
    fn with_header_and_observer_for_test(
        length: usize,
        header: &[u8],
        observer: ResponseBufferDropObserver,
    ) -> io::Result<Self> {
        let mut response = Self::with_header(length, header)?;
        response.drop_observer = Some(observer);
        Ok(response)
    }

    fn into_transport_response(mut self) -> TransportResponse {
        TransportResponse::new(std::mem::take(&mut self.bytes))
    }
}

#[cfg(test)]
#[allow(dead_code)] // The implementation source-including raw TLS target consumes these events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CandidateEvent {
    HandshakeFailed(SocketAddr),
    HandshakeSucceeded(SocketAddr),
    RequestDispatch(SocketAddr),
}

#[cfg(test)]
#[allow(dead_code)] // The implementation source-including raw TLS target consumes these events.
#[derive(Default)]
struct CandidateEventState {
    events: Vec<CandidateEvent>,
    selected_candidate: Option<SocketAddr>,
}

#[cfg(test)]
#[allow(dead_code)] // The implementation source-including raw TLS target consumes these events.
#[derive(Clone, Default)]
pub(crate) struct CandidateEventObserver {
    state: Arc<Mutex<CandidateEventState>>,
}

#[cfg(test)]
#[allow(dead_code)] // The implementation source-including raw TLS target consumes these events.
impl CandidateEventObserver {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn events(&self) -> Vec<CandidateEvent> {
        self.lock_state().events.clone()
    }

    pub(crate) fn record_handshake_result(&self, address: SocketAddr, succeeded: bool) {
        let mut state = self.lock_state();
        state.selected_candidate = succeeded.then_some(address);
        state.events.push(if succeeded {
            CandidateEvent::HandshakeSucceeded(address)
        } else {
            CandidateEvent::HandshakeFailed(address)
        });
    }

    pub(crate) fn record_request_dispatch_for_selected_candidate(&self) {
        let mut state = self.lock_state();
        if let Some(address) = state.selected_candidate {
            state.events.push(CandidateEvent::RequestDispatch(address));
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, CandidateEventState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
#[derive(Clone, Default)]
/// Counts response-buffer allocation attempts for one test adapter.
pub(crate) struct ResponseAllocationObserver {
    allocation_count: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
#[allow(dead_code)] // Constructed only by the source-including raw TLS integration target.
impl ResponseAllocationObserver {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record_allocation_attempt(&self) {
        self.allocation_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn allocation_count(&self) -> usize {
        self.allocation_count
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for ResponseBuffer {
    fn drop(&mut self) {
        #[cfg(test)]
        let contained_nonzero_bytes = self
            .bytes
            .get(RESPONSE_HEADER_LEN..)
            .is_some_and(|body| body.iter().any(|byte| *byte != 0));
        self.bytes.as_mut_slice().zeroize();
        #[cfg(test)]
        if let Some(observer) = &self.drop_observer {
            observer.record(self.bytes.as_slice(), contained_nonzero_bytes);
        }
    }
}

#[cfg(test)]
#[derive(Clone)]
struct ResponseBufferDropObserver {
    expected_len: usize,
    initialized_len: Arc<std::sync::atomic::AtomicUsize>,
    contained_nonzero_bytes: Arc<std::sync::atomic::AtomicBool>,
    initialized_range_was_zero: Arc<std::sync::atomic::AtomicBool>,
    replaced_allocations_were_zero: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(test)]
impl ResponseBufferDropObserver {
    fn new(expected_len: usize) -> Self {
        Self {
            expected_len,
            initialized_len: Arc::default(),
            contained_nonzero_bytes: Arc::default(),
            initialized_range_was_zero: Arc::default(),
            replaced_allocations_were_zero: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    fn record(&self, initialized_bytes: &[u8], contained_nonzero_bytes: bool) {
        self.initialized_len
            .store(initialized_bytes.len(), std::sync::atomic::Ordering::SeqCst);
        self.contained_nonzero_bytes
            .store(contained_nonzero_bytes, std::sync::atomic::Ordering::SeqCst);
        let all_zero = initialized_bytes.len() == self.expected_len
            && initialized_bytes.iter().all(|byte| *byte == 0);
        self.initialized_range_was_zero
            .store(all_zero, std::sync::atomic::Ordering::SeqCst);
    }

    fn initialized_len(&self) -> usize {
        self.initialized_len
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn contained_nonzero_bytes(&self) -> bool {
        self.contained_nonzero_bytes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn initialized_range_was_zero(&self) -> bool {
        self.initialized_range_was_zero
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn record_replaced_allocation(&self, allocation: &[u8]) {
        self.replaced_allocations_were_zero.store(
            allocation.iter().all(|byte| *byte == 0),
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    fn replaced_allocations_were_zero(&self) -> bool {
        self.replaced_allocations_were_zero
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
#[test]
fn response_buffer_zeroizes_partially_read_body_before_release() {
    const HEADER: [u8; RESPONSE_HEADER_LEN] = [0x42, 0x00, 0x7B, 0x01, 0, 0, 0, 8];
    const INITIALIZED_BODY: [u8; 4] = [0xA5, 0x5A, 0xC3, 0x3C];
    const RESPONSE_LEN: usize = RESPONSE_HEADER_LEN + 8;

    let observer = ResponseBufferDropObserver::new(RESPONSE_LEN);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the test runtime is created");
    runtime.block_on(async {
        let (mut source, mut reader) = tokio::io::duplex(INITIALIZED_BODY.len());
        tokio::io::AsyncWriteExt::write_all(&mut source, &INITIALIZED_BODY)
            .await
            .expect("the reader receives a partial response value");
        tokio::io::AsyncWriteExt::shutdown(&mut source)
            .await
            .expect("the partial response source closes");
        let mut response = ResponseBuffer::with_header_and_observer_for_test(
            RESPONSE_LEN,
            &HEADER,
            observer.clone(),
        )
        .expect("a bounded response buffer is reserved");
        let read_result = tokio::io::AsyncReadExt::read_exact(
            &mut reader,
            &mut response.bytes[RESPONSE_HEADER_LEN..],
        )
        .await;
        assert!(
            read_result.is_err(),
            "a truncated response value is rejected"
        );
        drop(response);
    });

    assert_eq!(observer.initialized_len(), RESPONSE_LEN);
    assert!(observer.contained_nonzero_bytes());
    assert!(observer.initialized_range_was_zero());
}

fn timeout_duration(limit: TimeoutLimit) -> Option<Duration> {
    match limit {
        TimeoutLimit::Bounded(duration) => Some(duration),
        TimeoutLimit::Unbounded => None,
    }
}

fn deadline_for(limit: TimeoutLimit, start: Instant) -> io::Result<Option<Instant>> {
    match limit {
        TimeoutLimit::Bounded(duration) => start
            .checked_add(duration)
            .map(Some)
            .ok_or_else(|| io::Error::other("transport deadline exceeds clock range")),
        TimeoutLimit::Unbounded => Ok(None),
    }
}

fn validated_total_deadline(
    policy: TimeoutPolicy,
    exchange_started: Instant,
) -> io::Result<Option<Instant>> {
    let total_deadline = deadline_for(policy.total(), exchange_started)?;
    let _ = deadline_for(policy.connect(), exchange_started)?;
    let _ = deadline_for(policy.read(), exchange_started)?;
    let _ = deadline_for(policy.write(), exchange_started)?;
    Ok(total_deadline)
}

fn earlier_deadline(first: Option<Instant>, second: Option<Instant>) -> Option<Instant> {
    match (first, second) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    }
}

async fn wait_until(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline.into()).await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn wait_for_cancel(canceled: &mut watch::Receiver<bool>) {
    while !*canceled.borrow() {
        if canceled.changed().await.is_err() {
            return;
        }
    }
}

fn resolve_error(failure: ResolveFailure, state: RequestDeliveryState) -> TransportError {
    let (cause, message) = match failure {
        ResolveFailure::Deadline => (TransportCauseCategory::Timeout, "name resolution timed out"),
        ResolveFailure::Cancelled => (TransportCauseCategory::Timeout, "name resolution canceled"),
        ResolveFailure::Capacity => (
            TransportCauseCategory::Other,
            "resolver capacity unavailable",
        ),
        ResolveFailure::Lookup => (TransportCauseCategory::Io, "name resolution failed"),
    };
    safe_error(state, cause, io::Error::other(message))
}

fn worker_error(error: WorkerError) -> TransportError {
    let delivery_state = error.delivery_state();
    match error.into_operation_source() {
        Some(source) => safe_error(delivery_state, source.cause_category(), source),
        None => safe_error(
            delivery_state,
            match error {
                WorkerError::Deadline(_) => TransportCauseCategory::Timeout,
                WorkerError::Closed(_)
                | WorkerError::Stopped(_)
                | WorkerError::Operation { .. } => TransportCauseCategory::Other,
            },
            io::Error::other("transport worker exchange failed"),
        ),
    }
}

fn io_error(error: io::Error, state: RequestDeliveryState) -> TransportError {
    let cause = if crate::timeout::is_tls_failure(&error) {
        TransportCauseCategory::Tls
    } else {
        match error.kind() {
            io::ErrorKind::TimedOut => TransportCauseCategory::Timeout,
            io::ErrorKind::InvalidInput => TransportCauseCategory::Other,
            _ => TransportCauseCategory::Io,
        }
    };
    safe_error(state, cause, error)
}

fn timeout_error(state: RequestDeliveryState) -> TransportError {
    safe_error(
        state,
        TransportCauseCategory::Timeout,
        io::Error::new(io::ErrorKind::TimedOut, "transport deadline elapsed"),
    )
}

fn canceled_error(state: RequestDeliveryState) -> TransportError {
    safe_error(
        state,
        TransportCauseCategory::Timeout,
        io::Error::new(io::ErrorKind::Interrupted, "transport exchange canceled"),
    )
}

fn safe_error<E: std::error::Error + 'static>(
    delivery_state: RequestDeliveryState,
    cause: TransportCauseCategory,
    source: E,
) -> TransportError {
    TransportError::new(delivery_state, cause, source)
}
