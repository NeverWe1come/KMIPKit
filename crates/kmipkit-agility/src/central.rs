//! A small central server of policies (decision 0036, point 5): it reads
//! the policies from a folder of its own, answers the stores that read
//! them over KMIP (*Locate*, *Get Attributes*, *Get*), and pushes every
//! new version (*Put*) to the stores that hand it their turn (*Set
//! Endpoint Role*), keeping what each answered.

use std::collections::HashMap;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{Attribute, Digest, Name};
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::protocol::operations::{
    AttributeReference, DiscoverVersionsRequest, DiscoverVersionsResponse, GetAttributesRequest,
    GetAttributesResponse, GetRequest, GetResponse, LocateRequest, LocateResponse, Payload,
    ProtocolVersion, PutRequest, QueryRequest, QueryResponse, SetEndpointRoleRequest,
    SetEndpointRoleResponse,
};
use kmipkit::spec::{
    EndpointRole, HashingAlgorithm, ObjectType, Operation, PutFunction, QueryFunction,
    ResultReason, ResultStatus,
};
use kmipkit::transport::listener::{self, Connection, Listener, ListenerConfig};
use kmipkit::transport::{self, Responder, Transport};
use kmipkit::ttlv::{self, Limits};
use kmipkit::{Client, Error, Secret, Version};

use crate::LOG_TARGET;
use crate::policy::Policy;
use crate::signature::TrustedKey;
use crate::store::hex;
use crate::yaml::MAX_BYTES;

/// The *Opaque Data Type* of the policies the server gives: a value of the
/// extension range, which is all the specification leaves for it.
pub const POLICY_DATA_TYPE: u32 = 0x8000_0001;

/// How often [`CentralServer`] reads its folder, unless told otherwise
/// ([`CentralBuilder::every`]): every second.
pub const DEFAULT_EVERY: Duration = Duration::from_secs(1);

/// How often [`CentralServer`] asks each store that listens whether it is
/// still there, unless told otherwise ([`CentralBuilder::ping_every`]):
/// every 10 seconds, well within the 30 seconds a client waits by default.
pub const DEFAULT_PING: Duration = Duration::from_secs(10);

/// How many reports of connections that ended [`CentralServer::clients`]
/// keeps; the oldest go first.
pub const ENDED_KEPT: usize = 256;

/// The operations the server answers.
const OPERATIONS: [Operation; 6] = [
    Operation::DiscoverVersions,
    Operation::Query,
    Operation::Locate,
    Operation::GetAttributes,
    Operation::Get,
    Operation::SetEndpointRole,
];

/// A version of a policy, as the server gives it.
#[derive(Clone)]
struct Published {
    name: String,
    /// Its *Unique Identifier*: the name and the start of its SHA-256, so
    /// that each version is an object of its own.
    id: String,
    text: Arc<Vec<u8>>,
    digest: [u8; 32],
    /// When it was read, in seconds since 1970: its *Last Change Date*.
    changed: i64,
}

impl Published {
    fn attributes(&self) -> Vec<Attribute> {
        vec![
            Attribute::Name(Name::new(self.name.clone())),
            Attribute::ObjectType(ObjectType::OpaqueObject.into()),
            Attribute::Digest(Digest {
                hashing_algorithm: HashingAlgorithm::Sha256.into(),
                digest_value: Some(self.digest.to_vec()),
                key_format_type: None,
            }),
            Attribute::LastChangeDate(self.changed),
        ]
    }

    fn object(&self) -> ManagedObject {
        ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type: POLICY_DATA_TYPE,
            opaque_data_value: Secret::new(self.text.to_vec()),
        })
    }
}

/// What a store answered when it was sent a version of a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    /// It is in force there.
    Applied,
    /// The program does not follow that policy (*Item Not Found*).
    NotFollowed(String),
    /// The store refused it: invalid, not signed, older than the version in
    /// force, or below its floor. Why, in its words.
    Refused(String),
    /// It could not be sent, or the answer read: the connection ended.
    Failed(String),
}

/// The last version of a policy sent to a store, and its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Delivery {
    /// The policy's name.
    pub policy: String,
    /// The *Unique Identifier* of the version sent.
    pub object: String,
    /// What the store answered.
    pub answer: Answer,
}

/// What the server knows of a connection: who opened it, whether it is
/// still open, and what was sent on it and answered.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientReport {
    /// The connection's number, from 1, in the order they were accepted.
    pub number: u64,
    /// The subject of the client's certificate (`CN=payments, O=Example`).
    pub identity: String,
    /// Its address.
    pub address: Option<SocketAddr>,
    /// The connection is open.
    pub connected: bool,
    /// The client handed the server its turn: new versions are pushed.
    pub listening: bool,
    /// The last version of each policy sent, and the answer.
    pub deliveries: Vec<Delivery>,
}

/// What a connection that listens is told to do.
enum Order {
    /// Send the version in force of this policy.
    Push(String),
}

struct Entry {
    report: ClientReport,
    orders: Option<Sender<Order>>,
}

struct State {
    folder: PathBuf,
    trusted: Vec<TrustedKey>,
    ping: Duration,
    policies: Mutex<HashMap<String, Published>>,
    /// The SHA-256 of the last invalid text of each file, logged once.
    rejected: Mutex<HashMap<String, [u8; 32]>>,
    clients: Mutex<Vec<Entry>>,
    accepted: AtomicU64,
    stopped: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Whether `name` can be the name of a policy file: letters, digits, `-`,
/// `_` and `.`, not first. The rule of [`Source::folder`](crate::Source::folder).
fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl State {
    /// Reads the folder, and publishes what changed and is valid. Returns
    /// the names of the policies with a new version.
    fn read_folder(&self) -> Vec<String> {
        let entries = match std::fs::read_dir(&self.folder) {
            Ok(entries) => entries,
            Err(error) => {
                log::warn!(target: LOG_TARGET, "{}: {error}; the policies published stay", self.folder.display());
                return Vec::new();
            }
        };
        let mut seen = Vec::new();
        let mut changed = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path
                .extension()
                .filter(|extension| *extension == "yaml")
                .and_then(|_| path.file_stem())
                .and_then(|stem| stem.to_str())
                .filter(|stem| plain(stem))
                .map(str::to_string)
            else {
                continue;
            };
            seen.push(name.clone());
            if let Some(published) = self.read_policy(&name, &path) {
                changed.push(published.name.clone());
                lock(&self.policies).insert(name, published);
            }
        }
        let mut policies = lock(&self.policies);
        policies.retain(|name, _| {
            let kept = seen.contains(name);
            if !kept {
                log::info!(target: LOG_TARGET, "policy {name:?}: its file is gone; no longer given, and the stores keep the version they have");
            }
            kept
        });
        changed
    }

    /// The policy `name` in the file `path`, if it is a valid new version.
    fn read_policy(&self, name: &str, path: &Path) -> Option<Published> {
        let mut bytes = Vec::new();
        let read = std::fs::File::open(path)
            .and_then(|file| file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes));
        if let Err(error) = read {
            log::warn!(target: LOG_TARGET, "{}: {error}", path.display());
            return None;
        }
        let digest = openssl::sha::sha256(&bytes);
        if lock(&self.policies)
            .get(name)
            .is_some_and(|published| published.digest == digest)
            || lock(&self.rejected).get(name) == Some(&digest)
        {
            return None;
        }
        let checked = if bytes.len() > MAX_BYTES {
            Err(format!("over {MAX_BYTES} bytes"))
        } else {
            std::str::from_utf8(&bytes)
                .map_err(|_| "not UTF-8 text".to_string())
                .and_then(|text| self.check(name, text))
        };
        if let Err(why) = checked {
            let kept = if lock(&self.policies).contains_key(name) {
                "; the version published stays"
            } else {
                ""
            };
            log::warn!(target: LOG_TARGET, "policy {name:?}: {}: {why}; not published{kept}", path.display());
            lock(&self.rejected).insert(name.to_string(), digest);
            return None;
        }
        lock(&self.rejected).remove(name);
        let published = Published {
            name: name.to_string(),
            id: format!("{name}-{}", &hex(&digest)[..16]),
            text: Arc::new(bytes),
            digest,
            changed: now(),
        };
        log::info!(target: LOG_TARGET, "policy {name:?}: version {} published", published.id);
        Some(published)
    }

    /// Whether `text` is a valid policy named `name`, signed if the server
    /// asks for signatures.
    fn check(&self, name: &str, text: &str) -> Result<(), String> {
        let policy = if self.trusted.is_empty() {
            Policy::from_yaml(text)
        } else {
            Policy::from_signed_yaml(text, &self.trusted)
        }
        .map_err(|error| error.to_string())?;
        if policy.name() != name {
            return Err(format!("the policy is named {:?} inside", policy.name()));
        }
        Ok(())
    }

    /// Tells every connection that listens to send the new version of
    /// `names`.
    fn push(&self, names: &[String]) {
        for entry in lock(&self.clients).iter() {
            if let Some(orders) = &entry.orders {
                for name in names {
                    let _ = orders.send(Order::Push(name.clone()));
                }
            }
        }
    }

    fn update(&self, number: u64, change: impl FnOnce(&mut Entry)) {
        if let Some(entry) = lock(&self.clients)
            .iter_mut()
            .find(|entry| entry.report.number == number)
        {
            change(entry);
        }
    }

    /// The connection `number` ended: its report is kept, and the oldest
    /// reports of ended connections beyond [`ENDED_KEPT`] go.
    fn ended(&self, number: u64) {
        let mut clients = lock(&self.clients);
        if let Some(entry) = clients
            .iter_mut()
            .find(|entry| entry.report.number == number)
        {
            entry.report.connected = false;
            entry.report.listening = false;
            entry.orders = None;
        }
        let ended = clients
            .iter()
            .filter(|entry| !entry.report.connected)
            .count();
        let mut extra = ended.saturating_sub(ENDED_KEPT);
        clients.retain(|entry| {
            let drop = extra > 0 && !entry.report.connected;
            if drop {
                extra -= 1;
            }
            !drop
        });
    }
}

/// How a [`CentralServer`] is made: [`CentralServer::builder`].
#[must_use]
pub struct CentralBuilder {
    folder: PathBuf,
    listener: ListenerConfig,
    address: String,
    every: Duration,
    ping: Duration,
    trusted: Vec<TrustedKey>,
}

impl std::fmt::Debug for CentralBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CentralBuilder")
            .field("folder", &self.folder)
            .field("address", &self.address)
            .field("every", &self.every)
            .field("ping", &self.ping)
            .field("signed", &!self.trusted.is_empty())
            .finish_non_exhaustive()
    }
}

impl CentralBuilder {
    /// The address to listen on: `0.0.0.0:5696`, KMIP's port on every
    /// interface, by default.
    pub fn address(mut self, address: impl Into<String>) -> CentralBuilder {
        self.address = address.into();
        self
    }

    /// How often the folder is read ([`DEFAULT_EVERY`] by default; at
    /// least [`SHORTEST_INTERVAL`](crate::SHORTEST_INTERVAL)).
    pub fn every(mut self, interval: Duration) -> CentralBuilder {
        self.every = interval.max(crate::SHORTEST_INTERVAL);
        self
    }

    /// How often each store that listens is asked whether it is still
    /// there (*Query*), when nothing else was sent to it ([`DEFAULT_PING`]
    /// by default). Keep it well under the time the stores' clients wait
    /// for a request (their timeout, 30 seconds by default): a store that
    /// hears nothing for longer opens its connection again.
    pub fn ping_every(mut self, interval: Duration) -> CentralBuilder {
        self.ping = interval.max(crate::SHORTEST_INTERVAL);
        self
    }

    /// Publishes only policies signed with the private key of `key`, or of
    /// another key given here; a file that is not is logged and left out.
    /// The stores check signatures themselves ([`StoreBuilder::signed_by`](crate::StoreBuilder::signed_by)):
    /// this only spares them versions they would refuse.
    pub fn signed_by(mut self, key: TrustedKey) -> CentralBuilder {
        self.trusted.push(key);
        self
    }

    /// Reads the folder, listens, and starts serving, on threads of its
    /// own. Fails if the address cannot be listened on or the listener's
    /// certificates cannot be read.
    pub fn start(self) -> Result<CentralServer, transport::Error> {
        let state = Arc::new(State {
            folder: self.folder,
            trusted: self.trusted,
            ping: self.ping,
            policies: Mutex::new(HashMap::new()),
            rejected: Mutex::new(HashMap::new()),
            clients: Mutex::new(Vec::new()),
            accepted: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
        });
        state.read_folder();
        let address = self
            .address
            .to_socket_addrs()
            .map_err(transport::Error::from)?
            .collect::<Vec<_>>();
        let listener = Arc::new(Listener::bind(&address[..], &self.listener)?);
        let local = listener.local_addr()?;
        let accepting = {
            let (state, listener) = (Arc::clone(&state), Arc::clone(&listener));
            std::thread::Builder::new()
                .name("kmipkit-agility-central-accept".into())
                .spawn(move || accept(&state, &listener))
                .expect("a thread for the central server")
        };
        let (stop, stopped) = mpsc::channel::<()>();
        let watching = {
            let state = Arc::clone(&state);
            let every = self.every;
            std::thread::Builder::new()
                .name("kmipkit-agility-central-folder".into())
                .spawn(move || {
                    while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(every) {
                        let changed = state.read_folder();
                        state.push(&changed);
                    }
                })
                .expect("a thread for the central server")
        };
        log::info!(target: LOG_TARGET, "central server of policies listening on {local}, policies from {}", state.folder.display());
        Ok(CentralServer {
            state,
            listener,
            local,
            stop: Some(stop),
            threads: vec![accepting, watching],
        })
    }
}

/// A small central server of policies (decision 0036, point 5).
///
/// It reads the policies from a folder of its own, `<name>.yaml` as in
/// [`Source::folder`](crate::Source::folder), and checks each new version
/// before publishing it; it accepts no policy over the network. A store
/// reads them with [`Source::central`](crate::Source::central) (or
/// [`Source::kmip`](crate::Source::kmip), without the pushes): each policy
/// is an *Opaque Object* named as the policy, each version an object of its
/// own. A store of a [`Source::central`](crate::Source::central) hands the server its turn, and the
/// server sends it every version in force and then each new one (*Put*),
/// and keeps what it answered ([`CentralServer::clients`]).
///
/// Mutual TLS: the server presents the certificate of its
/// [`ListenerConfig`] and accepts only clients whose certificate is signed
/// by one of the authorities given to it. Whoever controls the folder
/// controls the cryptography of every program that listens: sign the
/// policies ([`StoreBuilder::signed_by`](crate::StoreBuilder::signed_by))
/// and give the programs a floor.
///
/// Dropping it (or [`stop`](CentralServer::stop)) stops it.
pub struct CentralServer {
    state: Arc<State>,
    listener: Arc<Listener>,
    local: SocketAddr,
    stop: Option<Sender<()>>,
    threads: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for CentralServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CentralServer")
            .field("address", &self.local)
            .field("folder", &self.state.folder)
            .finish_non_exhaustive()
    }
}

impl CentralServer {
    /// A server of the policies in `folder`, listening as `listener` says
    /// (its certificate, and the authorities of the clients' certificates).
    pub fn builder(folder: impl Into<PathBuf>, listener: ListenerConfig) -> CentralBuilder {
        CentralBuilder {
            folder: folder.into(),
            listener,
            address: "0.0.0.0:5696".into(),
            every: DEFAULT_EVERY,
            ping: DEFAULT_PING,
            trusted: Vec::new(),
        }
    }

    /// The address it listens on: with port 0 asked for, the port given.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The names of the policies it gives, and the *Unique Identifier* of
    /// the version of each.
    pub fn policies(&self) -> Vec<(String, String)> {
        let mut policies: Vec<(String, String)> = lock(&self.state.policies)
            .values()
            .map(|published| (published.name.clone(), published.id.clone()))
            .collect();
        policies.sort();
        policies
    }

    /// Reads the folder now, as it is read every [`every`](CentralBuilder::every),
    /// and pushes what changed. Returns the names of the policies with a
    /// new version.
    pub fn refresh(&self) -> Vec<String> {
        let changed = self.state.read_folder();
        self.state.push(&changed);
        changed
    }

    /// What it knows of each connection: those open, and the last
    /// [`ENDED_KEPT`] that ended.
    pub fn clients(&self) -> Vec<ClientReport> {
        lock(&self.state.clients)
            .iter()
            .map(|entry| entry.report.clone())
            .collect()
    }

    /// Stops listening and reading the folder, and closes the connections
    /// that listen. A connection in the middle of a request ends after it.
    pub fn stop(&mut self) {
        self.state.stopped.store(true, Ordering::SeqCst);
        self.listener.close();
        drop(self.stop.take());
        for entry in lock(&self.state.clients).iter_mut() {
            entry.orders = None;
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for CentralServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept(state: &Arc<State>, listener: &Listener) {
    loop {
        let connection = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if listener::is_accept_timeout(&error) => continue,
            Err(transport::Error::ListenerClosed) => break,
            Err(error) => {
                log::warn!(target: LOG_TARGET, "a connection was not accepted: {error}");
                continue;
            }
        };
        let number = state.accepted.fetch_add(1, Ordering::SeqCst) + 1;
        let report = ClientReport {
            number,
            identity: identity(connection.peer_certificate()),
            address: connection.peer_addr().ok(),
            connected: true,
            listening: false,
            deliveries: Vec::new(),
        };
        log::info!(target: LOG_TARGET, "connection {number} from {} ({})", report.identity, report.address.map_or("?".into(), |address| address.to_string()));
        lock(&state.clients).push(Entry {
            report,
            orders: None,
        });
        let state = Arc::clone(state);
        let spawned = std::thread::Builder::new()
            .name(format!("kmipkit-agility-central-{number}"))
            .spawn(move || {
                if std::panic::catch_unwind(AssertUnwindSafe(|| serve(&state, number, connection)))
                    .is_err()
                {
                    log::error!(target: LOG_TARGET, "connection {number}: serving it panicked; it is closed");
                }
                state.ended(number);
            });
        if let Err(error) = spawned {
            log::error!(target: LOG_TARGET, "connection {number}: no thread for it: {error}");
        }
    }
}

/// The subject of the certificate in DER, `CN=..., O=...`.
fn identity(certificate: Option<Vec<u8>>) -> String {
    certificate
        .and_then(|der| openssl::x509::X509::from_der(&der).ok())
        .map(|certificate| {
            certificate
                .subject_name()
                .entries()
                .map(|entry| {
                    let key = entry.object().nid().short_name().unwrap_or("?");
                    let value = entry.data().to_string().unwrap_or_default();
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_else(|| "(no certificate)".into())
}

/// Answers the requests of a connection until it closes or the client
/// hands its turn over; then pushes to it until it is lost.
fn serve(state: &Arc<State>, number: u64, mut connection: Connection) {
    let limits = connection.limits();
    let version = loop {
        let request = match connection.receive() {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(error) => {
                log::debug!(target: LOG_TARGET, "connection {number}: {error}");
                return;
            }
        };
        let (reply, handed) = respond(state, &request, &limits);
        if let Err(error) = connection.reply(&reply) {
            log::debug!(target: LOG_TARGET, "connection {number}: {error}");
            return;
        }
        if let Some(version) = handed {
            break version;
        }
    };
    if state.stopped.load(Ordering::SeqCst) {
        return;
    }
    let (orders, received) = mpsc::channel();
    state.update(number, |entry| {
        entry.report.listening = true;
        entry.orders = Some(orders);
    });
    log::info!(target: LOG_TARGET, "connection {number}: the client listens; policies are pushed to it");
    push(
        state,
        number,
        Client::over(Reversed(connection), version),
        &received,
    );
}

/// The connection of a client that handed its turn over: the server sends
/// the requests now.
struct Reversed(Connection);

impl Transport for Reversed {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.0.reply(request)?;
        self.0.receive()?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the client closed the connection",
            )
            .into()
        })
    }
}

/// Sends every version in force, then each new one, and asks whether the
/// client is there when there is nothing to send, until the connection is
/// lost or the server stops.
fn push(state: &State, number: u64, mut client: Client, orders: &Receiver<Order>) {
    let mut sent: HashMap<String, String> = HashMap::new();
    let mut names: Vec<String> = lock(&state.policies).keys().cloned().collect();
    names.sort();
    for name in names {
        if !send(state, number, &mut client, &mut sent, &name) {
            return;
        }
    }
    loop {
        match orders.recv_timeout(state.ping) {
            Ok(Order::Push(name)) => {
                if !send(state, number, &mut client, &mut sent, &name) {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let query = QueryRequest {
                    query_functions: vec![QueryFunction::QueryOperations.into()],
                    ..Default::default()
                };
                if let Err(error) = client.send(&query) {
                    // A store that is gone refuses it: the connection ends.
                    log::info!(target: LOG_TARGET, "connection {number}: the client did not answer: {error}; closed");
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Sends the version in force of `name`, unless it was sent already, and
/// keeps the answer. Whether the connection is still usable.
fn send(
    state: &State,
    number: u64,
    client: &mut Client,
    sent: &mut HashMap<String, String>,
    name: &str,
) -> bool {
    let Some(published) = lock(&state.policies).get(name).cloned() else {
        return true;
    };
    let replaced = sent.get(name).cloned();
    if replaced.as_deref() == Some(published.id.as_str()) {
        return true;
    }
    let put = PutRequest {
        unique_identifier: published.id.clone().into(),
        put_function: if replaced.is_some() {
            PutFunction::Replace
        } else {
            PutFunction::New
        }
        .into(),
        replaced_unique_identifier: replaced.map(Into::into),
        object: published.object(),
        attributes: Some(published.attributes()),
    };
    let (answer, usable) = match client.send(&put) {
        Ok(_) => (Answer::Applied, true),
        Err(Error::Server {
            reason, message, ..
        }) => {
            let why = message.unwrap_or_default();
            match reason.and_then(|reason| reason.known()) {
                Some(ResultReason::ItemNotFound) => (Answer::NotFollowed(why), true),
                _ => (Answer::Refused(why), true),
            }
        }
        Err(error) => (Answer::Failed(error.to_string()), false),
    };
    match &answer {
        Answer::Applied => {
            log::info!(target: LOG_TARGET, "connection {number}: policy {name:?} version {}: in force", published.id)
        }
        Answer::NotFollowed(_) => {
            log::debug!(target: LOG_TARGET, "connection {number}: policy {name:?}: not followed there")
        }
        Answer::Refused(why) | Answer::Failed(why) => {
            log::warn!(target: LOG_TARGET, "connection {number}: policy {name:?} version {}: {why}", published.id)
        }
    }
    sent.insert(name.to_string(), published.id.clone());
    let delivery = Delivery {
        policy: name.to_string(),
        object: published.id,
        answer,
    };
    state.update(number, |entry| {
        let deliveries = &mut entry.report.deliveries;
        deliveries.retain(|delivery| delivery.policy != name);
        deliveries.push(delivery);
    });
    usable
}

/// The response to a request message, and the version of the message if
/// the client handed its turn over in it.
fn respond(state: &State, request: &[u8], limits: &Limits) -> (Vec<u8>, Option<Version>) {
    let message = ttlv::decode_with(request, limits)
        .map_err(|error| error.to_string())
        .and_then(|tree| RequestMessage::decode(&tree).map_err(|error| error.to_string()));
    let mut handed = None;
    let response = match message {
        Ok(message) => {
            let version = message.header.version;
            let items = message
                .batch_items
                .iter()
                .map(|item| {
                    let mut response = match answer(state, item, version, &mut handed) {
                        Ok(payload) => ResponseBatchItem::success(item.operation, payload),
                        Err((reason, why)) => failure(Some(item.operation), reason, why),
                    };
                    response.unique_batch_item_id = item.unique_batch_item_id.clone();
                    response
                })
                .collect();
            ResponseMessage {
                header: ResponseHeader::new(version, now()),
                batch_items: items,
            }
        }
        Err(why) => ResponseMessage {
            header: ResponseHeader::new(Version::LATEST, now()),
            batch_items: vec![failure(None, ResultReason::InvalidMessage, why)],
        },
    };
    let version = response.header.version;
    let encoded = response
        .encode()
        .map_err(|error| error.to_string())
        .and_then(|tree| ttlv::encode(&tree).map_err(|error| error.to_string()));
    let reply = encoded.unwrap_or_else(|why| {
        let response = ResponseMessage {
            header: ResponseHeader::new(version, now()),
            batch_items: vec![failure(None, ResultReason::GeneralFailure, why)],
        };
        let tree = response
            .encode()
            .expect("a failure without an operation can always be written");
        ttlv::encode(&tree).expect("a failure without an operation can always be written")
    });
    (reply, handed)
}

fn failure(
    operation: Option<Enumerated<Operation>>,
    reason: ResultReason,
    why: String,
) -> ResponseBatchItem {
    ResponseBatchItem {
        operation,
        unique_batch_item_id: None,
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(reason.into()),
        result_message: Some(why),
        asynchronous_correlation_value: None,
        payload: None,
        message_extensions: Vec::new(),
    }
}

type Answered = Result<Vec<kmipkit::ttlv::Ttlv>, (ResultReason, String)>;

/// The payload of the response to one request.
fn answer(
    state: &State,
    item: &RequestBatchItem,
    version: Version,
    handed: &mut Option<Version>,
) -> Answered {
    let fields = item.payload.as_slice();
    let invalid =
        |error: kmipkit::protocol::Error| (ResultReason::InvalidMessage, error.to_string());
    let written =
        |error: kmipkit::protocol::Error| (ResultReason::GeneralFailure, error.to_string());
    match item.operation.known() {
        Some(Operation::DiscoverVersions) => {
            let asked = DiscoverVersionsRequest::decode(fields, version)
                .map_err(invalid)?
                .protocol_versions;
            let own = Version::ALL.into_iter().rev().map(ProtocolVersion::from);
            DiscoverVersionsResponse {
                protocol_versions: own
                    .filter(|version| asked.is_empty() || asked.contains(version))
                    .collect(),
                ..Default::default()
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::Query) => {
            QueryRequest::decode(fields, version).map_err(invalid)?;
            QueryResponse {
                operations: OPERATIONS.into_iter().map(Into::into).collect(),
                object_types: vec![ObjectType::OpaqueObject.into()],
                vendor_identification: Some("KMIPKit central server of policies".into()),
                ..Default::default()
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::Locate) => {
            let request = LocateRequest::decode(fields, version).map_err(invalid)?;
            let found = locate(state, &request);
            let located = i32::try_from(found.len()).unwrap_or(i32::MAX);
            let offset = request
                .offset_items
                .map_or(0, |offset| usize::try_from(offset).unwrap_or(0));
            let maximum = request
                .maximum_items
                .map_or(usize::MAX, |maximum| usize::try_from(maximum).unwrap_or(0));
            LocateResponse {
                located_items: Some(located),
                unique_identifiers: found
                    .into_iter()
                    .skip(offset)
                    .take(maximum)
                    .map(Into::into)
                    .collect(),
                ..Default::default()
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::GetAttributes) => {
            let request = GetAttributesRequest::decode(fields, version).map_err(invalid)?;
            let published = find(state, request.unique_identifier.as_ref())?;
            let attributes = published
                .attributes()
                .into_iter()
                .filter(|attribute| {
                    request.attribute_references.is_empty()
                        || request.attribute_references.iter().any(|reference| {
                            matches!(reference, AttributeReference::Standard(tag) if *tag == attribute.tag())
                        })
                })
                .collect();
            GetAttributesResponse {
                unique_identifier: published.id.clone().into(),
                attributes,
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::Get) => {
            let request = GetRequest::decode(fields, version).map_err(invalid)?;
            let published = find(state, request.unique_identifier.as_ref())?;
            GetResponse {
                object_type: ObjectType::OpaqueObject.into(),
                unique_identifier: published.id.clone().into(),
                object: published.object(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::SetEndpointRole) => {
            let request = SetEndpointRoleRequest::decode(fields, version).map_err(invalid)?;
            match request.endpoint_role.known() {
                Some(EndpointRole::Server) => *handed = Some(version),
                Some(EndpointRole::Client) => {}
                _ => {
                    return Err((
                        ResultReason::InvalidField,
                        "unknown Endpoint Role".to_string(),
                    ));
                }
            }
            SetEndpointRoleResponse {
                endpoint_role: request.endpoint_role,
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
            }
            .encode(version)
            .map_err(written)
        }
        _ => Err((
            ResultReason::OperationNotSupported,
            format!(
                "a central server of policies does not perform {}",
                item.operation
            ),
        )),
    }
}

/// The versions in force that match a *Locate*: by *Object Type* (Opaque
/// Object) and *Name*. Any other attribute matches nothing held here.
fn locate(state: &State, request: &LocateRequest) -> Vec<String> {
    let mut name = None;
    for attribute in &request.attributes {
        match attribute {
            Attribute::ObjectType(kind) if kind.known() == Some(ObjectType::OpaqueObject) => {}
            Attribute::Name(asked) if name.is_none() => name = Some(asked.value.clone()),
            _ => return Vec::new(),
        }
    }
    let mut found: Vec<String> = lock(&state.policies)
        .values()
        .filter(|published| name.as_ref().is_none_or(|name| published.name == *name))
        .map(|published| published.id.clone())
        .collect();
    found.sort();
    found
}

/// The version in force whose *Unique Identifier* is `id`.
fn find(
    state: &State,
    id: Option<&kmipkit::protocol::Identifier>,
) -> Result<Published, (ResultReason, String)> {
    let id = id.map(ToString::to_string).ok_or((
        ResultReason::ItemNotFound,
        "no Unique Identifier".to_string(),
    ))?;
    lock(&state.policies)
        .values()
        .find(|published| published.id == id)
        .cloned()
        .ok_or((
            ResultReason::ItemNotFound,
            format!("{id} is not a version in force"),
        ))
}
