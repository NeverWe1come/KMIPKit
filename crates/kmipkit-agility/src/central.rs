//! A small central server of policies (decision 0036, point 5): it reads
//! the policies from a folder of its own, answers the stores that read
//! them over KMIP (*Locate*, *Get Attributes*, *Get*), and pushes every
//! new version (*Put*) to the stores that hand it their turn (*Set
//! Endpoint Role*), keeping what each answered.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
    GetAttributesResponse, GetRequest, GetResponse, LocateRequest, LocateResponse, NotifyRequest,
    Payload, ProtocolVersion, PutRequest, QueryRequest, QueryResponse, SetEndpointRoleRequest,
    SetEndpointRoleResponse,
};
use kmipkit::spec::{
    BatchErrorContinuationOption, EndpointRole, HashingAlgorithm, ObjectType, Operation,
    PutFunction, QueryFunction, ResultReason, ResultStatus,
};
use kmipkit::transport::listener::{self, Connection, Listener, ListenerConfig};
use kmipkit::transport::{self, Responder, Transport};
use kmipkit::ttlv::{self, Limits};
use kmipkit::{Client, Error, Secret, Version};

use crate::LOG_TARGET;
use crate::clients::Clients;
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

/// How many TLS handshakes [`CentralServer`] makes at once, unless told
/// otherwise ([`CentralBuilder::handshakes`]): each on a thread of its own,
/// for at most the [`DEFAULT_HANDSHAKE_TIMEOUT`].
pub const DEFAULT_HANDSHAKES: usize = 64;

/// How many of those may come from one address, unless told otherwise
/// ([`CentralBuilder::handshakes_per_address`]): one machine cannot take
/// them all.
pub const DEFAULT_HANDSHAKES_PER_ADDRESS: usize = 8;

/// How long a TLS handshake may take, all told, unless told otherwise
/// ([`CentralBuilder::handshake_timeout`]): past it, the connection is
/// closed, however its bytes were spread.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The file of the assignments, in the folder of the policies, unless told
/// otherwise ([`CentralBuilder::clients`]).
pub const CLIENTS_FILE: &str = "clients.yaml";

/// How many connections [`CentralServer`] keeps open at once, unless told
/// otherwise ([`CentralBuilder::max_connections`]): two for each program
/// that listens. Past it, new connections wait to be accepted.
pub const DEFAULT_MAX_CONNECTIONS: usize = 2048;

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
    /// The policies `clients.yaml` gives it, by the Common Name of its
    /// certificate; `None` if no line matches it: it is refused (*Permission
    /// Denied*).
    pub policies: Option<Vec<String>>,
    /// The last version of each policy sent, and the answer.
    pub deliveries: Vec<Delivery>,
}

/// What a connection that listens is told to do.
enum Order {
    /// Send the version in force of this policy.
    Push(String),
    /// The policy is no longer given to it: tell it (*Notify*).
    Withdraw(String),
}

struct Entry {
    report: ClientReport,
    /// The Common Name of its certificate.
    cn: Option<String>,
    orders: Option<Sender<Order>>,
}

/// The TLS handshakes under way: in all, and from each address.
#[derive(Default)]
struct Handshaking {
    all: usize,
    by_address: HashMap<IpAddr, usize>,
}

struct State {
    folder: PathBuf,
    clients_path: PathBuf,
    /// The assignments in force: the last valid `clients.yaml`.
    clients: Mutex<Arc<Clients>>,
    handshaking: Mutex<Handshaking>,
    /// At most this many at once, and this many from one address.
    handshakes: (usize, usize),
    trusted: Vec<TrustedKey>,
    ping: Duration,
    policies: Mutex<HashMap<String, Published>>,
    /// The versions replaced last, still answered to *Get* and *Get
    /// Attributes* (not to *Locate*): a store that located one just before
    /// a new version was published still reads it.
    retired: Mutex<Vec<Published>>,
    /// Why each file was last left out (the SHA-256 of an invalid text, or
    /// the error reading it): logged once.
    rejected: Mutex<HashMap<String, String>>,
    /// Held while the folder is read and what changed pushed: one at a time.
    reading: Mutex<()>,
    entries: Mutex<Vec<Entry>>,
    accepted: AtomicU64,
    /// The connections open now.
    open: AtomicUsize,
    stopped: AtomicBool,
    /// The most connections open at once ([`CentralBuilder::max_connections`]).
    max_connections: usize,
}

/// How many replaced versions of each policy are still answered.
const RETIRED_KEPT: usize = 2;

/// The assignments replaced, and those in force now.
type Reassigned = (Arc<Clients>, Arc<Clients>);

/// The key of `clients.yaml` among the files left out.
const CLIENTS_KEY: &str = "\0clients";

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

impl State {
    /// Reads the folder, publishes what changed and is valid, and pushes
    /// it. Returns the names of the policies with a new version.
    fn publish(&self) -> Vec<String> {
        let reading = lock(&self.reading);
        let (changed, seen) = self.read_folder();
        match self.read_clients(&seen) {
            Ok(Some((old, new))) => {
                log::info!(target: LOG_TARGET, "{}: new assignments in force", self.clients_path.display());
                self.reassign(&old, &new);
            }
            Ok(None) => {}
            Err(why) => self.left_out(CLIENTS_KEY, why.clone(), || {
                format!("{why}; the assignments in force stay")
            }),
        }
        self.push(&changed);
        drop(reading);
        changed
    }

    /// The policies `clients.yaml` gives the program `cn`.
    fn assigned(&self, cn: Option<&str>) -> Option<Vec<String>> {
        lock(&self.clients).policies_of(cn).map(<[String]>::to_vec)
    }

    /// Reads `clients.yaml`; if it is valid, names only policies some file
    /// says, and is new, puts it in force and returns the assignments it
    /// replaces and itself.
    fn read_clients(&self, seen: &[String]) -> Result<Option<Reassigned>, String> {
        let path = self.clients_path.display();
        let text = std::fs::read_to_string(&self.clients_path)
            .map_err(|error| format!("{path}: {error}"))?;
        let clients = Clients::from_yaml(&text).map_err(|problem| format!("{path}: {problem}"))?;
        let unknown: Vec<&str> = clients
            .names()
            .into_iter()
            .filter(|name| !seen.iter().any(|seen| seen == name))
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "{path} names policies no file says: {}",
                unknown.join(", ")
            ));
        }
        lock(&self.rejected).remove(CLIENTS_KEY);
        let mut current = lock(&self.clients);
        if **current == clients {
            return Ok(None);
        }
        let new = Arc::new(clients);
        let old = std::mem::replace(&mut *current, Arc::clone(&new));
        Ok(Some((old, new)))
    }

    /// Tells each connection that listens what `new` gives it that `old`
    /// did not, and what it no longer gives.
    fn reassign(&self, old: &Clients, new: &Clients) {
        for entry in lock(&self.entries).iter_mut() {
            let cn = entry.cn.as_deref();
            let after = new.policies_of(cn);
            entry.report.policies = after.map(<[String]>::to_vec);
            let (Some(orders), true) = (&entry.orders, entry.report.connected) else {
                continue;
            };
            let before = old.policies_of(cn).unwrap_or_default();
            let after = after.unwrap_or_default();
            for name in after.iter().filter(|name| !before.contains(name)) {
                let _ = orders.send(Order::Push(name.clone()));
            }
            for name in before.iter().filter(|name| !after.contains(name)) {
                let _ = orders.send(Order::Withdraw(name.clone()));
            }
        }
    }

    /// Logs `why` for `name`, unless it is what was logged last.
    fn left_out(&self, name: &str, why: String, line: impl FnOnce() -> String) {
        let mut rejected = lock(&self.rejected);
        if rejected.get(name) != Some(&why) {
            log::warn!(target: LOG_TARGET, "{}", line());
            rejected.insert(name.to_string(), why);
        }
    }

    /// Reads the folder and publishes each valid new version. Returns
    /// the names of those, and every name a file says.
    fn read_folder(&self) -> (Vec<String>, Vec<String>) {
        let mut files = match crate::folder::files(&self.folder) {
            Ok(files) => files,
            Err(error) => {
                log::warn!(target: LOG_TARGET, "{error}; the policies published stay");
                let seen = lock(&self.policies).keys().cloned().collect();
                return (Vec::new(), seen);
            }
        };
        let assignments = std::fs::canonicalize(&self.clients_path).ok();
        files.retain(|file| {
            file.path != self.clients_path
                && (assignments.is_none() || std::fs::canonicalize(&file.path).ok() != assignments)
        });
        let mut named: BTreeMap<&str, Vec<&crate::folder::File>> = BTreeMap::new();
        for file in &files {
            match &file.name {
                Ok(name) => named.entry(name).or_default().push(file),
                Err(why) => {
                    // Keyed by its path: it says no name.
                    let path = file.path.display();
                    self.left_out(&format!("\0{path}"), why.clone(), || {
                        format!("{path}: {why}; left out")
                    });
                }
            }
        }
        let seen: Vec<String> = named.keys().map(ToString::to_string).collect();
        let mut changed = Vec::new();
        for (name, files) in named {
            if let [file] = files[..] {
                if let Some(published) = self.read_policy(name, &file.path, &file.bytes) {
                    changed.push(published.name.clone());
                    let replaced = lock(&self.policies).insert(name.to_string(), published);
                    self.retire(replaced);
                }
                continue;
            }
            let paths: Vec<String> = files
                .iter()
                .map(|file| file.path.display().to_string())
                .collect();
            let why = format!(
                "{} files say name: {name}, {}; neither is published",
                files.len(),
                paths.join(", ")
            );
            let kept = if lock(&self.policies).contains_key(name) {
                "; the version published stays"
            } else {
                ""
            };
            self.left_out(name, why.clone(), || {
                format!("policy {name:?}: {why}{kept}")
            });
        }
        // A file gone takes nothing away from a program: what the
        // assignments in force name stays published.
        let named: Vec<String> = {
            let clients = Arc::clone(&lock(&self.clients));
            clients
                .names()
                .into_iter()
                .map(ToString::to_string)
                .collect()
        };
        let gone: Vec<Published> = {
            let mut policies = lock(&self.policies);
            let gone = policies
                .values()
                .filter(|published| {
                    !seen.contains(&published.name) && !named.contains(&published.name)
                })
                .cloned()
                .collect();
            policies.retain(|name, _| seen.contains(name) || named.contains(name));
            gone
        };
        for published in gone {
            log::info!(target: LOG_TARGET, "policy {:?}: its file is gone; no program is given it", published.name);
            self.retire(Some(published));
        }
        (changed, seen)
    }

    /// Keeps `replaced` answerable for a while.
    fn retire(&self, replaced: Option<Published>) {
        let Some(replaced) = replaced else {
            return;
        };
        let mut retired = lock(&self.retired);
        retired.push(replaced);
        let name = retired.last().map(|last| last.name.clone());
        let same = retired
            .iter()
            .filter(|published| Some(&published.name) == name.as_ref())
            .count();
        if same > RETIRED_KEPT
            && let Some(oldest) = retired
                .iter()
                .position(|published| Some(&published.name) == name.as_ref())
        {
            retired.remove(oldest);
        }
    }

    /// The policy `name` in the file `path`, if it is a valid new version.
    fn read_policy(&self, name: &str, path: &Path, bytes: &[u8]) -> Option<Published> {
        let digest = openssl::sha::sha256(bytes);
        if lock(&self.policies)
            .get(name)
            .is_some_and(|published| published.digest == digest)
        {
            lock(&self.rejected).remove(name);
            return None;
        }
        if lock(&self.rejected).get(name) == Some(&hex(&digest)) {
            return None;
        }
        let checked = if bytes.len() > MAX_BYTES {
            Err(format!("over {MAX_BYTES} bytes"))
        } else {
            std::str::from_utf8(bytes)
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
            lock(&self.rejected).insert(name.to_string(), hex(&digest));
            return None;
        }
        lock(&self.rejected).remove(name);
        let published = Published {
            name: name.to_string(),
            id: format!("{name}-{}", &hex(&digest)[..16]),
            text: Arc::new(bytes.to_vec()),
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
        for entry in lock(&self.entries).iter() {
            if let Some(orders) = &entry.orders {
                for name in names {
                    let _ = orders.send(Order::Push(name.clone()));
                }
            }
        }
    }

    fn update(&self, number: u64, change: impl FnOnce(&mut Entry)) {
        if let Some(entry) = lock(&self.entries)
            .iter_mut()
            .find(|entry| entry.report.number == number)
        {
            change(entry);
        }
    }

    /// The connection `number` ended: its report is kept, and the oldest
    /// reports of ended connections beyond [`ENDED_KEPT`] go.
    fn ended(&self, number: u64) {
        self.open.fetch_sub(1, Ordering::SeqCst);
        let mut clients = lock(&self.entries);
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
    clients: Option<PathBuf>,
    handshakes: usize,
    handshakes_per_address: usize,
    handshake_timeout: Duration,
    max_connections: usize,
}

impl std::fmt::Debug for CentralBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CentralBuilder")
            .field("folder", &self.folder)
            .field("address", &self.address)
            .field("every", &self.every)
            .field("ping", &self.ping)
            .field("signed", &!self.trusted.is_empty())
            .field("clients", &self.clients)
            .field("handshakes", &self.handshakes)
            .field("handshakes_per_address", &self.handshakes_per_address)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("max_connections", &self.max_connections)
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

    /// The file of the assignments: which policies each program is given,
    /// by the Common Name of its certificate
    /// ([its format](https://github.com/NeverWe1come/KMIPKit/blob/main/docs/agility/clients-format.md)).
    /// [`CLIENTS_FILE`] in the folder by default. Required: without a
    /// valid one the server does not start; one that becomes invalid is
    /// logged, and the last valid one stays in force.
    pub fn clients(mut self, path: impl Into<PathBuf>) -> CentralBuilder {
        self.clients = Some(path.into());
        self
    }

    /// How many TLS handshakes are made at once ([`DEFAULT_HANDSHAKES`] by
    /// default, at least 1), each on a thread of its own, for at most the
    /// [`handshake_timeout`](CentralBuilder::handshake_timeout). A
    /// connection past it is closed at once.
    pub fn handshakes(mut self, handshakes: usize) -> CentralBuilder {
        self.handshakes = handshakes.max(1);
        self
    }

    /// How many of those may come from one address
    /// ([`DEFAULT_HANDSHAKES_PER_ADDRESS`] by default, at least 1).
    pub fn handshakes_per_address(mut self, handshakes: usize) -> CentralBuilder {
        self.handshakes_per_address = handshakes.max(1);
        self
    }

    /// How long a TLS handshake may take, all told
    /// ([`DEFAULT_HANDSHAKE_TIMEOUT`] by default): it is the listener's
    /// [`handshake_timeout`](ListenerConfig::handshake_timeout).
    pub fn handshake_timeout(mut self, timeout: Duration) -> CentralBuilder {
        self.handshake_timeout = timeout;
        self
    }

    /// How many connections are kept open at once
    /// ([`DEFAULT_MAX_CONNECTIONS`] by default, at least 1): past it, new
    /// ones wait to be accepted until one ends. Each program that listens
    /// keeps two open; the system's limit of open files must allow them
    /// (`ulimit -n` on Linux and macOS).
    pub fn max_connections(mut self, connections: usize) -> CentralBuilder {
        self.max_connections = connections.max(1);
        self
    }

    /// Reads the folder and the assignments, listens, and starts serving,
    /// on threads of its own. Fails if the assignments are missing or
    /// invalid ([`transport::Error::Configuration`]), the address cannot be
    /// listened on, or the listener's certificates cannot be read. The
    /// listener must carry TTLV straight over TLS, its default: over HTTPS
    /// the server cannot send requests.
    pub fn start(self) -> Result<CentralServer, transport::Error> {
        let clients_path = self
            .clients
            .unwrap_or_else(|| self.folder.join(CLIENTS_FILE));
        let state = Arc::new(State {
            clients_path,
            clients: Mutex::new(Arc::new(Clients::default())),
            handshaking: Mutex::new(Handshaking::default()),
            handshakes: (self.handshakes, self.handshakes_per_address),
            folder: self.folder,
            trusted: self.trusted,
            ping: self.ping,
            policies: Mutex::new(HashMap::new()),
            retired: Mutex::new(Vec::new()),
            rejected: Mutex::new(HashMap::new()),
            reading: Mutex::new(()),
            entries: Mutex::new(Vec::new()),
            accepted: AtomicU64::new(0),
            open: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
            max_connections: self.max_connections,
        });
        if self.ping >= Duration::from_secs(30) {
            log::warn!(target: LOG_TARGET, "asking every {:?} whether each store is there: a store whose client waits 30 seconds, the default, opens its connection again before", self.ping);
        }
        let (_, seen) = state.read_folder();
        if let Err(why) = state.read_clients(&seen) {
            let mut names = seen;
            names.sort();
            names.dedup();
            return Err(transport::Error::Configuration(format!(
                "{why}: the server does not start without valid assignments; the shortest gives every program every policy:\n\nformat: 1\nclients:\n  - cn: \"*\"\n    policies: [{}]\n",
                names.join(", ")
            )));
        }
        let address = self
            .address
            .to_socket_addrs()
            .map_err(transport::Error::from)?
            .collect::<Vec<_>>();
        let listener = self
            .listener
            .handshake_timeout(Some(self.handshake_timeout));
        let listener = Arc::new(Listener::bind(&address[..], &listener)?);
        let local = listener.local_addr()?;
        let mut threads: Vec<JoinHandle<()>> = vec![{
            let (state, listener) = (Arc::clone(&state), Arc::clone(&listener));
            std::thread::Builder::new()
                .name("kmipkit-agility-central-accept".into())
                .spawn(move || accept(&state, &listener))
                .expect("a thread for the central server")
        }];
        let (stop, stopped) = mpsc::channel::<()>();
        let watching = {
            let state = Arc::clone(&state);
            let every = self.every;
            std::thread::Builder::new()
                .name("kmipkit-agility-central-folder".into())
                .spawn(move || {
                    while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(every) {
                        state.publish();
                    }
                })
                .expect("a thread for the central server")
        };
        threads.push(watching);
        log::info!(target: LOG_TARGET, "central server of policies listening on {local}, policies from {}", state.folder.display());
        Ok(CentralServer {
            state,
            listener: Some(listener),
            local,
            stop: Some(stop),
            threads,
        })
    }
}

/// A small central server of policies (decision 0036, point 5).
///
/// It reads the policies from a folder of its own, each named by the
/// `name:` inside, as [`Source::folder`](crate::Source::folder) reads
/// them, and checks each new version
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
    /// Dropped when it stops, which releases the port.
    listener: Option<Arc<Listener>>,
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
            clients: None,
            handshakes: DEFAULT_HANDSHAKES,
            handshakes_per_address: DEFAULT_HANDSHAKES_PER_ADDRESS,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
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
        self.state.publish()
    }

    /// What it knows of each connection: those open, and the last
    /// [`ENDED_KEPT`] that ended.
    pub fn clients(&self) -> Vec<ClientReport> {
        lock(&self.state.entries)
            .iter()
            .map(|entry| entry.report.clone())
            .collect()
    }

    /// Stops listening, releasing the port, and reading the folder. The
    /// connections that listen
    /// are closed; the others are closed when their next request arrives,
    /// unanswered, or when their wait for it ends (the listener's
    /// [`timeout`](ListenerConfig::timeout)). It does not wait for them.
    pub fn stop(&mut self) {
        self.state.stopped.store(true, Ordering::SeqCst);
        if let Some(listener) = &self.listener {
            listener.close();
        }
        drop(self.stop.take());
        for entry in lock(&self.state.entries).iter_mut() {
            entry.orders = None;
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        // The threads that accepted are done: the last holder.
        drop(self.listener.take());
    }
}

impl Drop for CentralServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The thread that accepts connections: each TLS handshake is made on the
/// connection's own thread, within the caps.
fn accept(state: &Arc<State>, listener: &Listener) {
    // After an error other than "nobody connected" (out of open files,
    // say), a pause that grows, and one line in the log per run of them.
    let mut pause = Duration::from_millis(100);
    let mut failing = 0u64;
    loop {
        if state.open.load(Ordering::SeqCst) >= state.max_connections {
            if listener.is_closed() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let incoming = match listener.incoming() {
            Ok(incoming) => incoming,
            Err(error) if listener::is_accept_timeout(&error) => continue,
            Err(transport::Error::ListenerClosed) => break,
            Err(error) => {
                if failing == 0 {
                    log::warn!(target: LOG_TARGET, "connections cannot be accepted: {error}; trying again");
                }
                failing += 1;
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_secs(1));
                continue;
            }
        };
        if failing > 0 {
            log::info!(target: LOG_TARGET, "connections are accepted again, after {failing} failures");
            failing = 0;
            pause = Duration::from_millis(100);
        }
        let address = incoming.peer_addr();
        if !state.start_handshake(address) {
            log::debug!(target: LOG_TARGET, "a connection from {} closed: too many handshakes under way", address.map_or("?".into(), |address| address.to_string()));
            continue;
        }
        state.open.fetch_add(1, Ordering::SeqCst);
        let serving = Arc::clone(state);
        let spawned = std::thread::Builder::new()
            .name("kmipkit-agility-central-handshake".into())
            .spawn(move || {
                let shaken = incoming.handshake();
                serving.end_handshake(address);
                match shaken {
                    Ok(connection) => connected(&serving, connection),
                    Err(error) => {
                        log::debug!(target: LOG_TARGET, "a client was not accepted: {error}");
                        serving.open.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            });
        if let Err(error) = spawned {
            log::error!(target: LOG_TARGET, "no thread for a connection: {error}; closed");
            state.end_handshake(address);
            state.open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A client whose handshake ended: it is numbered, reported, and served
/// on this thread.
fn connected(state: &Arc<State>, connection: Connection) {
    let number = state.accepted.fetch_add(1, Ordering::SeqCst) + 1;
    let certificate = connection.peer_certificate();
    let cn = common_name(certificate.as_deref());
    let report = ClientReport {
        number,
        identity: identity(certificate),
        address: connection.peer_addr().ok(),
        connected: true,
        listening: false,
        policies: state.assigned(cn.as_deref()),
        deliveries: Vec::new(),
    };
    log::info!(target: LOG_TARGET, "connection {number} from {} ({})", report.identity, report.address.map_or("?".into(), |address| address.to_string()));
    lock(&state.entries).push(Entry {
        report,
        cn: cn.clone(),
        orders: None,
    });
    if std::panic::catch_unwind(AssertUnwindSafe(|| {
        serve(state, number, cn.as_deref(), connection);
    }))
    .is_err()
    {
        log::error!(target: LOG_TARGET, "connection {number}: serving it panicked; it is closed");
    }
    state.ended(number);
}

impl State {
    /// Counts a handshake from `address`, unless the caps are reached.
    fn start_handshake(&self, address: Option<SocketAddr>) -> bool {
        let (all, per_address) = self.handshakes;
        let mut handshaking = lock(&self.handshaking);
        let from = address.map(|address| address.ip());
        let here = from.map_or(0, |ip| {
            handshaking.by_address.get(&ip).copied().unwrap_or(0)
        });
        if handshaking.all >= all || here >= per_address {
            return false;
        }
        handshaking.all += 1;
        if let Some(ip) = from {
            *handshaking.by_address.entry(ip).or_default() += 1;
        }
        true
    }

    fn end_handshake(&self, address: Option<SocketAddr>) {
        let mut handshaking = lock(&self.handshaking);
        handshaking.all = handshaking.all.saturating_sub(1);
        if let Some(ip) = address.map(|address| address.ip())
            && let Some(count) = handshaking.by_address.get_mut(&ip)
        {
            *count -= 1;
            if *count == 0 {
                handshaking.by_address.remove(&ip);
            }
        }
    }
}

/// The Common Name of the certificate in DER, if it has one.
fn common_name(certificate: Option<&[u8]>) -> Option<String> {
    let certificate = openssl::x509::X509::from_der(certificate?).ok()?;
    let entry = certificate
        .subject_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()?;
    entry.data().to_string().ok().map(|cn| cn.to_string())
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
fn serve(state: &Arc<State>, number: u64, cn: Option<&str>, mut connection: Connection) {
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
        if state.stopped.load(Ordering::SeqCst) {
            return;
        }
        let assigned = state.assigned(cn);
        let (reply, handed, denied) = respond(state, &request, &limits, assigned.as_deref(), cn);
        if let Err(error) = connection.reply(&reply) {
            log::debug!(target: LOG_TARGET, "connection {number}: {error}");
            return;
        }
        if denied {
            log::warn!(target: LOG_TARGET, "connection {number}: CN {:?} has no line in {}: Permission Denied; closed", cn.unwrap_or("(none)"), state.clients_path.display());
            return;
        }
        if let Some(version) = handed {
            break version;
        }
    };
    let (orders, received) = mpsc::channel();
    {
        // Checked under the lock `stop` takes to drop every sender: either
        // this sees the server stopped, or `stop` drops this sender.
        let mut clients = lock(&state.entries);
        if state.stopped.load(Ordering::SeqCst) {
            return;
        }
        if let Some(entry) = clients
            .iter_mut()
            .find(|entry| entry.report.number == number)
        {
            entry.report.listening = true;
            entry.orders = Some(orders);
        }
    }
    log::info!(target: LOG_TARGET, "connection {number}: the client listens; policies are pushed to it");
    push(
        state,
        number,
        cn,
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
fn push(
    state: &State,
    number: u64,
    cn: Option<&str>,
    mut client: Client,
    orders: &Receiver<Order>,
) {
    let mut sent = Sent::default();
    let mut names = state.assigned(cn).unwrap_or_default();
    names.sort();
    for name in names {
        if !send(state, number, cn, &mut client, &mut sent, &name) {
            return;
        }
    }
    loop {
        match orders.recv_timeout(state.ping) {
            Ok(Order::Push(name)) => {
                if !send(state, number, cn, &mut client, &mut sent, &name) {
                    return;
                }
            }
            Ok(Order::Withdraw(name)) => {
                if !withdraw(state, number, &mut client, &mut sent, &name) {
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

/// What was sent on a connection.
#[derive(Default)]
struct Sent {
    /// The version last sent of each policy.
    versions: HashMap<String, String>,
}

/// Sends the version in force of `name`, unless it was sent already, and
/// keeps the answer. Whether the connection is still usable.
fn send(
    state: &State,
    number: u64,
    cn: Option<&str>,
    client: &mut Client,
    sent: &mut Sent,
    name: &str,
) -> bool {
    if !state
        .assigned(cn)
        .is_some_and(|assigned| assigned.iter().any(|given| given == name))
    {
        return true;
    }
    let Some(published) = lock(&state.policies).get(name).cloned() else {
        return true;
    };
    let replaced = sent.versions.get(name).cloned();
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
        Err(Error::Server { message, .. }) => (Answer::Refused(message.unwrap_or_default()), true),
        Err(error) => (Answer::Failed(error.to_string()), false),
    };
    match &answer {
        Answer::Applied => {
            log::info!(target: LOG_TARGET, "connection {number}: policy {name:?} version {}: in force", published.id)
        }
        Answer::Refused(why) | Answer::Failed(why) => {
            // The client's words, quoted: they may hold anything.
            log::warn!(target: LOG_TARGET, "connection {number}: policy {name:?} version {}: {why:?}", published.id)
        }
    }
    sent.versions.insert(name.to_string(), published.id.clone());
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

/// Tells the client that `name` is no longer given to it (*Notify*, with the
/// version last sent and a new *Last Change Date*): it reads what it is
/// given again. Whether the connection is still usable.
fn withdraw(state: &State, number: u64, client: &mut Client, sent: &mut Sent, name: &str) -> bool {
    let Some(id) = sent.versions.remove(name) else {
        return true;
    };
    let notify = NotifyRequest {
        unique_identifier: id.clone().into(),
        attributes: Some(vec![Attribute::LastChangeDate(now())]),
        deleted_attributes: Vec::new(),
    };
    let usable = match client.send(&notify) {
        Ok(_) => {
            log::info!(target: LOG_TARGET, "connection {number}: policy {name:?}: told it is no longer given");
            true
        }
        Err(Error::Server { message, .. }) => {
            log::warn!(target: LOG_TARGET, "connection {number}: policy {name:?}: told it is no longer given: {:?}", message.unwrap_or_default());
            true
        }
        Err(error) => {
            log::info!(target: LOG_TARGET, "connection {number}: policy {name:?}: could not be told it is no longer given: {error}");
            false
        }
    };
    state.update(number, |entry| {
        entry
            .report
            .deliveries
            .retain(|delivery| delivery.policy != name);
    });
    usable
}

/// The response to a request message, the version of the message if the
/// client handed its turn over in it, and whether the client was refused
/// for having no line in `clients.yaml` (the connection is closed then).
fn respond(
    state: &State,
    request: &[u8],
    limits: &Limits,
    assigned: Option<&[String]>,
    cn: Option<&str>,
) -> (Vec<u8>, Option<Version>, bool) {
    let message = ttlv::decode_with(request, limits)
        .map_err(|error| error.to_string())
        .and_then(|tree| RequestMessage::decode(&tree).map_err(|error| error.to_string()));
    let mut handed = None;
    let mut denied = false;
    let response = match message {
        Ok(message) => {
            let version = message.header.version;
            // Unless told to go on, a failure stops the batch: the items
            // after it are not done (Batch Error Continuation Option).
            let go_on = message
                .header
                .batch_error_continuation_option
                .and_then(|option| option.known())
                == Some(BatchErrorContinuationOption::Continue);
            let mut placeholder = None;
            let mut items = Vec::new();
            for item in &message.batch_items {
                let answered = match assigned {
                    Some(assigned) => answer(
                        state,
                        item,
                        version,
                        &mut handed,
                        &mut placeholder,
                        assigned,
                    ),
                    // Who it is may be asked; nothing else.
                    None if matches!(
                        item.operation.known(),
                        Some(Operation::DiscoverVersions | Operation::Query)
                    ) =>
                    {
                        answer(state, item, version, &mut handed, &mut placeholder, &[])
                    }
                    None => {
                        denied = true;
                        Err((
                            ResultReason::PermissionDenied,
                            format!(
                                "the Common Name {:?} of this certificate has no line in the server's assignments: it is given no policy",
                                cn.unwrap_or("")
                            ),
                        ))
                    }
                };
                let failed = answered.is_err();
                let mut response = match answered {
                    Ok(payload) => ResponseBatchItem::success(item.operation, payload),
                    Err((reason, why)) => failure(Some(item.operation), reason, why),
                };
                response.unique_batch_item_id = item.unique_batch_item_id.clone();
                items.push(response);
                if failed && !go_on {
                    break;
                }
            }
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
    (reply, handed, denied)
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
    placeholder: &mut Option<String>,
    assigned: &[String],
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
            let asked = QueryRequest::decode(fields, version)
                .map_err(invalid)?
                .query_functions;
            let asks =
                |function: QueryFunction| asked.iter().any(|asked| asked.known() == Some(function));
            QueryResponse {
                operations: if asks(QueryFunction::QueryOperations) {
                    OPERATIONS.into_iter().map(Into::into).collect()
                } else {
                    Vec::new()
                },
                object_types: if asks(QueryFunction::QueryObjects) {
                    vec![ObjectType::OpaqueObject.into()]
                } else {
                    Vec::new()
                },
                vendor_identification: asks(QueryFunction::QueryServerInformation)
                    .then(|| "KMIPKit central server of policies".to_string()),
                ..Default::default()
            }
            .encode(version)
            .map_err(written)
        }
        Some(Operation::Locate) => {
            let request = LocateRequest::decode(fields, version).map_err(invalid)?;
            let found = locate(state, &request, assigned);
            if let Some(first) = found.first() {
                *placeholder = Some(first.clone());
            }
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
            let published = find(
                state,
                request.unique_identifier.as_ref(),
                placeholder,
                assigned,
            )?;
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
            if request.key_wrapping_specification.is_some() {
                return Err((
                    ResultReason::FeatureNotSupported,
                    "a policy is given as it is, not wrapped".to_string(),
                ));
            }
            let published = find(
                state,
                request.unique_identifier.as_ref(),
                placeholder,
                assigned,
            )?;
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
                // The roles are as they were: nothing to swap back. The
                // reading of the core's s2c, whose clients ask this way.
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

/// The versions in force given to the client that match a *Locate*: by
/// *Object Type* (Opaque Object) and *Name*. Any other attribute matches
/// nothing held here.
fn locate(state: &State, request: &LocateRequest, assigned: &[String]) -> Vec<String> {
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
        .filter(|published| assigned.contains(&published.name))
        .filter(|published| name.as_ref().is_none_or(|name| published.name == *name))
        .map(|published| published.id.clone())
        .collect();
    found.sort();
    found
}

/// The version whose *Unique Identifier* is `id` (or, without one, the
/// *ID Placeholder* of the batch): one in force, or one replaced lately, of
/// a policy given to the client.
fn find(
    state: &State,
    id: Option<&kmipkit::protocol::Identifier>,
    placeholder: &Option<String>,
    assigned: &[String],
) -> Result<Published, (ResultReason, String)> {
    use kmipkit::protocol::Identifier;
    let id = match id {
        Some(Identifier::Id(id) | Identifier::Reference(id)) => id.clone(),
        // KMIP 3.0: the object by its Name, the version in force.
        Some(Identifier::Name(name)) => lock(&state.policies)
            .get(name)
            .filter(|published| assigned.contains(&published.name))
            .map(|published| published.id.clone())
            .ok_or((
                ResultReason::ItemNotFound,
                format!("no policy is named {name:?}"),
            ))?,
        None | Some(Identifier::Placeholder(_)) => placeholder.clone().ok_or((
            ResultReason::ItemNotFound,
            "no Unique Identifier, and no ID Placeholder".to_string(),
        ))?,
        Some(other) => {
            return Err((
                ResultReason::ItemNotFound,
                format!("{other} names no object here"),
            ));
        }
    };
    let in_force = lock(&state.policies)
        .values()
        .find(|published| published.id == id)
        .cloned();
    in_force
        .or_else(|| {
            lock(&state.retired)
                .iter()
                .find(|published| published.id == id)
                .cloned()
        })
        .filter(|published| assigned.contains(&published.name))
        .ok_or((
            ResultReason::ItemNotFound,
            format!("{id} is not a version given here"),
        ))
}
