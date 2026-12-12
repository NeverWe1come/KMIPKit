//! Policies kept outside the program, read from a source and refreshed in
//! the background (decision 0036, point 4).

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{ObjectType, Tag};
use kmipkit::{Client, Error};

use crate::policy::{Policy, PolicyError};
use crate::signature::TrustedKey;
use crate::yaml::MAX_BYTES;
use crate::{Guard, LOG_TARGET, Mode};

pub(crate) type Connect = Arc<dyn Fn() -> Result<Client, Error> + Send + Sync>;

/// Where a [`Store`] reads its policies from.
pub struct Source(Kind);

enum Kind {
    Folder(PathBuf),
    Kmip {
        connect: Connect,
        client: Mutex<Option<Box<Client>>>,
        /// A central server: the store also listens to what it pushes.
        listen: bool,
    },
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Kind::Folder(folder) => f.debug_tuple("Source::Folder").field(folder).finish(),
            Kind::Kmip { listen: false, .. } => f.write_str("Source::Kmip"),
            Kind::Kmip { listen: true, .. } => f.write_str("Source::Central"),
        }
    }
}

impl Source {
    /// A folder: the policy `payments` is the file of it that says
    /// `name: payments`, whatever it is called. Every `*.yaml` and `*.yml`
    /// file of the folder is read (not its folders); two files with the
    /// same name are an error, and neither is read. The fingerprint is
    /// the SHA-256 of the file.
    pub fn folder(folder: impl Into<PathBuf>) -> Source {
        Source(Kind::Folder(folder.into()))
    }

    /// A KMIP server: the policy `payments` is the *Opaque Object* whose
    /// *Name* is `payments`, its value the policy's text. `connect` makes
    /// the client the store uses; it is called again after a failure.
    ///
    /// Its fingerprint is the object's *Unique Identifier* and its *Digest*,
    /// or its *Last Change Date* if it has no *Digest*, or the SHA-256 of
    /// its value if it has neither: one *Locate* and one *Get Attributes*
    /// at each refresh, and a *Get* when the policy changed (or every time,
    /// on a server that keeps neither attribute).
    pub fn kmip(connect: impl Fn() -> Result<Client, Error> + Send + Sync + 'static) -> Source {
        Source(Kind::Kmip {
            connect: Arc::new(connect),
            client: Mutex::new(None),
            listen: false,
        })
    }

    /// A central server of policies ([`CentralServer`](crate::CentralServer),
    /// or any KMIP server that pushes them): read as [`Source::kmip`]
    /// reads, and, besides, the store keeps a connection of its own to it
    /// (`connect` is called for each), hands it its turn (*Set Endpoint
    /// Role*) and applies each version the server sends (*Put*) as a
    /// refresh would, answering whether it was put in force or why not. A
    /// *Notify* from the server makes the store refresh.
    ///
    /// The connection is opened again when it is lost, after a wait that
    /// grows ([`StoreBuilder::reconnect_between`]). Each wait for the next
    /// request of the server lasts at most the client's
    /// [`timeout`](kmipkit::transport::tls::TlsConfig::timeout) (30 seconds
    /// by default): a server that says nothing for longer is taken for
    /// gone, and the connection opened again. [`CentralServer`] asks every
    /// client something every 10 seconds.
    ///
    /// [`CentralServer`]: crate::CentralServer
    pub fn central(connect: impl Fn() -> Result<Client, Error> + Send + Sync + 'static) -> Source {
        Source(Kind::Kmip {
            connect: Arc::new(connect),
            client: Mutex::new(None),
            listen: true,
        })
    }

    /// How to connect to the server that pushes policies, if the source
    /// is a central server.
    fn listened(&self) -> Option<Connect> {
        match &self.0 {
            Kind::Kmip {
                connect,
                listen: true,
                ..
            } => Some(Arc::clone(connect)),
            _ => None,
        }
    }

    /// The policy `name`: its fingerprint and, unless the fingerprint is
    /// one of `held`, its text.
    fn fetch(&self, name: &str, held: &[String]) -> Result<Fetched, String> {
        match &self.0 {
            Kind::Folder(folder) => {
                let files = crate::folder::files(folder)?;
                let (mut named, others): (Vec<_>, Vec<_>) = files
                    .into_iter()
                    .partition(|file| file.name.as_deref() == Ok(name));
                if named.len() > 1 {
                    let paths: Vec<_> = named.iter().map(|file| file.path.display()).collect();
                    return Err(format!(
                        "{} files say name: {name}, {}; neither is read",
                        named.len(),
                        paths
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                let Some(file) = named.pop() else {
                    // A file it could not read may have been the one.
                    let unread: Vec<String> = others
                        .iter()
                        .filter_map(|file| {
                            file.name
                                .as_ref()
                                .err()
                                .map(|why| format!("{}: {why}", file.path.display()))
                        })
                        .collect();
                    let unread = if unread.is_empty() {
                        String::new()
                    } else {
                        format!(" (not read: {})", unread.join("; "))
                    };
                    return Err(format!(
                        "no file of {} says name: {name}{unread}",
                        folder.display()
                    ));
                };
                let fingerprint = hex(&openssl::sha::sha256(&file.bytes));
                if held.contains(&fingerprint) {
                    return Ok(Fetched::Held(fingerprint));
                }
                let text = String::from_utf8(file.bytes).expect("named: read as UTF-8");
                Ok(Fetched::New(fingerprint, text))
            }
            Kind::Kmip {
                connect, client, ..
            } => {
                let mut slot = client
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let reused = slot.is_some();
                if slot.is_none() {
                    *slot = Some(Box::new(
                        connect().map_err(|error| format!("cannot connect: {error}"))?,
                    ));
                }
                let mut result = from_kmip(slot.as_mut().expect("just set"), name, held);
                if reused && let Err((_, true)) = &result {
                    // Servers close connections left idle: once more, on a
                    // new one, before saying the policy cannot be had.
                    *slot = None;
                    let client = connect().map_err(|error| format!("cannot connect: {error}"))?;
                    result = from_kmip(slot.insert(Box::new(client)), name, held);
                }
                if let Err((error, broken)) = &result
                    && *broken
                {
                    // Connect again at the next refresh.
                    *slot = None;
                    return Err(error.clone());
                }
                result.map_err(|(error, _)| error)
            }
        }
    }
}

/// What a source gave of a policy.
enum Fetched {
    /// The fingerprint is one of those held: the text was not read in full.
    Held(String),
    /// Another fingerprint, and the text.
    New(String, String),
}

/// The policy `name` from a KMIP server; the error says whether the
/// connection is worth dropping.
fn from_kmip(client: &mut Client, name: &str, held: &[String]) -> Result<Fetched, (String, bool)> {
    let failed = |what: &str, error: Error| {
        // Anything but an answer, the server's or the program's hook, may
        // have left the connection unusable.
        let broken = !matches!(error, Error::Server { .. } | Error::Refused(_));
        (format!("{what}: {error}"), broken)
    };
    let found = client
        .locate()
        .attribute(Attribute::ObjectType(ObjectType::OpaqueObject.into()))
        .name(name)
        .send()
        .map_err(|error| failed("Locate", error))?
        .unique_identifiers;
    let id = match &found[..] {
        [id] => id.clone(),
        [] => return Err((format!("no object is named {name:?}"), false)),
        more => {
            return Err((
                format!(
                    "{} objects are named {name:?}: names are unique on a server that follows KMIP, and the store reads only one",
                    more.len()
                ),
                false,
            ));
        }
    };
    // A server that cannot give these is read in full instead.
    let kept = client
        .get_attributes(&id)
        .attribute(Tag::Digest)
        .attribute(Tag::LastChangeDate)
        .send()
        .ok()
        .and_then(|response| kept_fingerprint(&id.to_string(), &response.attributes));
    if let Some(kept) = kept.as_ref()
        && held.contains(kept)
    {
        return Ok(Fetched::Held(kept.clone()));
    }
    let object = client
        .get(&id)
        .send()
        .map_err(|error| failed("Get", error))?
        .object;
    let ManagedObject::OpaqueObject(object) = object else {
        return Err((
            format!("the object named {name:?} ({id}) is not an Opaque Object"),
            false,
        ));
    };
    let bytes = &object.opaque_data_value[..];
    if bytes.len() > MAX_BYTES {
        return Err((
            format!("the object named {name:?} is over {MAX_BYTES} bytes"),
            false,
        ));
    }
    let fingerprint = kept.unwrap_or_else(|| value_fingerprint(&id.to_string(), bytes));
    if held.contains(&fingerprint) {
        return Ok(Fetched::Held(fingerprint));
    }
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
        (
            format!("the object named {name:?} is not UTF-8 text"),
            false,
        )
    })?;
    Ok(Fetched::New(fingerprint, text))
}

/// The fingerprint of the object `id` from its attributes: its *Digest*,
/// or its *Last Change Date*, if it has one.
pub(crate) fn kept_fingerprint(id: &str, attributes: &[Attribute]) -> Option<String> {
    let digest = attributes
        .iter()
        .find(|attribute| matches!(attribute, Attribute::Digest(_)));
    let changed = attributes
        .iter()
        .find(|attribute| matches!(attribute, Attribute::LastChangeDate(_)));
    digest
        .or(changed)
        .map(|attribute| format!("{id} {attribute:?}"))
}

/// The fingerprint of the object `id` from its value, when its attributes
/// give none.
pub(crate) fn value_fingerprint(id: &str, bytes: &[u8]) -> String {
    format!("{id} {}", hex(&openssl::sha::sha256(bytes)))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What a [`Store`] does when it cannot have a policy it had: the source
/// cannot be read, the policy is gone, or there are two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum WhenUnavailable {
    /// Keep the last valid policy in force, and report it. The default.
    #[default]
    KeepLast,
    /// Refuse every request of the guards that follow it until it can be
    /// had again, and report it: for a program that must not run on a
    /// policy it cannot check.
    Refuse,
}

/// What happened to a policy of a [`Store`], as [`Store::on_change`] is
/// told and [`Store::refresh`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
    /// The name of the policy.
    pub policy: String,
    /// What happened.
    pub kind: ChangeKind,
    /// In words: the new fingerprint, or why.
    pub message: String,
}

/// What a [`Change`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeKind {
    /// A new version was read, checked whole and put in force.
    Applied,
    /// A new version was read and is invalid, or below the local floor:
    /// the previous one stays in force. Reported once per version.
    Invalid,
    /// The policy cannot be had; the previous one stays in force or every
    /// request is refused, as [`WhenUnavailable`] says. Reported when it
    /// starts, and when the reason changes.
    Unavailable,
    /// The policy can be had again, unchanged.
    Available,
}

/// Why [`Store::guard`] could not give a guard: the policy could not be
/// read the first time, or it is invalid.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreError {
    /// The source could not give it.
    Unavailable(String),
    /// It is invalid, or below the local floor.
    Invalid(PolicyError),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Unavailable(why) => write!(f, "the policy cannot be had: {why}"),
            StoreError::Invalid(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Invalid(error) => Some(error),
            StoreError::Unavailable(_) => None,
        }
    }
}

type Listener = Arc<dyn Fn(&Change) + Send + Sync>;

/// The shortest interval of [`StoreBuilder::every`]: a shorter one would
/// read the source without pause.
pub const SHORTEST_INTERVAL: Duration = Duration::from_millis(10);

/// A policy the store follows, and the guards it is in force in.
struct Followed {
    name: String,
    /// The version in force, under the floor.
    policy: Arc<Policy>,
    /// The SHA-256 of its text: a new fingerprint with the same text (a
    /// server that changed an attribute) is not a new version.
    content: String,
    /// The fingerprint of the version in force.
    fingerprint: String,
    /// The fingerprint of the last invalid version, not reported again,
    /// and why it is invalid.
    rejected: Option<(String, String)>,
    /// Why it cannot be had, while it cannot.
    unavailable: Option<String>,
    /// The guards that follow it; those the program no longer holds are
    /// dropped at each refresh.
    guards: Vec<Guard>,
}

impl Followed {
    fn held(&self) -> Vec<String> {
        let mut held = vec![self.fingerprint.clone()];
        held.extend(self.rejected.clone().map(|(fingerprint, _)| fingerprint));
        held
    }

    fn set_available(&mut self) -> bool {
        let was = self.unavailable.take().is_some();
        if was {
            for guard in &self.guards {
                guard.set_available();
            }
        }
        was
    }
}

/// Why a version a server pushed was not put in force.
pub(crate) enum Pushed {
    /// The program follows no policy of that name.
    NotFollowed(String),
    /// It is invalid, or below the floor: why.
    Invalid(String),
}

pub(crate) struct Shared {
    source: Source,
    floor: Option<Policy>,
    /// The keys a policy must be signed with, if any.
    trusted: Vec<TrustedKey>,
    when_unavailable: WhenUnavailable,
    followed: Mutex<Vec<Followed>>,
    /// Held while a source is read: one read at a time, and none with
    /// `followed` held, so that a guard of a policy already followed is
    /// never kept waiting by a slow server.
    reading: Mutex<()>,
    listener: Mutex<Option<Listener>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A listener that panicked leaves nothing half done here.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn sha256(text: &str) -> String {
    hex(&openssl::sha::sha256(text.as_bytes()))
}

impl Shared {
    /// What identifies the text of a version: with signatures, the part
    /// signed, so that the same policy signed again is not a new version.
    fn content(&self, text: &str) -> String {
        let signed = if self.trusted.is_empty() {
            None
        } else {
            crate::signature::split(text).map(|(body, _)| body)
        };
        sha256(signed.unwrap_or(text))
    }

    /// The policy in `text`, named `name`, signed if the store wants it,
    /// under the floor.
    fn read(&self, name: &str, text: &str) -> Result<Policy, PolicyError> {
        let policy = if self.trusted.is_empty() {
            Policy::from_yaml(text)?
        } else {
            Policy::from_signed_yaml(text, &self.trusted)?
        };
        if policy.name() != name {
            return Err(PolicyError::Invalid(crate::yaml::Problem {
                line: 0,
                column: 0,
                key: "name".into(),
                message: format!("the policy {name:?} is named {:?} inside", policy.name()),
            }));
        }
        match &self.floor {
            Some(floor) => policy.under(floor).map_err(PolicyError::Invalid),
            None => Ok(policy),
        }
    }

    /// A version of the policy `name` the server pushed: applied as a
    /// refresh would. `Ok` if it is in force now, or was already; the
    /// refusal says why not.
    pub(crate) fn pushed(
        &self,
        name: &str,
        fingerprint: String,
        text: String,
    ) -> Result<(), Pushed> {
        let reading = lock(&self.reading);
        let change = {
            let mut followed = lock(&self.followed);
            let Some(policy) = followed.iter_mut().find(|policy| policy.name == name) else {
                return Err(Pushed::NotFollowed(format!(
                    "this program does not follow the policy {name:?}"
                )));
            };
            if fingerprint == policy.fingerprint {
                // In force already; and it can be had, if it could not.
                let back = policy.set_available().then(|| Change {
                    policy: policy.name.clone(),
                    kind: ChangeKind::Available,
                    message: "unchanged".into(),
                });
                drop(followed);
                drop(reading);
                self.tell(&back.into_iter().collect::<Vec<_>>());
                return Ok(());
            }
            if let Some((rejected, why)) = &policy.rejected
                && *rejected == fingerprint
            {
                return Err(Pushed::Invalid(why.clone()));
            }
            policy.guards.retain(Guard::in_use);
            self.apply(policy, Ok(Fetched::New(fingerprint, text)))
        };
        drop(reading);
        let changes: Vec<Change> = change.into_iter().collect();
        self.tell(&changes);
        match changes.first() {
            Some(Change {
                kind: ChangeKind::Invalid,
                message,
                ..
            }) => Err(Pushed::Invalid(message.clone())),
            _ => Ok(()),
        }
    }

    pub(crate) fn refresh(&self) -> Vec<Change> {
        let reading = lock(&self.reading);
        let wanted: Vec<(String, Vec<String>)> = lock(&self.followed)
            .iter()
            .map(|policy| (policy.name.clone(), policy.held()))
            .collect();
        let fetched: Vec<(String, Result<Fetched, String>)> = wanted
            .into_iter()
            .map(|(name, held)| {
                let result = self.source.fetch(&name, &held);
                (name, result)
            })
            .collect();
        let mut changes = Vec::new();
        {
            let mut followed = lock(&self.followed);
            for (name, result) in fetched {
                let Some(policy) = followed.iter_mut().find(|policy| policy.name == name) else {
                    continue;
                };
                policy.guards.retain(Guard::in_use);
                changes.extend(self.apply(policy, result));
            }
        }
        drop(reading);
        self.tell(&changes);
        changes
    }

    /// What `result` changes in `policy`.
    fn apply(&self, policy: &mut Followed, result: Result<Fetched, String>) -> Option<Change> {
        let name = policy.name.clone();
        let change = |kind, message: String| {
            Some(Change {
                policy: name.clone(),
                kind,
                message,
            })
        };
        match result {
            Err(why) => {
                if policy.unavailable.as_ref() == Some(&why) {
                    return None;
                }
                let kept = match self.when_unavailable {
                    WhenUnavailable::Refuse => {
                        for guard in &policy.guards {
                            guard.set_unavailable(why.clone());
                        }
                        "every request is refused until it can"
                    }
                    _ => "the last valid one stays in force",
                };
                let message = format!("{why}; {kept}");
                policy.unavailable = Some(why);
                change(ChangeKind::Unavailable, message)
            }
            Ok(Fetched::Held(fingerprint)) => {
                if fingerprint == policy.fingerprint {
                    // Back to the version in force: a later invalid
                    // version is reported again, even the same one.
                    policy.rejected = None;
                }
                if policy.set_available() {
                    change(ChangeKind::Available, "unchanged".into())
                } else {
                    None
                }
            }
            Ok(Fetched::New(fingerprint, text)) => {
                let back = policy.set_available();
                let content = self.content(&text);
                if content == policy.content {
                    policy.fingerprint = fingerprint;
                    policy.rejected = None;
                    return if back {
                        change(ChangeKind::Available, "unchanged".into())
                    } else {
                        None
                    };
                }
                let read = self.read(&policy.name, &text).and_then(|read| {
                    // Signed versions only move forward: an older one,
                    // signed then, cannot be brought back.
                    if !self.trusted.is_empty() && read.serial() <= policy.policy.serial() {
                        return Err(PolicyError::Invalid(crate::yaml::Problem {
                            line: 0,
                            column: 0,
                            key: "serial".into(),
                            message: format!(
                                "serial {} is not above {}, the serial of the version in force: a signed policy is replaced only by a later one",
                                read.serial(),
                                policy.policy.serial()
                            ),
                        }));
                    }
                    Ok(read)
                });
                match read {
                    Ok(read) => {
                        let read = Arc::new(read);
                        for guard in &policy.guards {
                            guard.set_shared_policy(Arc::clone(&read));
                        }
                        policy.policy = read;
                        policy.content = content;
                        policy.fingerprint = fingerprint.clone();
                        policy.rejected = None;
                        change(ChangeKind::Applied, format!("fingerprint {fingerprint}"))
                    }
                    Err(error) => {
                        policy.rejected = Some((fingerprint, error.to_string()));
                        change(
                            ChangeKind::Invalid,
                            format!("{error}; the previous one stays in force"),
                        )
                    }
                }
            }
        }
    }

    /// Logs `changes` and gives them to the listener, with no lock held. A
    /// listener that panics is logged, and the store goes on.
    fn tell(&self, changes: &[Change]) {
        let listener = lock(&self.listener).clone();
        for change in changes {
            let line = format!(
                "policy {:?}: {:?}: {}",
                change.policy, change.kind, change.message
            );
            match change.kind {
                ChangeKind::Applied | ChangeKind::Available => {
                    log::info!(target: LOG_TARGET, "{line}")
                }
                ChangeKind::Invalid | ChangeKind::Unavailable => {
                    log::warn!(target: LOG_TARGET, "{line}")
                }
            }
            if let Some(listener) = &listener
                && std::panic::catch_unwind(AssertUnwindSafe(|| listener(change))).is_err()
            {
                log::error!(target: LOG_TARGET, "the function given to on_change panicked on: {line}");
            }
        }
    }
}

/// How a [`Store`] is made: [`Store::builder`].
#[derive(Debug)]
#[must_use]
pub struct StoreBuilder {
    source: Source,
    every: Option<Duration>,
    floor: Option<Policy>,
    trusted: Vec<TrustedKey>,
    when_unavailable: WhenUnavailable,
    reconnect: (Duration, Duration),
}

/// The waits of [`StoreBuilder::reconnect_between`] by default: 1 second,
/// growing to 5 minutes.
pub const RECONNECT_BETWEEN: (Duration, Duration) =
    (Duration::from_secs(1), Duration::from_secs(300));

impl StoreBuilder {
    /// Refreshes every `interval` (at least [`SHORTEST_INTERVAL`]), on a
    /// thread of the store's own. Without it there is no thread, and the
    /// program calls [`Store::refresh`].
    pub fn every(mut self, interval: Duration) -> StoreBuilder {
        self.every = Some(interval.max(SHORTEST_INTERVAL));
        self
    }

    /// A local policy whose rules every policy of the store is put under
    /// ([`Policy::under`]): no policy from outside can lower it. A policy
    /// whose recipes break it is invalid.
    pub fn floor(mut self, floor: Policy) -> StoreBuilder {
        self.floor = Some(floor);
        self
    }

    /// Accepts only policies signed with the private key of `key`, or of
    /// another key given here: a policy not signed by one is invalid,
    /// wherever it comes from. Without it, no signature is asked for (the
    /// default). Several keys let the signing key be changed without
    /// stopping the programs: trust the new one, sign with it, then stop
    /// trusting the old one.
    pub fn signed_by(mut self, key: TrustedKey) -> StoreBuilder {
        self.trusted.push(key);
        self
    }

    /// For a [`Source::central`]: after its connection is lost, the store
    /// waits `shortest` before opening it again, and twice as long after
    /// each attempt that fails, up to `longest`; each wait is cut by a
    /// random part of up to half, so that a thousand programs do not all
    /// come back at once. [`RECONNECT_BETWEEN`] by default: 1 second to 5
    /// minutes. `shortest` is at least [`SHORTEST_INTERVAL`].
    pub fn reconnect_between(mut self, shortest: Duration, longest: Duration) -> StoreBuilder {
        let shortest = shortest.max(SHORTEST_INTERVAL);
        self.reconnect = (shortest, longest.max(shortest));
        self
    }

    /// What to do when a policy cannot be had; [`WhenUnavailable::KeepLast`]
    /// by default.
    pub fn when_unavailable(mut self, when: WhenUnavailable) -> StoreBuilder {
        self.when_unavailable = when;
        self
    }

    /// The store. It reads nothing yet: each policy is read the first time
    /// a guard asks for it.
    pub fn build(self) -> Store {
        let listened = self.source.listened();
        let shared = Arc::new(Shared {
            source: self.source,
            floor: self.floor,
            trusted: self.trusted,
            when_unavailable: self.when_unavailable,
            followed: Mutex::new(Vec::new()),
            reading: Mutex::new(()),
            listener: Mutex::new(None),
        });
        let (stop, thread) = match self.every {
            None => (None, None),
            Some(interval) => {
                let (stop, stopped) = mpsc::channel::<()>();
                let shared = Arc::clone(&shared);
                let thread = std::thread::Builder::new()
                    .name("kmipkit-agility-store".into())
                    .spawn(move || {
                        while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(interval) {
                            // Nothing that fails in one refresh stops the
                            // next ones.
                            if std::panic::catch_unwind(AssertUnwindSafe(|| shared.refresh()))
                                .is_err()
                            {
                                log::error!(target: LOG_TARGET, "a refresh of the store panicked; the next one runs as planned");
                            }
                        }
                    })
                    .expect("a thread for the store");
                (Some(stop), Some(thread))
            }
        };
        let channel = listened
            .map(|connect| crate::channel::start(Arc::downgrade(&shared), connect, self.reconnect));
        Store {
            shared,
            stop,
            thread,
            channel,
        }
    }
}

/// Policies read from a [`Source`], kept up to date, and put in force in
/// the [`Guard`]s it gives. A guard of a store is a guard like any other:
/// give its [`hook`](Guard::hook) to clients and pools. Ask for it once and
/// clone it: each call of [`Store::guard`] makes a guard of its own, which
/// the store keeps up to date as long as the program holds it.
///
/// Dropping the store stops its thread, once a refresh in progress ends;
/// its guards keep the policy they have, and a guard refusing for want of a
/// policy ([`WhenUnavailable::Refuse`]) goes on refusing. The connection to
/// a [`Source::central`] is not waited for: from then on it refuses what
/// the server sends, and closes at the server's next request or when its
/// wait for one ends.
pub struct Store {
    shared: Arc<Shared>,
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
    /// Stops the thread of the connection to a central server.
    channel: Option<Sender<()>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("source", &self.shared.source)
            .field("refreshes", &self.thread.is_some())
            .finish_non_exhaustive()
    }
}

impl Store {
    /// A store that reads from `source`.
    pub fn builder(source: Source) -> StoreBuilder {
        StoreBuilder {
            source,
            every: None,
            floor: None,
            trusted: Vec::new(),
            when_unavailable: WhenUnavailable::default(),
            reconnect: RECONNECT_BETWEEN,
        }
    }

    /// A guard that applies the policy `name` as `mode` says, and that the
    /// store keeps up to date. The first guard of a policy reads it now,
    /// and fails if it cannot be had or is invalid; the next ones get the
    /// version in force.
    pub fn guard(&self, name: &str, mode: Mode) -> Result<Guard, StoreError> {
        if let Some(guard) = self.follower(name, mode) {
            return Ok(guard);
        }
        let reading = lock(&self.shared.reading);
        // Another thread may have read it meanwhile.
        if let Some(guard) = self.follower(name, mode) {
            return Ok(guard);
        }
        let (fingerprint, text) = match self.shared.source.fetch(name, &[]) {
            Ok(Fetched::New(fingerprint, text)) => (fingerprint, text),
            Ok(Fetched::Held(_)) => unreachable!("nothing was held"),
            Err(why) => return Err(StoreError::Unavailable(why)),
        };
        let policy = Arc::new(self.shared.read(name, &text).map_err(StoreError::Invalid)?);
        let guard = Guard::with_shared_policy(Arc::clone(&policy), mode);
        lock(&self.shared.followed).push(Followed {
            name: name.to_string(),
            policy,
            content: self.shared.content(&text),
            fingerprint: fingerprint.clone(),
            rejected: None,
            unavailable: None,
            guards: vec![guard.clone()],
        });
        drop(reading);
        self.shared.tell(&[Change {
            policy: name.to_string(),
            kind: ChangeKind::Applied,
            message: format!("fingerprint {fingerprint}"),
        }]);
        Ok(guard)
    }

    /// A new guard of the policy `name`, if the store follows it already.
    fn follower(&self, name: &str, mode: Mode) -> Option<Guard> {
        let mut followed = lock(&self.shared.followed);
        let policy = followed.iter_mut().find(|policy| policy.name == name)?;
        policy.guards.retain(Guard::in_use);
        let guard = Guard::with_shared_policy(Arc::clone(&policy.policy), mode);
        if let (Some(why), WhenUnavailable::Refuse) =
            (&policy.unavailable, self.shared.when_unavailable)
        {
            guard.set_unavailable(why.clone());
        }
        policy.guards.push(guard.clone());
        Some(guard)
    }

    /// Reads again every policy a guard was given for, and puts in force
    /// what changed and is valid. Returns what happened, as
    /// [`on_change`](Store::on_change) is told; nothing for a policy that
    /// did not change.
    pub fn refresh(&self) -> Vec<Change> {
        self.shared.refresh()
    }

    /// Calls `listener` with every [`Change`], besides the log line
    /// ([`LOG_TARGET`]): on the thread that read the policy (the store's,
    /// or the program's in [`refresh`](Store::refresh) and the first
    /// [`guard`](Store::guard) of a policy), with no lock of the store
    /// held. When the program refreshes while the store's thread does, the
    /// two may tell in either order. A listener that panics is logged at
    /// `error`, and the store goes on.
    pub fn on_change(&self, listener: impl Fn(&Change) + Send + Sync + 'static) {
        *lock(&self.shared.listener) = Some(Arc::new(listener));
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // The thread of a central server's connection is not waited for: it
        // may be waiting for the server, and it ends by itself.
        drop(self.channel.take());
        drop(self.stop.take());
        if let Some(thread) = self.thread.take()
            // The store dropped by its own listener, on its own thread: the
            // thread ends by itself after this refresh.
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}
