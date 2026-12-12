//! Policies kept outside the program, read from a source and refreshed in
//! the background (decision 0036, point 4).

use std::io::Read;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::Tag;
use kmipkit::{Client, Error};

use crate::policy::{Policy, PolicyError};
use crate::yaml::MAX_BYTES;
use crate::{Guard, LOG_TARGET, Mode};

type Connect = Box<dyn Fn() -> Result<Client, Error> + Send + Sync>;

/// Where a [`Store`] reads its policies from.
pub struct Source(Kind);

enum Kind {
    Folder(PathBuf),
    Kmip {
        connect: Connect,
        client: Mutex<Option<Box<Client>>>,
    },
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Kind::Folder(folder) => f.debug_tuple("Source::Folder").field(folder).finish(),
            Kind::Kmip { .. } => f.write_str("Source::Kmip"),
        }
    }
}

impl Source {
    /// A folder: the policy `payments` is the file `payments.yaml` in it,
    /// and its fingerprint is the SHA-256 of the file.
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
            connect: Box::new(connect),
            client: Mutex::new(None),
        })
    }

    /// The policy `name`, unless its fingerprint is `held`: `Ok(None)` then.
    fn fetch(&self, name: &str, held: Option<&str>) -> Result<Option<(String, String)>, String> {
        match &self.0 {
            Kind::Folder(folder) => {
                // A name is a file in the folder, never a path out of it.
                let plain = !name.is_empty()
                    && !name.starts_with('.')
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
                if !plain {
                    return Err(format!(
                        "{name:?} is not a policy name a folder can hold (letters, digits, '-', '_' and '.', not first)"
                    ));
                }
                let path = folder.join(format!("{name}.yaml"));
                let mut bytes = Vec::new();
                std::fs::File::open(&path)
                    .and_then(|file| file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                let fingerprint = hex(&openssl::sha::sha256(&bytes));
                if held == Some(fingerprint.as_str()) {
                    return Ok(None);
                }
                let text = String::from_utf8(bytes)
                    .map_err(|_| format!("{}: not UTF-8 text", path.display()))?;
                Ok(Some((fingerprint, text)))
            }
            Kind::Kmip { connect, client } => {
                let mut slot = client
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if slot.is_none() {
                    *slot = Some(Box::new(
                        connect().map_err(|error| format!("cannot connect: {error}"))?,
                    ));
                }
                let result = from_kmip(slot.as_mut().expect("just set"), name, held);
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

/// The policy `name` from a KMIP server; the error says whether the
/// connection is worth dropping.
fn from_kmip(
    client: &mut Client,
    name: &str,
    held: Option<&str>,
) -> Result<Option<(String, String)>, (String, bool)> {
    let failed = |what: &str, error: Error| {
        // Anything but the server's own answer may have left the
        // connection unusable.
        let broken = !matches!(error, Error::Server { .. });
        (format!("{what}: {error}"), broken)
    };
    let found = client
        .locate()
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
                    "{} objects are named {name:?}: there must be one",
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
        .and_then(|response| {
            let digest = response
                .attributes
                .iter()
                .find(|attribute| matches!(attribute, Attribute::Digest(_)));
            let changed = response
                .attributes
                .iter()
                .find(|attribute| matches!(attribute, Attribute::LastChangeDate(_)));
            digest
                .or(changed)
                .map(|attribute| format!("{id} {attribute:?}"))
        });
    if kept.is_some() && kept.as_deref() == held {
        return Ok(None);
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
    let fingerprint = kept.unwrap_or_else(|| format!("{id} {}", hex(&openssl::sha::sha256(bytes))));
    if held == Some(fingerprint.as_str()) {
        return Ok(None);
    }
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
        (
            format!("the object named {name:?} is not UTF-8 text"),
            false,
        )
    })?;
    Ok(Some((fingerprint, text)))
}

fn hex(bytes: &[u8]) -> String {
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

/// A policy the store follows, and the guards it is in force in.
struct Followed {
    name: String,
    /// The fingerprint of the version in force.
    fingerprint: String,
    /// The fingerprint of the last invalid version, not reported again.
    rejected: Option<String>,
    /// Why it cannot be had, while it cannot.
    unavailable: Option<String>,
    guards: Vec<Guard>,
}

struct Shared {
    source: Source,
    floor: Option<Policy>,
    when_unavailable: WhenUnavailable,
    followed: Mutex<Vec<Followed>>,
    listener: Mutex<Option<Listener>>,
}

impl Shared {
    fn followed(&self) -> MutexGuard<'_, Vec<Followed>> {
        self.followed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The policy in `text`, named `name`, under the floor.
    fn read(&self, name: &str, text: &str) -> Result<Policy, PolicyError> {
        let policy = Policy::from_yaml(text)?;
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

    fn refresh(&self) -> Vec<Change> {
        let mut changes = Vec::new();
        let mut followed = self.followed();
        for policy in followed.iter_mut() {
            let change = |kind, message: String| Change {
                policy: policy.name.clone(),
                kind,
                message,
            };
            let change = match self.source.fetch(&policy.name, Some(&policy.fingerprint)) {
                Err(why) => {
                    if policy.unavailable.as_ref() == Some(&why) {
                        continue;
                    }
                    if self.when_unavailable == WhenUnavailable::Refuse {
                        for guard in &policy.guards {
                            guard.set_unavailable(why.clone());
                        }
                    }
                    let kept = match self.when_unavailable {
                        WhenUnavailable::Refuse => "every request is refused until it can",
                        _ => "the last valid one stays in force",
                    };
                    let message = format!("{why}; {kept}");
                    policy.unavailable = Some(why);
                    change(ChangeKind::Unavailable, message)
                }
                Ok(None) => {
                    if policy.unavailable.take().is_none() {
                        continue;
                    }
                    for guard in &policy.guards {
                        guard.set_available();
                    }
                    change(ChangeKind::Available, "unchanged".into())
                }
                Ok(Some((fingerprint, text))) => {
                    if policy.unavailable.take().is_some() {
                        for guard in &policy.guards {
                            guard.set_available();
                        }
                    }
                    if policy.rejected.as_ref() == Some(&fingerprint) {
                        continue;
                    }
                    match self.read(&policy.name, &text) {
                        Ok(read) => {
                            for guard in &policy.guards {
                                guard.set_policy(read.clone());
                            }
                            policy.fingerprint = fingerprint.clone();
                            policy.rejected = None;
                            change(ChangeKind::Applied, format!("fingerprint {fingerprint}"))
                        }
                        Err(error) => {
                            policy.rejected = Some(fingerprint);
                            change(
                                ChangeKind::Invalid,
                                format!("{error}; the previous one stays in force"),
                            )
                        }
                    }
                }
            };
            changes.push(change);
        }
        drop(followed);
        self.tell(&changes);
        changes
    }

    /// Logs `changes` and gives them to the listener, with no lock held.
    fn tell(&self, changes: &[Change]) {
        let listener = self
            .listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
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
            if let Some(listener) = &listener {
                listener(change);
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
    when_unavailable: WhenUnavailable,
}

impl StoreBuilder {
    /// Refreshes every `interval`, on a thread of the store's own. Without
    /// it there is no thread, and the program calls [`Store::refresh`].
    pub fn every(mut self, interval: Duration) -> StoreBuilder {
        self.every = Some(interval);
        self
    }

    /// A local policy whose rules every policy of the store is put under
    /// ([`Policy::under`]): no policy from outside can lower it. A policy
    /// whose recipes break it is invalid.
    pub fn floor(mut self, floor: Policy) -> StoreBuilder {
        self.floor = Some(floor);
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
        let shared = Arc::new(Shared {
            source: self.source,
            floor: self.floor,
            when_unavailable: self.when_unavailable,
            followed: Mutex::new(Vec::new()),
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
                            shared.refresh();
                        }
                    })
                    .expect("a thread for the store");
                (Some(stop), Some(thread))
            }
        };
        Store {
            shared,
            stop,
            thread,
        }
    }
}

/// Policies read from a [`Source`], kept up to date, and put in force in
/// the [`Guard`]s it gives. A guard of a store is a guard like any other:
/// give its [`hook`](Guard::hook) to clients and pools.
///
/// Dropping the store stops its thread; its guards keep the policy they
/// have.
pub struct Store {
    shared: Arc<Shared>,
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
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
            when_unavailable: WhenUnavailable::default(),
        }
    }

    /// A guard that applies the policy `name` as `mode` says, and that the
    /// store keeps up to date. The first guard of a policy reads it now,
    /// and fails if it cannot be had or is invalid; the next ones get the
    /// version in force.
    pub fn guard(&self, name: &str, mode: Mode) -> Result<Guard, StoreError> {
        let mut followed = self.shared.followed();
        if let Some(policy) = followed.iter_mut().find(|policy| policy.name == name) {
            let first = &policy.guards[0];
            let guard = Guard::new((*first.policy()).clone(), mode);
            if let (Some(why), WhenUnavailable::Refuse) =
                (&policy.unavailable, self.shared.when_unavailable)
            {
                guard.set_unavailable(why.clone());
            }
            policy.guards.push(guard.clone());
            return Ok(guard);
        }
        let (fingerprint, text) = self
            .shared
            .source
            .fetch(name, None)
            .map_err(StoreError::Unavailable)?
            .expect("nothing was held");
        let policy = self.shared.read(name, &text).map_err(StoreError::Invalid)?;
        let guard = Guard::new(policy, mode);
        followed.push(Followed {
            name: name.to_string(),
            fingerprint: fingerprint.clone(),
            rejected: None,
            unavailable: None,
            guards: vec![guard.clone()],
        });
        drop(followed);
        self.shared.tell(&[Change {
            policy: name.to_string(),
            kind: ChangeKind::Applied,
            message: format!("fingerprint {fingerprint}"),
        }]);
        Ok(guard)
    }

    /// Reads again every policy a guard was given for, and puts in force
    /// what changed and is valid. Returns what happened, as
    /// [`on_change`](Store::on_change) is told; nothing for a policy that
    /// did not change.
    pub fn refresh(&self) -> Vec<Change> {
        self.shared.refresh()
    }

    /// Calls `listener` with every [`Change`], besides the log line
    /// ([`LOG_TARGET`]). It is called on the thread that refreshes, with
    /// no lock of the store held.
    pub fn on_change(&self, listener: impl Fn(&Change) + Send + Sync + 'static) {
        *self
            .shared
            .listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(listener));
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
