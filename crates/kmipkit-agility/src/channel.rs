//! The connection a [`Store`](crate::Store) keeps to a central server
//! ([`Source::central`](crate::Source::central)): the store hands the
//! server its turn (*Set Endpoint Role*) and answers what it sends.

use std::panic::AssertUnwindSafe;
use std::sync::Weak;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::Duration;

use kmipkit::Version;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{NotifyRequest, PutRequest, QueryRequest, QueryResponse};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::spec::ResultReason;

use crate::LOG_TARGET;
use crate::store::{Connect, Pushed, Shared, kept_fingerprint, value_fingerprint};
use crate::yaml::MAX_BYTES;

/// How long a connection must have lasted for the next wait to start again
/// from the shortest.
const HELD: Duration = Duration::from_secs(60);

/// Starts the thread that keeps the connection open, opening it again
/// after a wait between `shortest` and `longest` when it is lost. Dropping
/// the sender returned stops it between connections; while connected, it
/// ends once the store is gone and the server sends anything.
pub(crate) fn start(
    shared: Weak<Shared>,
    connect: Connect,
    (shortest, longest): (Duration, Duration),
) -> Sender<()> {
    let (stop, stopped) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("kmipkit-agility-central".into())
        .spawn(move || {
            let mut wait = shortest;
            let mut again = false;
            while shared.strong_count() > 0 {
                // Back after a loss: what changed meanwhile is read first.
                if std::mem::replace(&mut again, true)
                    && let Some(shared) = shared.upgrade()
                {
                    shared.refresh();
                }
                let mut channel = Channel {
                    shared: shared.clone(),
                    served: false,
                    closed: false,
                };
                let opened = std::time::Instant::now();
                listen(&connect, &mut channel);
                if channel.closed {
                    break;
                }
                // Only a connection that held: one the server closes as
                // soon as it is open is opened again less and less often.
                if channel.served && opened.elapsed() >= HELD {
                    wait = shortest;
                }
                if let Ok(()) | Err(RecvTimeoutError::Disconnected) =
                    stopped.recv_timeout(cut(wait))
                {
                    break;
                }
                wait = (wait * 2).min(longest);
            }
        })
        .expect("a thread for the store's central server");
    stop
}

/// One connection, from opening it to losing it.
fn listen(connect: &Connect, channel: &mut Channel) {
    let mut client = match connect() {
        Ok(client) => client,
        Err(error) => {
            log::warn!(target: LOG_TARGET, "cannot connect to the central server: {error}");
            return;
        }
    };
    match std::panic::catch_unwind(AssertUnwindSafe(|| client.serve(channel))) {
        Ok(Ok(end)) => {
            log::info!(target: LOG_TARGET, "the central server ended the connection ({end:?})")
        }
        Ok(Err(error)) if !channel.closed => {
            log::warn!(target: LOG_TARGET, "the connection to the central server was lost: {error}")
        }
        Ok(Err(_)) => {}
        Err(_) => {
            log::error!(target: LOG_TARGET, "serving the central server panicked; the connection is opened again")
        }
    }
}

/// `wait`, less a random part of up to half of it.
fn cut(wait: Duration) -> Duration {
    let mut random = [0u8; 4];
    if openssl::rand::rand_bytes(&mut random).is_err() {
        return wait;
    }
    let part = f64::from(u32::from_le_bytes(random)) / f64::from(u32::MAX);
    wait.mul_f64(1.0 - part / 2.0)
}

/// What the store answers the server.
struct Channel {
    shared: Weak<Shared>,
    /// The server sent something on this connection.
    served: bool,
    /// The store is gone: the connection ends with the next request.
    closed: bool,
}

impl Channel {
    fn store(&mut self) -> Result<std::sync::Arc<Shared>, Refusal> {
        self.shared.upgrade().ok_or_else(|| {
            self.closed = true;
            Refusal::new(
                ResultReason::PermissionDenied,
                "the program no longer follows policies: its store was dropped",
            )
        })
    }
}

impl Handler for Channel {
    fn on_message(&mut self, _: Version) {
        self.served = true;
    }

    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        let shared = self.store()?;
        let ManagedObject::OpaqueObject(object) = &put.object else {
            return Err(Refusal::new(
                ResultReason::InvalidObjectType,
                "a policy is sent as an Opaque Object",
            ));
        };
        let attributes = put.attributes.as_deref().unwrap_or_default();
        let name = attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::Name(name) => Some(name.value.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                Refusal::new(ResultReason::MissingData, "a policy is sent with its Name")
            })?;
        let bytes = &object.opaque_data_value[..];
        if bytes.len() > MAX_BYTES {
            return Err(Refusal::new(
                ResultReason::InvalidField,
                format!("the policy {name:?} is over {MAX_BYTES} bytes"),
            ));
        }
        let id = put.unique_identifier.to_string();
        let fingerprint =
            kept_fingerprint(&id, attributes).unwrap_or_else(|| value_fingerprint(&id, bytes));
        let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
            Refusal::new(
                ResultReason::InvalidField,
                format!("the policy {name:?} is not UTF-8 text"),
            )
        })?;
        shared
            .pushed(&name, fingerprint, text)
            .map_err(|Pushed::Invalid(why)| Refusal::new(ResultReason::InvalidField, why))
    }

    fn on_notify(&mut self, notify: NotifyRequest) -> Result<(), Refusal> {
        let shared = self.store()?;
        shared.refresh();
        // A version it still applies after reading its set again: kept, as
        // a store with signatures keeps what no signed deprecation took.
        let id = notify.unique_identifier.to_string();
        match shared.holds(&id) {
            Some(name) => Err(Refusal::new(
                ResultReason::PermissionDenied,
                format!(
                    "the policy {name:?} is kept: with signatures, only a signed deprecation takes a policy away"
                ),
            )),
            None => Ok(()),
        }
    }

    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        self.store()?;
        Ok(s2c::default_query(&query, version))
    }
}
