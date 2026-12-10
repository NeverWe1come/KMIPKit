//! Several asynchronous connections to one server, shared between tasks.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::Client;
use crate::Version;
use crate::client::core::{self as client_core, Core};
use crate::client::{CallOptions, ClientBuilder, Error};
use crate::logging::{self, Ids, log_line_of};
use crate::protocol::operations::Operation;

/// Up to a number of asynchronous connections to one server, opened when
/// they are first needed and shared between tasks: what
/// [`Pool`](crate::client::Pool) is for threads.
///
/// An [`aio::Client`](Client) is one connection and serves one request at a
/// time. A program that talks to the server from several tasks gives each
/// of them a clone of the pool (clones share the connections) and takes a
/// client for as long as it needs one:
///
/// ```no_run
/// # async fn example() -> Result<(), kmipkit::Error> {
/// use kmipkit::Client;
///
/// let pool = Client::builder("kms.example.com").pool_async(4);
/// let mut tasks = Vec::new();
/// for _ in 0..8 {
///     let pool = pool.clone();
///     tasks.push(tokio::spawn(async move {
///         let mut client = pool.get().await?; // waits if the four are in use
///         client.create_aes_key(256).send().await?;
///         Ok::<(), kmipkit::Error>(()) // the connection goes back here
///     }));
/// }
/// for task in tasks {
///     task.await.expect("the task ran")?;
/// }
/// # Ok(())
/// # }
/// ```
///
/// Waiting for a connection does not block a thread. The KMIP version is
/// agreed with the server by the first connection, and the others speak it
/// without asking. A connection that fails, or whose call was cancelled, is
/// not thrown away: its client opens another when it is next used.
#[derive(Clone)]
pub struct Pool {
    shared: Arc<Shared>,
}

struct Shared {
    /// The number of the pool, for the logs.
    id: u64,
    builder: ClientBuilder,
    size: usize,
    /// One permit for each client that may be in use at once.
    permits: Arc<Semaphore>,
    state: Mutex<State>,
}

struct State {
    /// The clients nobody is using.
    idle: Vec<Client>,
    /// The version the first connection agreed on.
    version: Option<Version>,
}

/// Closing a pool closes its idle connections; the logs say so.
impl Drop for Shared {
    fn drop(&mut self) {
        let idle = match self.state.get_mut() {
            Ok(state) => state.idle.len(),
            Err(mut poisoned) => poisoned.get_mut().idle.len(),
        };
        log_line_of!(
            info,
            logging::POOL,
            Ids::NONE,
            "pool={} closed, with {idle} idle connections",
            self.id
        );
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // The state is a list and a version: it is consistent even if a
        // task panicked while holding it. It is never held across an await.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Pool {
    /// A pool of at most `size` connections (at least one) made as
    /// `builder` says. None is opened yet.
    pub fn new(builder: ClientBuilder, size: usize) -> Pool {
        let size = size.max(1);
        let id = logging::next_id();
        log_line_of!(
            info,
            logging::POOL,
            Ids::NONE,
            "pool={id} made: up to {size} asynchronous connections to {}:{}",
            builder.host,
            builder.port
        );
        Pool {
            shared: Arc::new(Shared {
                id,
                builder,
                size,
                permits: Arc::new(Semaphore::new(size)),
                state: Mutex::new(State {
                    idle: Vec::new(),
                    version: None,
                }),
            }),
        }
    }

    /// A client of the pool, for this task alone until it is dropped.
    ///
    /// If every connection is in use and the pool is at its size, waits for
    /// one to come back. Fails only if a new connection cannot be opened.
    ///
    /// It waits for as long as it takes unless the builder said otherwise
    /// ([`ClientBuilder::pool_wait`]); then, after that long, it fails with
    /// [`Error::PoolTimeout`].
    pub async fn get(&self) -> Result<PooledClient, Error> {
        let free = Arc::clone(&self.shared.permits).acquire_owned();
        let permit = match self.shared.builder.pool_wait {
            None => free.await,
            Some(wait) => match tokio::time::timeout(wait, free).await {
                Ok(permit) => permit,
                Err(_) => {
                    log_line_of!(
                        warn,
                        logging::POOL,
                        Ids::NONE,
                        "pool={} had no free connection after {}",
                        self.shared.id,
                        logging::Time(wait)
                    );
                    return Err(Error::PoolTimeout { waited: wait });
                }
            },
        }
        .expect("the pool never closes its semaphore");
        let (idle, version) = {
            let mut state = self.shared.state();
            (state.idle.pop(), state.version)
        };
        let client = match idle {
            Some(client) => client,
            None => {
                let builder = self.shared.builder.clone();
                let builder = match version {
                    Some(version) => builder.version(version),
                    None => builder,
                };
                // If this fails the permit is dropped, and whoever waits
                // may open the connection this one could not.
                let client = builder.connect_async().await?;
                self.shared.state().version.get_or_insert(client.version());
                client
            }
        };
        log_line_of!(
            debug,
            logging::POOL,
            Ids::conn(client.core.calls.conn()),
            "pool={} lends this connection",
            self.shared.id
        );
        Ok(PooledClient {
            client: Some(client),
            shared: Arc::clone(&self.shared),
            _permit: permit,
        })
    }

    /// The most connections the pool opens.
    pub fn size(&self) -> usize {
        self.shared.size
    }

    /// How many connections the pool has opened and nobody is using now.
    pub fn idle(&self) -> usize {
        self.shared.state().idle.len()
    }

    /// Checks a request built by hand without sending it, as
    /// [`aio::Client::validate_request`](Client::validate_request) does on
    /// a client of the pool, without taking one: no connection is opened or
    /// waited for, so it does not need to be awaited.
    ///
    /// The request is checked for the KMIP version the pool speaks, as
    /// [`client::Pool::validate_request`](crate::client::Pool::validate_request)
    /// says.
    pub fn validate_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<(), Error> {
        self.core().prepared(request, options).map(drop)
    }

    /// The whole message a client of the pool would send for a request
    /// built by hand, as readable text without the values that may be
    /// secret, after the checks of [`validate_request`](Pool::validate_request).
    /// Nothing is sent, and no connection is opened or waited for.
    pub fn preview_request<O: Operation>(
        &self,
        request: &O,
        options: &CallOptions,
    ) -> Result<String, Error> {
        let core = self.core();
        let tree = core.prepared(request, options)?;
        Ok(core.describe(&tree))
    }

    /// What a client of the pool knows apart from its connection, as the
    /// pool would lend it now.
    fn core(&self) -> Core {
        let version = self.shared.state().version;
        client_core::of_builder(&self.shared.builder, version)
    }
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("aio::Pool")
            .field("size", &self.shared.size)
            .field(
                "in_use",
                &(self.shared.size - self.shared.permits.available_permits()),
            )
            .field("idle", &self.idle())
            .finish()
    }
}

/// An [`aio::Client`](Client) taken from a [`Pool`]: use it like one. It
/// goes back to the pool when dropped.
///
/// What is changed on it (`set_trace`, `add_credential`, `add_vendor`,
/// `set_unreadable_attributes`, `set_settings`) lasts until then: the next
/// to take the connection gets it as the pool's builder says.
///
/// A call on it whose future is dropped before it ends (a timeout,
/// `select!`) costs the connection: the client closes it, and opens another
/// when it is next used. The pool never lends a connection with an exchange
/// half done.
pub struct PooledClient {
    client: Option<Client>,
    shared: Arc<Shared>,
    /// Given back after the client is: fields drop in this order.
    _permit: OwnedSemaphorePermit,
}

impl Deref for PooledClient {
    type Target = Client;

    fn deref(&self) -> &Client {
        self.client.as_ref().expect("present until dropped")
    }
}

impl DerefMut for PooledClient {
    fn deref_mut(&mut self) -> &mut Client {
        self.client.as_mut().expect("present until dropped")
    }
}

impl Drop for PooledClient {
    fn drop(&mut self) {
        if let Some(mut client) = self.client.take() {
            // As the synchronous pool does: what its borrower changed on it
            // does not reach the next one.
            client.core.configure(&mut self.shared.builder.clone());
            self.shared.state().idle.push(client);
        }
    }
}

impl fmt::Debug for PooledClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.deref().fmt(f)
    }
}
