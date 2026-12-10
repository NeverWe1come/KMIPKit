//! Requests that do not block the caller: the asynchronous client of
//! `kmipkit`, for a language that has no futures.
//!
//! An asynchronous pool has one thread of its own, on which every request
//! in flight advances, however many there are. A request is given with a
//! function, and the function is called on that thread when the answer
//! arrives; the call that gave it returns at once.

use std::ffi::{c_char, c_void};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use kmipkit::Error;
use kmipkit::aio::Pool;
use kmipkit::protocol::operations::{Operation, Response};
use kmipkit::ttlv::Ttlv;
use tokio::runtime::{Builder, Handle};
use tokio::sync::oneshot;

use crate::batch::{self, kmip_batch, kmip_batch_results};
use crate::client::{self, kmip_options};
use crate::convert::Context;
use crate::item::kmip_item;
use crate::memory::kmip_owner;
use crate::operations::{self, Asked, Structure, Visitor, kmip_call};
use crate::status::{Failure, KMIP_STATUS_OK, guard, kmip_error, kmip_status};

/// Called when a request is answered, on the thread of the pool, with the
/// `user` given with the request: `status` says how it went; if it went
/// well `response` points to the response structure of the operation (a
/// `const kmip_item *`, the payload, for `kmip_async_send_raw`), and if
/// not `error` has the details. Both live only during the call: what is
/// to be kept is copied (`kmip_item_clone` for a payload,
/// `kmip_error_clone` for the error), and nothing is freed. A response
/// structure has its `size` set by the library. `user` must stay valid
/// until the function has been called.
pub type kmip_completion =
    Option<unsafe extern "C" fn(*mut c_void, kmip_status, *const c_void, *const kmip_error)>;

/// Called when a batch is answered, on the thread of the pool. `results`
/// lives only during the call; the response structures got from it with
/// `kmip_batch_get` are freed as always.
pub type kmip_batch_completion = Option<
    unsafe extern "C" fn(*mut c_void, kmip_status, *const kmip_batch_results, *const kmip_error),
>;

/// How many requests are in flight, and a way to wait until none is.
#[derive(Default)]
struct InFlight {
    count: Mutex<usize>,
    none: Condvar,
}

impl InFlight {
    fn count(&self) -> std::sync::MutexGuard<'_, usize> {
        self.count
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn one_more(self: &Arc<Self>) -> Flight {
        *self.count() += 1;
        Flight(Arc::clone(self))
    }

    fn wait_for_none(&self) {
        let mut count = self.count();
        while *count != 0 {
            count = self
                .none
                .wait(count)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

/// One request in flight: counted while it lives.
struct Flight(Arc<InFlight>);

impl Drop for Flight {
    fn drop(&mut self) {
        *self.0.count() -= 1;
        self.0.none.notify_all();
    }
}

/// Connections to one server for requests that do not block. Can be used
/// by several threads at once.
pub struct kmip_async_pool {
    pool: Pool,
    context: Context,
    runtime: Handle,
    in_flight: Arc<InFlight>,
    /// Dropping it stops the thread.
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

/// What a completion function needs to be called from the pool's thread.
struct Completion<F> {
    function: F,
    user: *mut c_void,
}

// SAFETY: the header asks for a function, and a `user`, that can be used
// from the thread of the pool.
unsafe impl<F> Send for Completion<F> {}

/// The status and the details of what did not work.
fn failed(failure: Failure) -> (kmip_status, Option<kmip_error>) {
    let mut details: *mut kmip_error = std::ptr::null_mut();
    let status = guard(&mut details, || Err(failure));
    // SAFETY: `guard` just made it.
    (
        status,
        (!details.is_null()).then(|| *unsafe { Box::from_raw(details) }),
    )
}

type Callback = unsafe extern "C" fn(*mut c_void, kmip_status, *const c_void, *const kmip_error);

impl Completion<Callback> {
    fn fail(self, failure: Failure) {
        let (status, details) = failed(failure);
        let details = details.as_ref().map_or(std::ptr::null(), |details| details);
        // SAFETY: the function the caller gave, with the user it gave.
        unsafe { (self.function)(self.user, status, std::ptr::null(), details) };
    }

    fn complete<Rs: Structure>(self, result: Result<Rs::Rust, Error>, context: Context) {
        let mut owner = kmip_owner::default();
        let mut structure = Rs::empty();
        let written = result
            .map_err(Failure::from)
            .and_then(|response| structure.write(&response, &mut owner, context));
        match written {
            // SAFETY: the function the caller gave, with the user it gave;
            // the structure and its owner live until it returns.
            Ok(()) => unsafe {
                let response: *const Rs = &structure;
                (self.function)(self.user, KMIP_STATUS_OK, response.cast(), std::ptr::null());
            },
            Err(failure) => self.fail(failure),
        }
    }

    fn complete_raw(self, result: Result<Ttlv, Error>) {
        match result {
            // SAFETY: the function the caller gave, with the user it gave;
            // the payload lives until it returns.
            Ok(payload) => unsafe {
                let payload: *const kmip_item = &payload;
                (self.function)(self.user, KMIP_STATUS_OK, payload.cast(), std::ptr::null());
            },
            Err(error) => self.fail(Failure::from(error)),
        }
    }
}

fn pool<'a>(pool: *const kmip_async_pool) -> Result<&'a kmip_async_pool, Failure> {
    // SAFETY: null or a pool this library returned (kmipkit.h).
    unsafe { pool.as_ref() }.ok_or_else(|| Failure::argument("pool is required"))
}

/// An asynchronous pool of at most `size` connections, with its thread.
/// The first connection is opened now, to agree with the server on the
/// version of KMIP: if the server cannot be reached, this is what fails.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_new(
    options: *const kmip_options,
    size: usize,
    pool_out: *mut *mut kmip_async_pool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if size == 0 {
            return Err(Failure::argument("a pool has at least one connection"));
        }
        if pool_out.is_null() {
            return Err(Failure::argument("pool is required"));
        }
        // SAFETY: the caller's promise (kmipkit.h).
        let builder = unsafe { client::builder(options) }?;
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| Failure::argument(format!("cannot start the pool: {error}")))?;
        let handle = runtime.handle().clone();
        let (stop, stopped) = oneshot::channel::<()>();
        let thread = thread::Builder::new()
            .name("kmipkit-async".into())
            .spawn(move || {
                // Until the pool is freed; an error is the sender dropped.
                let _ = runtime.block_on(stopped);
            })
            .map_err(|error| Failure::argument(format!("cannot start the pool: {error}")))?;

        let connections = builder.pool_async(size);
        let (answer, asked) = std::sync::mpsc::channel();
        let first = connections.clone();
        handle.spawn(async move {
            let version = first.get().await.map(|client| client.version());
            let _ = answer.send(version);
        });
        let version = asked
            .recv()
            .map_err(|_| Failure::argument("the pool's thread stopped"))??;
        let made = kmip_async_pool {
            pool: connections,
            context: Context { version },
            runtime: handle,
            in_flight: Arc::default(),
            stop: Some(stop),
            thread: Some(thread),
        };
        // SAFETY: the caller gave a place for one pointer.
        unsafe { pool_out.write(Box::into_raw(Box::new(made))) };
        Ok(())
    })
}

/// The version of KMIP the pool speaks (`KMIP_VERSION_*`); 0 if it is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_version(pool_pointer: *const kmip_async_pool) -> u32 {
    pool(pool_pointer).map_or(0, |pool| client::version_number(pool.context.version))
}

/// How many requests and batches sent with this pool are not finished: a
/// request counts from the moment it is sent until its completion function
/// has returned, not until its answer arrives. A program that waits in its
/// own way for the completion function (a condition variable, a future that
/// the function completes) can therefore resume while the count still
/// includes that request; it drops right after the function returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_in_flight(pool_pointer: *const kmip_async_pool) -> usize {
    pool(pool_pointer).map_or(0, |pool| *pool.in_flight.count())
}

/// How many connections the pool may have open at once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_size(pool_pointer: *const kmip_async_pool) -> usize {
    pool(pool_pointer).map_or(0, |pool| pool.pool.size())
}

/// How many connections are open and waiting to be used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_idle(pool_pointer: *const kmip_async_pool) -> usize {
    pool(pool_pointer).map_or(0, |pool| pool.pool.idle())
}

/// Waits until every request given has been answered and its function has
/// returned, closes the connections and stops the thread. Not to be called
/// from a completion function. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_pool_free(pool: *mut kmip_async_pool) {
    if pool.is_null() {
        return;
    }
    // SAFETY: a pool this library returned, freed once (kmipkit.h).
    let mut pool = unsafe { Box::from_raw(pool) };
    pool.in_flight.wait_for_none();
    drop(pool.stop.take());
    if let Some(thread) = pool.thread.take() {
        let _ = thread.join();
    }
}

struct Launch<'a> {
    pool: &'a kmip_async_pool,
    request: *const c_void,
    call: *const kmip_call,
    completion: Completion<Callback>,
    /// The payload as the server sent it, not the response structure.
    raw: bool,
}

impl Visitor for Launch<'_> {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        let context = self.pool.context;
        // SAFETY: the structure is the one of the operation (kmipkit.h).
        let (request, call) =
            unsafe { operations::called::<Rq>(self.request, self.call, context) }?;
        let (connections, completion) = (self.pool.pool.clone(), self.completion);
        let flight = self.pool.in_flight.one_more();
        let raw = self.raw;
        self.pool.runtime.spawn(async move {
            if raw {
                let result = async {
                    let mut client = connections.get().await?;
                    client.send_raw(&request, &call.options).await
                };
                completion.complete_raw(result.await);
            } else {
                let result = async {
                    let mut client = connections.get().await?;
                    client.send_with(&request, &call.options).await
                };
                completion.complete::<Rs>(result.await, context);
            }
            drop(flight);
        });
        Ok(())
    }
}

/// Sends the operation `operation` with its request structure without
/// waiting: returns once the request is read, and `completion` is called
/// with `user` on the thread of the pool when the answer arrives. If this
/// call itself fails (a request the library cannot read, no `completion`),
/// nothing is queued nor sent and `completion` is never called. The typed
/// `kmip_async_<operation>` functions of the header call this.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_send(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        kmip_async_send_with(
            pool_pointer,
            operation,
            request,
            std::ptr::null(),
            completion,
            user,
            error,
        )
    }
}

/// `kmip_async_send` with what a request is sent with besides its own
/// fields (`kmip_send_with`). `call` null is `kmip_async_send`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_send_with(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        launch(
            pool_pointer,
            operation,
            request,
            call,
            completion,
            user,
            false,
            error,
        )
    }
}

/// `kmip_send_raw` without waiting: sends a request as
/// `kmip_async_send_with` does, and `completion` receives the payload of
/// the response as the server sent it, without reading it, as its
/// `response`: a `const kmip_item *` (a *Response Payload* item with its
/// fields) that lives only during the call; `kmip_item_clone` keeps it.
/// Nothing is taken out of the payload or rewritten:
/// `KMIP_UNREADABLE_ATTRIBUTES_KEEP` does not set attributes apart here,
/// whether the call, the pool or its profile says it; the settings of JSON
/// and XML still say how the message is written and read. A refusal of the
/// server is an error as always. `call` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_send_raw(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        launch(
            pool_pointer,
            operation,
            request,
            call,
            completion,
            user,
            true,
            error,
        )
    }
}

/// # Safety
/// As the functions above.
#[allow(clippy::too_many_arguments)]
unsafe fn launch(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    completion: kmip_completion,
    user: *mut c_void,
    raw: bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        operations::dispatch(
            operation,
            Launch {
                pool,
                request,
                call,
                completion: Completion { function, user },
                raw,
            },
        )?
    })
}

struct Asking<'a> {
    pool: &'a kmip_async_pool,
    request: *const c_void,
    call: *const kmip_call,
    asked: Asked,
}

impl Visitor for Asking<'_> {
    type Output = Result<(), Failure>;

    fn visit<Rq, Rs>(self) -> Self::Output
    where
        Rq: Structure,
        Rs: Structure,
        Rq::Rust: Operation<Response = Rs::Rust>,
        Rs::Rust: Response,
    {
        let context = self.pool.context;
        // SAFETY: the structure is the one of the operation (kmipkit.h).
        let (request, call) =
            unsafe { operations::called::<Rq>(self.request, self.call, context) }?;
        let (connections, text) = (self.pool.pool.clone(), self.asked.wants_text());
        let (answer, checked) = std::sync::mpsc::channel();
        // A connection of the pool is what knows how a request is checked,
        // and taking one may have to wait: on the thread of the pool.
        self.pool.runtime.spawn(async move {
            let result = async {
                let client = connections.get().await?;
                let options = &call.options;
                operations::check(
                    text,
                    || client.validate_request(&request, options),
                    || client.preview_request(&request, options),
                )
            };
            let _ = answer.send(result.await);
        });
        let preview = checked
            .recv()
            .map_err(|_| Failure::argument("the pool is stopping"))??;
        self.asked.answer(preview);
        Ok(())
    }
}

/// # Safety
/// As the two functions below.
unsafe fn ask(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    asked: Asked,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let asked = asked.checked()?;
        let pool = pool(pool_pointer)?;
        if Handle::try_current().is_ok() {
            return Err(Failure::argument(
                "not to be called from a completion function: it waits for the thread of the pool",
            ));
        }
        operations::dispatch(
            operation,
            Asking {
                pool,
                request,
                call,
                asked,
            },
        )?
    })
}

/// `kmip_request_validate` for a request that would go through the pool.
/// It waits for a connection of the pool, without sending anything on it:
/// not to be called from a completion function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_request_validate(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        ask(
            pool_pointer,
            operation,
            request,
            call,
            Asked::Validity,
            error,
        )
    }
}

/// `kmip_request_preview` for a request that would go through the pool,
/// with the same condition as `kmip_async_request_validate`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_request_preview(
    pool_pointer: *const kmip_async_pool,
    operation: u32,
    request: *const c_void,
    call: *const kmip_call,
    text: *mut *mut c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promises, passed on.
    unsafe {
        ask(
            pool_pointer,
            operation,
            request,
            call,
            Asked::Preview(text),
            error,
        )
    }
}

/// `kmip_retire` without waiting: revokes the object `unique_identifier`
/// if it is Active, then destroys it, through a connection of the pool. It
/// returns once its arguments are read, and `completion` is called with
/// `user` on the thread of the pool when the last request is answered: if
/// it went well, its `response` is a `const kmip_destroy_response *`, the
/// response to *Destroy*. Retiring is a convenience of this library over
/// standard operations, not an operation of KMIP: it sends the requests
/// `kmip_retire` says, one after the other on one connection, each in a
/// message of its own (so it cannot be a request of a batch). `state` is
/// the object's state as the program knows it (`KMIP_STATE_*`), or 0 to
/// read it from the server. `reason` stays the caller's, and can be freed
/// once this returns.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, nothing is sent and
/// `completion` is never called, if `pool`, `unique_identifier`, `reason`
/// or `completion` is null, or `reason` is not a *Revocation Reason*.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_retire(
    pool_pointer: *const kmip_async_pool,
    unique_identifier: *const c_char,
    reason: *const kmip_item,
    state: u32,
    completion: kmip_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use kmipkit::protocol::Item as _;
    use kmipkit::protocol::attributes::RevocationReason;
    use kmipkit::protocol::{Enumerated, Identifier};
    use kmipkit::spec::Tag;

    use crate::generated::destroy::kmip_destroy_response;

    guard(error, || {
        let pool = pool(pool_pointer)?;
        let function =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        // SAFETY: null or C text (kmipkit.h).
        let id = unsafe { crate::memory::required_text(unique_identifier) }
            .map_err(|failure| failure.at("unique_identifier"))?;
        let reason = crate::item::required(reason).map_err(|failure| failure.at("reason"))?;
        let context = pool.context;
        let reason = RevocationReason::decode(reason, Tag::RevocationReason, context.version)
            .map_err(|_| Failure::argument("reason: not a Revocation Reason"))?;
        let id = Identifier::from(id);
        let completion = Completion { function, user };
        let connections = pool.pool.clone();
        let flight = pool.in_flight.one_more();
        pool.runtime.spawn(async move {
            let result = async {
                let mut client = connections.get().await?;
                let mut call = client.retire(id, reason);
                if state != 0 {
                    call = call.state(Enumerated::from_value(state));
                }
                call.send().await
            };
            completion.complete::<kmip_destroy_response>(result.await, context);
            drop(flight);
        });
        Ok(())
    })
}

/// An empty batch to send through the pool with `kmip_async_batch_send`,
/// filled like any other. Null if `pool` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_batch_new(
    pool_pointer: *const kmip_async_pool,
) -> *mut kmip_batch {
    match pool(pool_pointer) {
        Ok(pool) => Box::into_raw(Box::new(kmip_batch::new(
            std::ptr::null_mut(),
            pool.context,
        ))),
        Err(_) => std::ptr::null_mut(),
    }
}

type BatchCallback =
    unsafe extern "C" fn(*mut c_void, kmip_status, *const kmip_batch_results, *const kmip_error);

/// Sends a batch without waiting; `completion` is called with its results
/// on the thread of the pool. The batch is left empty and can be freed or
/// filled again at once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_async_batch_send(
    pool_pointer: *const kmip_async_pool,
    batch_pointer: *mut kmip_batch,
    completion: kmip_batch_completion,
    user: *mut c_void,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let pool = pool(pool_pointer)?;
        let batch = batch::batch(batch_pointer)?;
        let function: BatchCallback =
            completion.ok_or_else(|| Failure::argument("a completion function is required"))?;
        let completion = Completion { function, user };
        let waiting = std::mem::take(&mut batch.waiting);
        let (on_error, asynchronous) = (batch.on_error, batch.asynchronous);
        let settings = batch.settings;
        let (connections, context) = (pool.pool.clone(), pool.context);
        let flight = pool.in_flight.one_more();
        pool.runtime.spawn(async move {
            let sent = async {
                let mut client = connections.get().await?;
                let mut real = client.batch();
                if let Some(option) = on_error {
                    real = real.on_error(option);
                }
                if let Some(indicator) = asynchronous {
                    real = real.asynchronous(indicator);
                }
                real = real.settings(settings);
                let mut outcomes = Vec::with_capacity(waiting.len());
                for waiting in &waiting {
                    outcomes.push(waiting.add_async(&mut real)?);
                }
                let results = real.send().await?;
                Ok::<_, Error>(kmip_batch_results {
                    results,
                    outcomes,
                    context,
                })
            };
            let completion = completion;
            match sent.await {
                // SAFETY: the function the caller gave, with the user it
                // gave; the results live until it returns.
                Ok(results) => unsafe {
                    (completion.function)(
                        completion.user,
                        KMIP_STATUS_OK,
                        &results,
                        std::ptr::null(),
                    );
                },
                Err(error) => {
                    let (status, details) = failed(Failure::from(error));
                    let details = details.as_ref().map_or(std::ptr::null(), |details| details);
                    // SAFETY: as above.
                    unsafe {
                        (completion.function)(completion.user, status, std::ptr::null(), details);
                    }
                }
            }
            drop(flight);
        });
        Ok(())
    })
}
