//! How a call says it failed: a status every function returns, and an
//! error object with the details for whoever wants them.

use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use kmipkit::{Error, ErrorKind, protocol, transport};

use crate::memory::{self, kmip_bytes};

/// What a function returns: `0` if it worked, the number of an
/// [`ErrorKind`] if the library failed, or one of the two numbers below.
pub type kmip_status = u32;

/// The call worked.
pub const KMIP_STATUS_OK: u32 = 0;
/// The caller gave something the ABI cannot use: a null pointer where one
/// is required, text that is not UTF-8, a number that names nothing.
pub const KMIP_STATUS_INVALID_ARGUMENT: u32 = 100;
/// A defect of the library: it panicked. Nothing is known about what was
/// sent.
pub const KMIP_STATUS_INTERNAL: u32 = 101;

/// The details of a failure. Freed with `kmip_error_free`.
pub struct kmip_error {
    status: kmip_status,
    message: CString,
    hint: Option<CString>,
    result_status: u32,
    result_reason: u32,
    server_message: Option<CString>,
    correlation_value: Vec<u8>,
    nothing_was_sent: bool,
    connection_failure: bool,
}

/// Why a call of the ABI failed, before it is given to C.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The caller's mistake.
    Argument(String),
    /// The library's answer.
    Library(Error),
}

impl Failure {
    pub(crate) fn argument(message: impl Into<String>) -> Failure {
        Failure::Argument(message.into())
    }

    /// Names the field of the C structure the failure is about.
    pub(crate) fn at(self, field: &str) -> Failure {
        match self {
            Failure::Argument(message) => Failure::Argument(format!("{field}: {message}")),
            library => library,
        }
    }

    fn into_error(self) -> kmip_error {
        match self {
            Failure::Argument(message) => kmip_error::plain(KMIP_STATUS_INVALID_ARGUMENT, &message),
            Failure::Library(error) => kmip_error::of(&error),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        Failure::Library(error)
    }
}

impl From<transport::Error> for Failure {
    fn from(error: transport::Error) -> Failure {
        Failure::Library(Error::Transport(error))
    }
}

/// A structure the caller built that the protocol does not accept.
impl From<protocol::Error> for Failure {
    fn from(error: protocol::Error) -> Failure {
        Failure::Library(Error::InvalidRequest(error))
    }
}

impl kmip_error {
    fn plain(status: kmip_status, message: &str) -> kmip_error {
        kmip_error {
            status,
            message: memory::c_string(message),
            hint: None,
            result_status: 0,
            result_reason: 0,
            server_message: None,
            correlation_value: Vec::new(),
            nothing_was_sent: status == KMIP_STATUS_INVALID_ARGUMENT,
            connection_failure: false,
        }
    }

    pub(crate) fn of(error: &Error) -> kmip_error {
        let kind = error.kind();
        let mut details = kmip_error::plain(kind.code(), &error.to_string());
        details.hint = error.hint().map(|hint| memory::c_string(&hint));
        details.nothing_was_sent = kind.nothing_was_sent();
        details.connection_failure = error.is_connection_failure();
        match error {
            Error::Server {
                status,
                reason,
                message,
            } => {
                details.result_status = status.value();
                details.result_reason = reason.map_or(0, |reason| reason.value());
                details.server_message = message.as_deref().map(memory::c_string);
            }
            Error::Pending(correlation_value) => {
                details.correlation_value = correlation_value.clone();
            }
            _ => {}
        }
        details
    }
}

/// Runs the body of a function of the ABI: turns its failure into a status
/// and an error object, and a panic into `KMIP_STATUS_INTERNAL`, so that nothing
/// unwinds into C.
pub(crate) fn guard(
    error: *mut *mut kmip_error,
    body: impl FnOnce() -> Result<(), Failure>,
) -> kmip_status {
    let details = match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => return KMIP_STATUS_OK,
        Ok(Err(failure)) => failure.into_error(),
        Err(_) => kmip_error::plain(
            KMIP_STATUS_INTERNAL,
            "the library panicked: this is a defect, report it",
        ),
    };
    let status = details.status;
    if !error.is_null() {
        // SAFETY: the caller gave a place to write one pointer (kmipkit.h).
        unsafe { *error = Box::into_raw(Box::new(details)) };
    }
    status
}

/// The same for a function that returns a pointer: null if it failed.
pub(crate) fn guard_pointer<T>(body: impl FnOnce() -> Option<*mut T>) -> *mut T {
    catch_unwind(AssertUnwindSafe(body))
        .ok()
        .flatten()
        .unwrap_or(ptr::null_mut())
}

fn details<'a>(error: *const kmip_error) -> Option<&'a kmip_error> {
    // SAFETY: null, or an error this library returned and nobody freed.
    unsafe { error.as_ref() }
}

fn text(text: Option<&CString>) -> *const c_char {
    text.map_or(ptr::null(), |text| text.as_ptr())
}

/// The status the failed call returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_status(error: *const kmip_error) -> kmip_status {
    details(error).map_or(KMIP_STATUS_OK, |error| error.status)
}

/// What happened, in English.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_message(error: *const kmip_error) -> *const c_char {
    text(details(error).map(|error| &error.message))
}

/// What may fix it, or null if the library has nothing to add.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_hint(error: *const kmip_error) -> *const c_char {
    text(details(error).and_then(|error| error.hint.as_ref()))
}

/// *Result Status* of the server's answer, or 0 if the error is not the
/// server's.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_result_status(error: *const kmip_error) -> u32 {
    details(error).map_or(0, |error| error.result_status)
}

/// *Result Reason* of the server's answer, or 0 if there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_result_reason(error: *const kmip_error) -> u32 {
    details(error).map_or(0, |error| error.result_reason)
}

/// *Result Message* of the server's answer, or null if there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_result_message(error: *const kmip_error) -> *const c_char {
    text(details(error).and_then(|error| error.server_message.as_ref()))
}

/// *Asynchronous Correlation Value* of an operation the server left pending
/// (`KMIP_STATUS_PENDING`): what to give to Poll. Empty otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_correlation_value(error: *const kmip_error) -> kmip_bytes {
    details(error).map_or(kmip_bytes::NONE, |error| {
        kmip_bytes::of(&error.correlation_value)
    })
}

/// Whether it is certain that the server received nothing: the request can
/// be sent again without doing anything twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_nothing_was_sent(error: *const kmip_error) -> bool {
    details(error).is_some_and(|error| error.nothing_was_sent)
}

/// Whether the connection is what failed (and connecting again may help).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_is_connection_failure(error: *const kmip_error) -> bool {
    details(error).is_some_and(|error| error.connection_failure)
}

/// Frees an error. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_free(error: *mut kmip_error) {
    if !error.is_null() {
        // SAFETY: an error this library returned, freed once (kmipkit.h).
        drop(unsafe { Box::from_raw(error) });
    }
}

/// The name of a status (`"TIMEOUT"`, `"SERVER"`...), or null if the number
/// is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_status_name(status: kmip_status) -> *const c_char {
    let name: &'static std::ffi::CStr = match status {
        KMIP_STATUS_OK => c"OK",
        KMIP_STATUS_INVALID_ARGUMENT => c"INVALID_ARGUMENT",
        KMIP_STATUS_INTERNAL => c"INTERNAL",
        _ => match ErrorKind::from_code(status) {
            Some(kind) => return memory::static_text(kind.name()),
            None => return ptr::null(),
        },
    };
    name.as_ptr()
}
