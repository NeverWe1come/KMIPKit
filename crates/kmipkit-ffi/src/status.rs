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
#[derive(Clone)]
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
    not_in_version: bool,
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

/// A failure of a listener or of a connection a server opened: what the
/// client sends goes through `kmipkit::Client`, whose errors come here
/// already as `Error`. A request of the server that is not KMIP in its JSON
/// or XML stays the transport's error, as `Client::serve` keeps it.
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
            not_in_version: false,
        }
    }

    pub(crate) fn of(error: &Error) -> kmip_error {
        let kind = error.kind();
        let mut details = kmip_error::plain(kind.code(), &error.to_string());
        details.hint = error.hint().map(|hint| memory::c_string(&in_c(&hint)));
        details.nothing_was_sent = error.nothing_was_sent();
        details.connection_failure = error.is_connection_failure();
        details.not_in_version = matches!(
            error,
            Error::InvalidRequest(protocol::Error::NotInVersion { .. })
        );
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

/// What the library's hints call by its Rust name, and what the header
/// calls it. The longer names come first: one may contain another.
const NAMES_IN_C: [(&str, &str); 31] = [
    (
        "`.mask_names(MaskNames::Number)`",
        "`mask_names = KMIP_MASK_NAMES_NUMBER` in `kmip_options` or `kmip_call`",
    ),
    (
        "`ClientBuilder::profile`",
        "`profile_product` and `profile_version` of `kmip_options`",
    ),
    (
        "`.unreadable_attributes(UnreadableAttributes::Keep)`",
        "`unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`",
    ),
    (
        "`.enumeration_names(EnumerationNames::Hexadecimal)`",
        "`enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL` in `kmip_options`",
    ),
    (
        "`client.query([QueryFunction::QueryOperations])`",
        "`kmip_query` with `KMIP_QUERY_FUNCTION_QUERY_OPERATIONS`",
    ),
    ("`client.locate()`", "`kmip_locate`"),
    ("`Client::send_raw`", "`kmip_send_raw`"),
    ("`Client::version`", "`kmip_client_version`"),
    ("`Client::poll`", "`kmip_poll`"),
    (
        "`ClientBuilder::credential`",
        "`kmip_client_add_credential`",
    ),
    ("`ClientBuilder::encoding`", "`kmip_options.encoding`"),
    ("`ClientBuilder::https_path`", "`kmip_options.https_path`"),
    ("`ClientBuilder::https`", "`kmip_options.https`"),
    ("`ClientBuilder::pool_wait`", "`kmip_options.pool_wait_ms`"),
    ("`ClientBuilder::retry`", "`kmip_options.retry`"),
    ("`ClientBuilder::trace`", "`kmip_options.trace`"),
    ("`ClientBuilder::vendor`", "`kmip_options.vendors`"),
    ("`ClientBuilder::versions`", "`kmip_options.versions`"),
    ("`ClientBuilder::version`", "`kmip_options.versions`"),
    (
        "`TlsConfig::identity_files`",
        "`certificate_file` and `key_file` of `kmip_options`",
    ),
    ("`TlsConfig::timeout`", "`kmip_options.timeout_ms`"),
    (
        "`TlsConfig::key_passphrase`",
        "`kmip_options.key_passphrase`",
    ),
    (
        "`ListenerConfig::key_passphrase`",
        "`kmip_listener_options.key_passphrase`",
    ),
    (
        "`ListenerConfig::accept_timeout`",
        "`kmip_listener_options.accept_timeout_ms`",
    ),
    ("`Listener::close`", "`kmip_listener_close`"),
    ("`TlsConfig`", "`kmip_options`"),
    ("`identity_files`", "`certificate_file` and `key_file`"),
    ("`max_delay`", "`max_delay_ms`"),
    ("`kmipkit::vendors`", "`kmip_options.vendors`"),
    ("`unread_attributes`", "`unread_attributes`"),
    ("`locate`", "`kmip_locate`"),
];

/// A hint of the library with the names a C program knows.
pub(crate) fn in_c(hint: &str) -> String {
    let mut hint = hint.to_string();
    for (rust, c) in NAMES_IN_C {
        hint = hint.replace(rust, c);
    }
    // A profile: `profiles::cosmian_kms("5.30.0")` is the product and the
    // version a C program gives.
    for table in kmipkit::profiles::ALL {
        for version in table.versions {
            let rust = format!("`profiles::{}(\"{version}\")`", table.name);
            let c = format!("`\"{}\"` and `\"{version}\"`", table.product);
            hint = hint.replace(&rust, &c);
        }
    }
    hint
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

/// Whether the request was refused by the library because something it
/// uses (a field, an attribute, a value) does not exist in the version of
/// KMIP the connection speaks: a `KMIP_STATUS_INVALID_REQUEST` that another
/// version of the protocol would not give.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_is_not_in_version(error: *const kmip_error) -> bool {
    details(error).is_some_and(|details| details.not_in_version)
}

/// A copy of an error, to keep one that is only lent (the one a completion
/// function receives). For the caller to free with `kmip_error_free`. Null
/// if `error` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_error_clone(error: *const kmip_error) -> *mut kmip_error {
    guard_pointer(|| Some(Box::into_raw(Box::new(details(error)?.clone()))))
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

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use kmipkit::spec::{ResultReason, ResultStatus};

    use super::*;

    /// What a C program reads names the header, not the Rust behind it.
    #[test]
    fn hints_name_what_the_header_has() {
        let refused = |reason: ResultReason| Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: Some(reason.into()),
            message: None,
        };
        let failures = [
            refused(ResultReason::OperationNotSupported),
            refused(ResultReason::ItemNotFound),
            refused(ResultReason::AuthenticationNotSuccessful),
            refused(ResultReason::PermissionDenied),
            refused(ResultReason::InvalidMessage),
            refused(ResultReason::GeneralFailure),
            Error::Pending(vec![1]),
            Error::PoolTimeout {
                waited: Duration::from_secs(1),
            },
            Error::Transport(transport::Error::Configuration("no file".into())),
            Error::Transport(transport::Error::Io(io::ErrorKind::TimedOut.into())),
            Error::Transport(transport::Error::Io(io::ErrorKind::UnexpectedEof.into())),
            Error::Transport(transport::Error::Io(
                io::ErrorKind::ConnectionRefused.into(),
            )),
            Error::Transport(transport::Error::Io(io::ErrorKind::NotFound.into())),
            Error::Transport(transport::Error::Configuration(
                "the private key is encrypted and no passphrase was given for it".into(),
            )),
            Error::Transport(transport::Error::Configuration(
                "cannot decrypt the private key with the passphrase: bad decrypt".into(),
            )),
            Error::Transport(transport::Error::ListenerClosed),
            unreadable_text(),
        ];
        let mut hints = 0;
        for failure in failures {
            let Some(hint) = kmip_error::of(&failure).hint else {
                continue;
            };
            let hint = hint.to_string_lossy().into_owned();
            hints += 1;
            for rust in [
                "::",
                "client.",
                "ClientBuilder",
                "TlsConfig",
                "ListenerConfig",
                "kmipkit",
            ] {
                assert!(!hint.contains(rust), "{rust} in: {hint}");
            }
        }
        assert!(hints >= 13, "{hints} hints");
    }

    fn unreadable_text() -> Error {
        Error::DecodeText {
            encoding: kmipkit::transport::Encoding::Json,
            error: kmipkit::codec::Error::new("ResponseMessage/BatchItem/Operation", "unknown"),
        }
    }

    /// The hint of an answer that is not KMIP in JSON or XML names what C
    /// has for the raw send, the profile and the encoding.
    #[test]
    fn the_hint_of_an_unreadable_text_says_what_c_does() {
        let hint = kmip_error::of(&unreadable_text()).hint.unwrap();
        let hint = hint.to_string_lossy();
        for c in [
            "`kmip_send_raw`",
            "`profile_product` and `profile_version` of `kmip_options`",
            "`\"Cosmian KMS\"` and `\"5.30.0\"`",
            "`kmip_options.encoding`",
            "`kmip_options.versions`",
        ] {
            assert!(hint.contains(c), "{c} in: {hint}");
        }
    }

    /// A connection refused, or a host without an address: nothing left.
    #[test]
    fn a_connection_that_never_opened_sent_nothing() {
        for kind in [io::ErrorKind::ConnectionRefused, io::ErrorKind::NotFound] {
            let error = kmip_error::of(&Error::Transport(transport::Error::Io(kind.into())));
            assert!(error.nothing_was_sent, "{kind:?}");
            assert!(error.connection_failure, "{kind:?}");
        }
        let lost = Error::Transport(transport::Error::Io(io::ErrorKind::ConnectionReset.into()));
        assert!(!kmip_error::of(&lost).nothing_was_sent);
    }
}
