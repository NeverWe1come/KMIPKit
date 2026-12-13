//! The C ABI of `kmipkit-agility`: policies, the guard and its hook, keys
//! made by recipe, behind the header `include/kmipkit_agility.h`.
//!
//! A library of its own, next to the core's (`kmipkit_c`): what passes
//! between them is a request message in TTLV and a verdict, never a type of
//! either (decision 0036). A C program links both; the hook that joins them
//! (`kmip_agility_hook`) and `kmip_agility_create_key` are `static inline`
//! in the header, written with the core's functions.
//!
//! # Safety
//!
//! Every `extern "C"` function trusts the caller to keep the rules of the
//! header: a pointer is null (where the header allows it) or points to what
//! the header says, alive for the whole call; text ends with a zero byte;
//! an object is not used after it is freed.

#![allow(non_camel_case_types)]
// The safety contract of each function is the header's, stated once above.
#![allow(clippy::missing_safety_doc)]

pub mod central;
pub mod store;

use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, PoisonError, RwLock};

use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::spec::{Enumeration, Tag};
use kmipkit_agility::{
    Finding, FindingKind, Guard, KeyRequest, Mode, Policy, PolicyError, PolicyTag, SigningKey,
    TrustedKey,
};

/// A status: `0` for success, else what went wrong (the header's
/// `KMIP_STATUS_*` and `KMIP_AGILITY_STATUS_*`).
pub type kmip_status = u32;

const OK: kmip_status = 0;
const INVALID_ARGUMENT: kmip_status = 100;
const INTERNAL: kmip_status = 101;
const INVALID_REQUEST: kmip_status = 5;
const INVALID_POLICY: kmip_status = 120;
const IO: kmip_status = 121;
const SIGNATURE: kmip_status = 122;

// ---- errors ----

/// What went wrong in a call (`kmip_agility_error`).
pub struct kmip_agility_error {
    status: kmip_status,
    message: CString,
    line: usize,
    column: usize,
    key: CString,
}

fn text(value: impl Into<Vec<u8>>) -> CString {
    let mut bytes: Vec<u8> = value.into();
    bytes.retain(|byte| *byte != 0);
    CString::new(bytes).unwrap_or_default()
}

/// A failure, as the caller receives it.
struct Failure {
    status: kmip_status,
    message: String,
    line: usize,
    column: usize,
    key: String,
}

impl Failure {
    fn new(status: kmip_status, message: impl Into<String>) -> Failure {
        Failure {
            status,
            message: message.into(),
            line: 0,
            column: 0,
            key: String::new(),
        }
    }

    fn argument(message: impl Into<String>) -> Failure {
        Failure::new(INVALID_ARGUMENT, message)
    }
}

impl From<PolicyError> for Failure {
    fn from(error: PolicyError) -> Failure {
        match error {
            PolicyError::Invalid(problem) => Failure {
                status: INVALID_POLICY,
                message: PolicyError::Invalid(problem.clone()).to_string(),
                line: problem.line,
                column: problem.column,
                key: problem.key,
            },
            other => Failure::new(IO, other.to_string()),
        }
    }
}

impl From<kmipkit::Error> for Failure {
    fn from(error: kmipkit::Error) -> Failure {
        Failure::new(error.kind().code(), error.to_string())
    }
}

/// Runs `body`, turning a failure or a panic into a status and an error.
fn call(
    error: *mut *mut kmip_agility_error,
    body: impl FnOnce() -> Result<(), Failure>,
) -> kmip_status {
    let failure = match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => return OK,
        Ok(Err(failure)) => failure,
        Err(_) => Failure::new(
            INTERNAL,
            "kmipkit-agility: a defect of the library (it panicked)",
        ),
    };
    let status = failure.status;
    if !error.is_null() {
        let boxed = Box::new(kmip_agility_error {
            status,
            message: text(failure.message),
            line: failure.line,
            column: failure.column,
            key: text(failure.key),
        });
        // SAFETY: the header says `error` is null or points to a pointer.
        unsafe { *error = Box::into_raw(boxed) };
    }
    status
}

/// The text at `pointer`, which must not be null.
unsafe fn str_at<'a>(pointer: *const c_char, what: &str) -> Result<&'a str, Failure> {
    if pointer.is_null() {
        return Err(Failure::argument(format!("{what} is null")));
    }
    // SAFETY: not null, and the header says it ends with a zero byte.
    unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map_err(|_| Failure::argument(format!("{what} is not UTF-8")))
}

/// The bytes at `data`, `len` of them; null only with `len` 0.
unsafe fn bytes_at<'a>(data: *const u8, len: usize, what: &str) -> Result<&'a [u8], Failure> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err(Failure::argument(format!("{what} is null")));
    }
    // SAFETY: the header says `data` has `len` bytes.
    Ok(unsafe { std::slice::from_raw_parts(data, len) })
}

fn required<T>(pointer: *mut T, what: &str) -> Result<(), Failure> {
    if pointer.is_null() {
        Err(Failure::argument(format!("{what} is null")))
    } else {
        Ok(())
    }
}

/// The status of a failed call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_status(
    error: *const kmip_agility_error,
) -> kmip_status {
    // SAFETY: null or an error of this library.
    unsafe { error.as_ref() }.map_or(OK, |error| error.status)
}

/// What happened, in English.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_message(
    error: *const kmip_agility_error,
) -> *const c_char {
    // SAFETY: null or an error of this library.
    unsafe { error.as_ref() }.map_or(ptr::null(), |error| error.message.as_ptr())
}

/// The line of the policy the problem is on, from 1; 0 if none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_line(error: *const kmip_agility_error) -> usize {
    // SAFETY: null or an error of this library.
    unsafe { error.as_ref() }.map_or(0, |error| error.line)
}

/// The column of the problem, from 1; 0 if none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_column(error: *const kmip_agility_error) -> usize {
    // SAFETY: null or an error of this library.
    unsafe { error.as_ref() }.map_or(0, |error| error.column)
}

/// The key of the policy the problem is in (`rules[2].allow`), or "".
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_key(error: *const kmip_agility_error) -> *const c_char {
    // SAFETY: null or an error of this library.
    unsafe { error.as_ref() }.map_or(ptr::null(), |error| error.key.as_ptr())
}

/// Frees an error. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_free(error: *mut kmip_agility_error) {
    if !error.is_null() {
        // SAFETY: an error this library made, not freed before.
        drop(unsafe { Box::from_raw(error) });
    }
}

/// Frees text this library returned as `char *`. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_string_free(text: *mut c_char) {
    if !text.is_null() {
        // SAFETY: text this library made with `CString::into_raw`.
        drop(unsafe { CString::from_raw(text) });
    }
}

// ---- policies ----

/// A policy, read and checked (`kmip_agility_policy`).
pub struct kmip_agility_policy {
    policy: Arc<Policy>,
    name: CString,
    version: CString,
    recipes: Vec<CString>,
}

impl kmip_agility_policy {
    fn of(policy: Arc<Policy>) -> *mut kmip_agility_policy {
        Box::into_raw(Box::new(kmip_agility_policy {
            name: text(policy.name()),
            version: text(policy.version()),
            recipes: policy
                .recipes()
                .iter()
                .map(|recipe| text(recipe.name()))
                .collect(),
            policy,
        }))
    }
}

fn give_policy(
    policy: Result<Policy, PolicyError>,
    out: *mut *mut kmip_agility_policy,
) -> Result<(), Failure> {
    let policy = policy?;
    // SAFETY: checked not null by the caller of this function.
    unsafe { *out = kmip_agility_policy::of(Arc::new(policy)) };
    Ok(())
}

/// Reads and checks the policy in `text`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_from_yaml(
    text: *const c_char,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `text`.
        let yaml = unsafe { str_at(text, "text") }?;
        give_policy(Policy::from_yaml(yaml), out)
    })
}

/// Reads and checks the policy in the file at `path`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_from_file(
    path: *const c_char,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `path`.
        let path = unsafe { str_at(path, "path") }?;
        give_policy(Policy::from_file(path), out)
    })
}

/// Reads and checks the policy in `text`, signed by one of `keys`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_from_signed_yaml(
    text: *const c_char,
    keys: *const *const kmip_agility_trusted_key,
    count: usize,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `text` and `keys`.
        let yaml = unsafe { str_at(text, "text") }?;
        let keys = unsafe { trusted(keys, count) }?;
        give_policy(Policy::from_signed_yaml(yaml, &keys), out)
    })
}

/// The keys of an array of `count` trusted keys.
unsafe fn trusted(
    keys: *const *const kmip_agility_trusted_key,
    count: usize,
) -> Result<Vec<TrustedKey>, Failure> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if keys.is_null() {
        return Err(Failure::argument("keys is null"));
    }
    // SAFETY: the header says `keys` has `count` pointers.
    let pointers = unsafe { std::slice::from_raw_parts(keys, count) };
    pointers
        .iter()
        .map(|key| {
            // SAFETY: null or a key of this library.
            unsafe { key.as_ref() }
                .map(|key| key.key.clone())
                .ok_or_else(|| Failure::argument("a key of keys is null"))
        })
        .collect()
}

/// Its `name`. Null if `policy` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_name(
    policy: *const kmip_agility_policy,
) -> *const c_char {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }.map_or(ptr::null(), |policy| policy.name.as_ptr())
}

/// Its version: the first 16 hexadecimal digits of the SHA-256 of its text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_version(
    policy: *const kmip_agility_policy,
) -> *const c_char {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }.map_or(ptr::null(), |policy| policy.version.as_ptr())
}

/// Its `serial`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_serial(policy: *const kmip_agility_policy) -> u64 {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }.map_or(0, |policy| policy.policy.serial())
}

/// Whether it says `deprecated: true`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_deprecated(
    policy: *const kmip_agility_policy,
) -> bool {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }.is_some_and(|policy| policy.policy.deprecated())
}

/// How many recipes it has.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_recipe_count(
    policy: *const kmip_agility_policy,
) -> usize {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }.map_or(0, |policy| policy.recipes.len())
}

/// The name of its recipe `index`; null past the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_recipe_name(
    policy: *const kmip_agility_policy,
    index: usize,
) -> *const c_char {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }
        .and_then(|policy| policy.recipes.get(index))
        .map_or(ptr::null(), |name| name.as_ptr())
}

/// A copy of `policy`, for the caller to free; null for null. A policy is
/// not changed once read: the copy shares it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_clone(
    policy: *const kmip_agility_policy,
) -> *mut kmip_agility_policy {
    // SAFETY: null or a policy of this library.
    match unsafe { policy.as_ref() } {
        Some(policy) => kmip_agility_policy::of(Arc::clone(&policy.policy)),
        None => ptr::null_mut(),
    }
}

/// Frees a policy. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_policy_free(policy: *mut kmip_agility_policy) {
    if !policy.is_null() {
        // SAFETY: a policy this library made, not freed before.
        drop(unsafe { Box::from_raw(policy) });
    }
}

// ---- keys ----

/// A private key that signs policies (`kmip_agility_signing_key`).
pub struct kmip_agility_signing_key {
    key: SigningKey,
}

/// A public key a signed policy is checked with (`kmip_agility_trusted_key`).
pub struct kmip_agility_trusted_key {
    key: TrustedKey,
}

/// A private key, in PEM.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_signing_key_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut kmip_agility_signing_key,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `pem`.
        let pem = unsafe { bytes_at(pem, len, "pem") }?;
        let key =
            SigningKey::from_pem(pem).map_err(|why| Failure::new(SIGNATURE, why.to_string()))?;
        // SAFETY: checked not null.
        unsafe { *out = Box::into_raw(Box::new(kmip_agility_signing_key { key })) };
        Ok(())
    })
}

/// `text` with its signature as the last line, for the caller to free
/// with `kmip_agility_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_signing_key_sign(
    key: *const kmip_agility_signing_key,
    text_in: *const c_char,
    signed: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(signed, "signed")?;
        // SAFETY: null or a key of this library.
        let key = unsafe { key.as_ref() }.ok_or_else(|| Failure::argument("key is null"))?;
        // SAFETY: the header's contract for `text`.
        let yaml = unsafe { str_at(text_in, "text") }?;
        let result = key
            .key
            .sign(yaml)
            .map_err(|why| Failure::new(SIGNATURE, why.to_string()))?;
        // SAFETY: checked not null.
        unsafe { *signed = text(result).into_raw() };
        Ok(())
    })
}

/// Frees a signing key. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_signing_key_free(key: *mut kmip_agility_signing_key) {
    if !key.is_null() {
        // SAFETY: a key this library made, not freed before.
        drop(unsafe { Box::from_raw(key) });
    }
}

/// A public key, in PEM.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_trusted_key_from_pem(
    pem: *const u8,
    len: usize,
    out: *mut *mut kmip_agility_trusted_key,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `pem`.
        let pem = unsafe { bytes_at(pem, len, "pem") }?;
        let key =
            TrustedKey::from_pem(pem).map_err(|why| Failure::new(SIGNATURE, why.to_string()))?;
        // SAFETY: checked not null.
        unsafe { *out = Box::into_raw(Box::new(kmip_agility_trusted_key { key })) };
        Ok(())
    })
}

/// Frees a trusted key. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_trusted_key_free(key: *mut kmip_agility_trusted_key) {
    if !key.is_null() {
        // SAFETY: a key this library made, not freed before.
        drop(unsafe { Box::from_raw(key) });
    }
}

// ---- the guard ----

/// A guard: policies applied to every request of a client
/// (`kmip_agility_guard`).
pub struct kmip_agility_guard {
    guard: Guard,
    listener: Slot<kmip_agility_finding_listener>,
}

impl kmip_agility_guard {
    pub(crate) fn of(guard: Guard) -> *mut kmip_agility_guard {
        Box::into_raw(Box::new(kmip_agility_guard {
            guard,
            listener: Slot::default(),
        }))
    }
}

impl Drop for kmip_agility_guard {
    fn drop(&mut self) {
        // Waits for a call in progress on another thread: the caller may free
        // its `user` once this returns.
        self.listener.set(None, ptr::null_mut());
    }
}

/// A listener of the caller's and its pointer. The library calls it under a
/// read lock, and changing it takes the write lock: once a change returns,
/// no call of the old one is left on any thread. So a listener must not
/// change its own slot, nor free what holds it.
pub(crate) struct Slot<F>(Arc<RwLock<Option<(F, User)>>>);

impl<F> Default for Slot<F> {
    fn default() -> Self {
        Slot(Arc::new(RwLock::new(None)))
    }
}

impl<F> Clone for Slot<F> {
    fn clone(&self) -> Self {
        Slot(Arc::clone(&self.0))
    }
}

impl<F: Copy> Slot<Option<F>> {
    /// Puts `listener` (null: none) with `user`, once no call is in progress.
    pub(crate) fn set(&self, listener: Option<F>, user: *mut c_void) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) =
            listener.map(|listener| (Some(listener), User(user)));
    }

    /// Calls `call` with the listener and its pointer, if there is one.
    pub(crate) fn with(&self, call: impl FnOnce(F, *mut c_void)) {
        let held = self.0.read().unwrap_or_else(PoisonError::into_inner);
        if let Some((Some(listener), user)) = held.as_ref() {
            call(*listener, user.0);
        }
    }
}

fn mode_of(number: u32) -> Result<Mode, Failure> {
    match number {
        0 => Ok(Mode::Off),
        1 => Ok(Mode::Warn),
        2 => Ok(Mode::Enforce),
        _ => Err(Failure::argument(format!(
            "{number} is not a KMIP_AGILITY_MODE_*"
        ))),
    }
}

fn number_of_mode(mode: Mode) -> u32 {
    match mode {
        Mode::Warn => 1,
        Mode::Enforce => 2,
        _ => 0,
    }
}

fn tag_of(number: u32) -> Result<PolicyTag, Failure> {
    match number {
        0 => Ok(PolicyTag::ApplicationSpecificInformation),
        1 => Ok(PolicyTag::VendorAttribute),
        2 => Ok(PolicyTag::Description),
        3 => Ok(PolicyTag::Off),
        _ => Err(Failure::argument(format!(
            "{number} is not a KMIP_AGILITY_TAG_*"
        ))),
    }
}

fn number_of_tag(tag: PolicyTag) -> u32 {
    match tag {
        PolicyTag::VendorAttribute => 1,
        PolicyTag::Description => 2,
        PolicyTag::Off => 3,
        _ => 0,
    }
}

/// The guard behind a pointer of the caller.
unsafe fn guard_at<'a>(guard: *const kmip_agility_guard) -> Result<&'a Guard, Failure> {
    // SAFETY: null or a guard of this library.
    unsafe { guard.as_ref() }
        .map(|guard| &guard.guard)
        .ok_or_else(|| Failure::argument("guard is null"))
}

/// The policy behind a pointer of the caller.
unsafe fn policy_at<'a>(policy: *const kmip_agility_policy) -> Result<&'a Arc<Policy>, Failure> {
    // SAFETY: null or a policy of this library.
    unsafe { policy.as_ref() }
        .map(|policy| &policy.policy)
        .ok_or_else(|| Failure::argument("policy is null"))
}

/// A guard with `policy` (copied: free yours when you like) and `mode`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_new(
    policy: *const kmip_agility_policy,
    mode: u32,
    out: *mut *mut kmip_agility_guard,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `policy`.
        let policy = unsafe { policy_at(policy) }?;
        let guard = Guard::new(Policy::clone(policy), mode_of(mode)?);
        // SAFETY: checked not null.
        unsafe { *out = kmip_agility_guard::of(guard) };
        Ok(())
    })
}

/// Frees a guard. A client whose hook it is must stop using it first
/// (`kmip_client_set_request_hook` with null, or free the client). Null is
/// accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_free(guard: *mut kmip_agility_guard) {
    if !guard.is_null() {
        // SAFETY: a guard this library made, not freed before.
        drop(unsafe { Box::from_raw(guard) });
    }
}

/// Puts `policy` (copied) in force, alone, for the requests sent from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_set_policy(
    guard: *const kmip_agility_guard,
    policy: *const kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `guard` and `policy`.
        let (guard, policy) = unsafe { (guard_at(guard)?, policy_at(policy)?) };
        guard.set_policy(Policy::clone(policy));
        Ok(())
    })
}

/// Changes the mode, for the requests sent from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_set_mode(
    guard: *const kmip_agility_guard,
    mode: u32,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `guard`.
        unsafe { guard_at(guard) }?.set_mode(mode_of(mode)?);
        Ok(())
    })
}

/// The mode, `KMIP_AGILITY_MODE_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_mode(guard: *const kmip_agility_guard) -> u32 {
    // SAFETY: the header's contract for `guard`.
    unsafe { guard_at(guard) }.map_or(0, |guard| number_of_mode(guard.mode()))
}

/// Where the guard writes which policies each object was made under,
/// `KMIP_AGILITY_TAG_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_set_tag(
    guard: *const kmip_agility_guard,
    tag: u32,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for `guard`.
        unsafe { guard_at(guard) }?.set_tag(tag_of(tag)?);
        Ok(())
    })
}

/// Where the guard writes the mark, `KMIP_AGILITY_TAG_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_tag(guard: *const kmip_agility_guard) -> u32 {
    // SAFETY: the header's contract for `guard`.
    unsafe { guard_at(guard) }.map_or(0, |guard| number_of_tag(guard.tag()))
}

/// How many policies are in force.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_policy_count(
    guard: *const kmip_agility_guard,
) -> usize {
    // SAFETY: the header's contract for `guard`.
    unsafe { guard_at(guard) }.map_or(0, |guard| guard.policies().len())
}

/// The policy in force `index` (by name), for the caller to free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_policy(
    guard: *const kmip_agility_guard,
    index: usize,
    out: *mut *mut kmip_agility_policy,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for `guard`.
        let policies = unsafe { guard_at(guard) }?.policies();
        let policy = policies.get(index).ok_or_else(|| {
            Failure::argument(format!("there are {} policies in force", policies.len()))
        })?;
        // SAFETY: checked not null.
        unsafe { *out = kmip_agility_policy::of(Arc::clone(policy)) };
        Ok(())
    })
}

// ---- findings ----

/// What a rule did or found (`kmip_agility_finding`), lent to the
/// listener for its call.
#[repr(C)]
pub struct kmip_agility_finding {
    /// `sizeof(kmip_agility_finding)`.
    pub size: usize,
    /// The policy's `name`.
    pub policy: *const c_char,
    /// The rule's `rule`; "" for `KMIP_AGILITY_FINDING_UNAVAILABLE`.
    pub rule: *const c_char,
    /// `KMIP_AGILITY_FINDING_*`.
    pub kind: u32,
    /// The operation (`KMIP_OPERATION_*`), or 0.
    pub operation: u32,
    /// What it found, in words.
    pub message: *const c_char,
    /// Whether it was applied.
    pub enforced: bool,
}

/// The function a guard calls with each finding.
pub type kmip_agility_finding_listener =
    Option<unsafe extern "C" fn(user: *mut c_void, finding: *const kmip_agility_finding)>;

/// The pointer of the caller, sent to the thread that sends a request.
pub(crate) struct User(pub(crate) *mut c_void);
// SAFETY: the header says the listener and its `user` may be called from
// any thread that sends a request.
unsafe impl Send for User {}
// SAFETY: as above.
unsafe impl Sync for User {}

fn kind_number(kind: FindingKind) -> u32 {
    match kind {
        FindingKind::Refused => 1,
        FindingKind::Warned => 2,
        FindingKind::Filled => 3,
        FindingKind::Unavailable => 4,
        _ => 0,
    }
}

/// Calls `listener` with every finding, on the thread that sends the
/// request, before it is sent. Null stops it: once this returns, the old
/// listener is called no more, on any thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_on_finding(
    guard: *const kmip_agility_guard,
    listener: kmip_agility_finding_listener,
    user: *mut c_void,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: null or a guard of this library.
        let held = unsafe { guard.as_ref() }.ok_or_else(|| Failure::argument("guard is null"))?;
        held.listener.set(listener, user);
        let slot = held.listener.clone();
        held.guard.on_finding(move |finding: &Finding| {
            slot.with(|listener, user| tell_finding(listener, user, finding));
        });
        Ok(())
    })
}

fn tell_finding(
    listener: unsafe extern "C" fn(*mut c_void, *const kmip_agility_finding),
    user: *mut c_void,
    finding: &Finding,
) {
    {
        {
            let (policy, rule, message) = (
                text(finding.policy.as_str()),
                text(finding.rule.as_str()),
                text(finding.message.as_str()),
            );
            let lent = kmip_agility_finding {
                size: std::mem::size_of::<kmip_agility_finding>(),
                policy: policy.as_ptr(),
                rule: rule.as_ptr(),
                kind: kind_number(finding.kind),
                operation: finding.operation.map_or(0, Enumeration::value),
                message: message.as_ptr(),
                enforced: finding.enforced,
            };
            // SAFETY: the caller's function, with its own pointer.
            unsafe { listener(user, &lent) };
        }
    }
}

// ---- decisions ----

/// What the guard says of a request message (`kmip_agility_decision`).
#[repr(C)]
pub struct kmip_agility_decision {
    /// `sizeof(kmip_agility_decision)`: set by `KMIP_AGILITY_DECISION_INIT`.
    pub size: usize,
    /// `KMIP_AGILITY_VERDICT_*`.
    pub verdict: u32,
    /// Why it is refused; null otherwise.
    pub reason: *mut c_char,
    /// The message to send in its place (TTLV); null otherwise.
    pub message: *mut u8,
    /// Its length.
    pub message_len: usize,
}

fn give_bytes(bytes: Vec<u8>) -> (*mut u8, usize) {
    let len = bytes.len();
    (Box::into_raw(bytes.into_boxed_slice()).cast::<u8>(), len)
}

unsafe fn free_bytes(data: *mut u8, len: usize) {
    if !data.is_null() {
        // SAFETY: bytes this library gave with `give_bytes`.
        drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(data, len)) });
    }
}

/// The caller's structure at `pointer`, null or one whose `size` (its first
/// field, in every structure of the header) says it is whole. The size is
/// read before a reference to the whole is made: one of an older, smaller
/// layout is refused without reading past it.
pub(crate) unsafe fn sized<'a, T>(pointer: *const T, what: &str) -> Result<Option<&'a T>, Failure> {
    if pointer.is_null() {
        return Ok(None);
    }
    // SAFETY: not null, and the header's structures begin with a size_t.
    let size = unsafe { pointer.cast::<usize>().read() };
    if size < std::mem::size_of::<T>() {
        return Err(Failure::argument(format!(
            "{what}.size is not set: use its _INIT macro"
        )));
    }
    // SAFETY: the caller's structure, as large as `T`.
    Ok(unsafe { pointer.as_ref() })
}

/// What the policies say of the request message `message` (TTLV): the
/// hook's answer. `out` starts as `KMIP_AGILITY_DECISION_INIT`, and is
/// freed with `kmip_agility_decision_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_decide(
    guard: *const kmip_agility_guard,
    message: *const u8,
    len: usize,
    out: *mut kmip_agility_decision,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the caller's structure, checked whole before it is
        // borrowed to be filled.
        unsafe { sized(out.cast_const(), "out") }?;
        // SAFETY: not null, and whole.
        let decision = unsafe { &mut *out };
        // SAFETY: the header's contract for `guard` and `message`.
        let (guard, bytes) = unsafe { (guard_at(guard)?, bytes_at(message, len, "message")?) };
        let item = kmipkit::ttlv::decode(bytes)
            .map_err(|why| Failure::argument(format!("message is not TTLV: {why}")))?;
        let request = RequestMessage::decode(&item)
            .map_err(|why| Failure::argument(format!("message is not a request message: {why}")))?;
        match guard.decide(&request) {
            Verdict::Refuse(reason) => {
                decision.verdict = 1;
                decision.reason = text(reason).into_raw();
            }
            Verdict::Fill(filled) => {
                let encoded = filled
                    .encode()
                    .map_err(|why| Failure::new(INTERNAL, why.to_string()))
                    .and_then(|item| {
                        kmipkit::ttlv::encode(&item)
                            .map_err(|why| Failure::new(INTERNAL, why.to_string()))
                    })?;
                decision.verdict = 2;
                (decision.message, decision.message_len) = give_bytes(encoded);
            }
            _ => decision.verdict = 0,
        }
        Ok(())
    })
}

/// Frees what a decision points to, and empties it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_decision_free(decision: *mut kmip_agility_decision) {
    // SAFETY: null or the caller's structure.
    let Some(decision) = (unsafe { decision.as_mut() }) else {
        return;
    };
    if decision.size < std::mem::size_of::<kmip_agility_decision>() {
        return;
    }
    // SAFETY: what `kmip_agility_guard_decide` gave.
    unsafe {
        kmip_agility_string_free(decision.reason);
        free_bytes(decision.message, decision.message_len);
    }
    decision.reason = ptr::null_mut();
    decision.message = ptr::null_mut();
    decision.message_len = 0;
    decision.verdict = 0;
}

// ---- keys by recipe ----

/// The request that makes a key by recipe (`kmip_agility_key_request`):
/// each list of attributes as an *Attributes* structure in TTLV.
#[repr(C)]
pub struct kmip_agility_key_request {
    /// `sizeof(kmip_agility_key_request)`: set by its `_INIT` macro.
    pub size: usize,
    /// `KMIP_AGILITY_KEY_OBJECT` (a *Create*) or `KMIP_AGILITY_KEY_PAIR`.
    pub kind: u32,
    /// For a *Create*, the *Object Type* (`KMIP_OBJECT_TYPE_*`).
    pub object_type: u32,
    /// The attributes of a *Create*, or the common ones of a pair.
    pub attributes: *mut u8,
    /// Their length.
    pub attributes_len: usize,
    /// The private key's attributes of a pair; null for a *Create*.
    pub private_key_attributes: *mut u8,
    /// Their length.
    pub private_key_attributes_len: usize,
    /// The public key's attributes of a pair; null for a *Create*.
    pub public_key_attributes: *mut u8,
    /// Their length.
    pub public_key_attributes_len: usize,
}

fn encoded(attributes: &[Attribute], version: Version) -> Result<Vec<u8>, Failure> {
    // An attribute of the recipe the version does not have.
    let item = Attribute::encode_all(Tag::Attributes, attributes, version)
        .map_err(|why| Failure::new(INVALID_REQUEST, why.to_string()))?;
    kmipkit::ttlv::encode(&item).map_err(|why| Failure::new(INTERNAL, why.to_string()))
}

/// The request `kmip_agility_create_key` sends: the key the recipe
/// `recipe` says, named `name`, in the KMIP version `version`
/// (`KMIP_VERSION_*`, usually `kmip_client_version(client)`), with the mark
/// of the policies. Freed with `kmip_agility_key_request_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_key_request(
    guard: *const kmip_agility_guard,
    recipe: *const c_char,
    name: *const c_char,
    version: u32,
    out: *mut kmip_agility_key_request,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the caller's structure, checked whole before it is
        // borrowed to be filled.
        unsafe { sized(out.cast_const(), "out") }?;
        // SAFETY: not null, and whole.
        let request = unsafe { &mut *out };
        // SAFETY: the header's contract for the arguments.
        let (guard, recipe, name) = unsafe {
            (
                guard_at(guard)?,
                str_at(recipe, "recipe")?,
                str_at(name, "name")?,
            )
        };
        let version = Version::from_parts((version >> 8) as i32, (version & 0xff) as i32)
            .ok_or_else(|| Failure::argument(format!("{version:#06x} is not a KMIP_VERSION_*")))?;
        // Everything is encoded before anything is given: a failure leaves
        // nothing in `out` to free.
        let (kind, object_type, lists) = match guard.key_request(recipe, name, version)? {
            KeyRequest::Object(create) => (
                1,
                create.object_type.value(),
                [Some(encoded(&create.attributes, version)?), None, None],
            ),
            KeyRequest::Pair(pair) => {
                let part = |attributes: &Option<Vec<Attribute>>| {
                    encoded(attributes.as_deref().unwrap_or_default(), version).map(Some)
                };
                (
                    2,
                    0,
                    [
                        part(&pair.common_attributes)?,
                        part(&pair.private_key_attributes)?,
                        part(&pair.public_key_attributes)?,
                    ],
                )
            }
            _ => {
                return Err(Failure::new(
                    INTERNAL,
                    "a kind of request this library does not know",
                ));
            }
        };
        let [common, private, public] =
            lists.map(|list| list.map_or((ptr::null_mut(), 0), give_bytes));
        request.kind = kind;
        request.object_type = object_type;
        (request.attributes, request.attributes_len) = common;
        (
            request.private_key_attributes,
            request.private_key_attributes_len,
        ) = private;
        (
            request.public_key_attributes,
            request.public_key_attributes_len,
        ) = public;
        Ok(())
    })
}

/// Frees what a key request points to, and empties it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_key_request_free(request: *mut kmip_agility_key_request) {
    // SAFETY: null or the caller's structure.
    let Some(request) = (unsafe { request.as_mut() }) else {
        return;
    };
    if request.size < std::mem::size_of::<kmip_agility_key_request>() {
        return;
    }
    // SAFETY: what `kmip_agility_guard_key_request` gave.
    unsafe {
        free_bytes(request.attributes, request.attributes_len);
        free_bytes(
            request.private_key_attributes,
            request.private_key_attributes_len,
        );
        free_bytes(
            request.public_key_attributes,
            request.public_key_attributes_len,
        );
    }
    let size = request.size;
    *request = kmip_agility_key_request {
        size,
        kind: 0,
        object_type: 0,
        attributes: ptr::null_mut(),
        attributes_len: 0,
        private_key_attributes: ptr::null_mut(),
        private_key_attributes_len: 0,
        public_key_attributes: ptr::null_mut(),
        public_key_attributes_len: 0,
    };
}
