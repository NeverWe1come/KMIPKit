//! Keys by name, their rotation and the inventory. A client of the core's
//! library is not one of this library's: each has its own copy of the code.
//! So the procedure runs here a request at a time
//! (`kmipkit_agility::Steps`), and the caller sends each request with its
//! client: the header's `kmip_agility_run`, or a binding (decision 0039).

use std::ffi::{CString, c_char};
use std::ptr;

use kmipkit::Version;
use kmipkit::spec::{Enumeration, Tag};
use kmipkit::ttlv::Ttlv;
use kmipkit_agility::{
    Asked, InventoryOptions, KeyError, Next, RotateOptions, RotationProblemKind, SendAnswer, Steps,
    StepsError,
};

use crate::{
    Failure, call, free_bytes, give_bytes, guard_at, guard_void, kmip_agility_error,
    kmip_agility_guard, kmip_agility_string_free, kmip_status, required, sized, sized_mut, str_at,
    text,
};

const NOT_FOUND: kmip_status = 125;
const SEVERAL: kmip_status = 126;
const NOT_AS_RECIPE: kmip_status = 127;
const NOT_KNOWN: kmip_status = 128;
const EXPIRED: kmip_status = 129;
const SENDING: kmip_status = 130;

/// What to do, and with what (`kmip_agility_task`).
#[repr(C)]
pub struct kmip_agility_task {
    /// `sizeof(kmip_agility_task)`: set by `KMIP_AGILITY_TASK_INIT`.
    pub size: usize,
    /// `KMIP_AGILITY_TASK_*`.
    pub kind: u32,
    /// The *Maximum Items* of each *Locate* of an inventory; 0: 500.
    pub page_size: u32,
    /// The recipe of a rotation.
    pub recipe: *const c_char,
    /// The name of the key; null for an inventory.
    pub name: *const c_char,
    /// The *Offset* of a rotation, in seconds; null for none.
    pub offset: *const u32,
}

/// A request to send, or the end (`kmip_agility_step`).
#[repr(C)]
pub struct kmip_agility_step {
    /// `sizeof(kmip_agility_step)`: set by `KMIP_AGILITY_STEP_INIT`.
    pub size: usize,
    /// The operation to send (`KMIP_OPERATION_*`); 0 at the end.
    pub operation: u32,
    /// *Maximum Items*, of a *Locate*.
    pub maximum_items: i32,
    /// *Offset Items*, of a *Locate*; 0 if absent.
    pub offset_items: i32,
    /// *Offset*, of a *Re-key*, if `has_offset`.
    pub offset: u32,
    /// Whether the request has an *Offset*.
    pub has_offset: bool,
    /// At the end of a rotation, the `KMIP_AGILITY_PROBLEM_*` it has.
    pub problems: u32,
    /// The object the request is about; at the end, the key.
    pub unique_identifier: *mut c_char,
    /// At the end, the public key of a new pair.
    pub public_key: *mut c_char,
    /// The attributes of the request, or the references to them, in an
    /// *Attributes* structure in TTLV.
    pub items: *mut u8,
    /// Their length.
    pub items_len: usize,
    /// At the end, the answer of a rotation or an inventory.
    pub json: *mut c_char,
}

impl kmip_agility_step {
    /// One of `size` that holds nothing.
    fn empty(size: usize) -> kmip_agility_step {
        kmip_agility_step {
            size,
            operation: 0,
            maximum_items: 0,
            offset_items: 0,
            offset: 0,
            has_offset: false,
            problems: 0,
            unique_identifier: ptr::null_mut(),
            public_key: ptr::null_mut(),
            items: ptr::null_mut(),
            items_len: 0,
            json: ptr::null_mut(),
        }
    }
}

/// A task under way (`kmip_agility_steps`).
pub struct kmip_agility_steps {
    steps: Steps,
}

impl From<StepsError> for Failure {
    fn from(error: StepsError) -> Failure {
        let status = match error {
            StepsError::Key(KeyError::Client(error)) => return error.into(),
            StepsError::Misused(why) => return Failure::argument(why),
            StepsError::Sending => SENDING,
            StepsError::Key(KeyError::NotFound(_)) => NOT_FOUND,
            StepsError::Key(KeyError::Several(_)) => SEVERAL,
            StepsError::Key(KeyError::NotAsRecipe(_)) => NOT_AS_RECIPE,
            StepsError::Key(KeyError::Expired(_)) => EXPIRED,
            // NotKnown, or a kind this library does not know: nothing was
            // rotated.
            _ => NOT_KNOWN,
        };
        Failure::new(status, error.to_string())
    }
}

/// Begins `task` with a client that speaks the KMIP version `version`:
/// nothing is sent yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_start(
    guard: *const kmip_agility_guard,
    task: *const kmip_agility_task,
    version: u32,
    out: *mut *mut kmip_agility_steps,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for the arguments.
        let guard = unsafe { guard_at(guard) }?;
        let task =
            unsafe { sized(task, "task") }?.ok_or_else(|| Failure::argument("task is null"))?;
        // SAFETY: the header's contract for the texts of the task.
        let name = || unsafe { str_at(task.name, "task.name") }.map(str::to_string);
        let asked = match task.kind {
            1 => Asked::Key { name: name()? },
            2 | 3 => {
                let mut options = RotateOptions::default();
                // SAFETY: null or a number of the caller's.
                options.offset = unsafe { task.offset.as_ref() }.copied();
                Asked::Rotate {
                    // SAFETY: as the name.
                    recipe: unsafe { str_at(task.recipe, "task.recipe") }?.to_string(),
                    name: name()?,
                    options,
                    if_due: task.kind == 3,
                }
            }
            4 => {
                let mut options = InventoryOptions::default();
                if task.page_size > 0 {
                    options.page_size = task.page_size;
                }
                Asked::Inventory(options)
            }
            other => {
                return Err(Failure::argument(format!(
                    "{other} is not a KMIP_AGILITY_TASK_*"
                )));
            }
        };
        let steps = guard.steps(asked, version_of(version)?);
        // SAFETY: checked not null.
        unsafe { *out = Box::into_raw(Box::new(kmip_agility_steps { steps })) };
        Ok(())
    })
}

/// The version `number` (`KMIP_VERSION_*`) says.
pub(crate) fn version_of(number: u32) -> Result<Version, Failure> {
    Version::from_parts((number >> 8) as i32, (number & 0xff) as i32)
        .ok_or_else(|| Failure::argument(format!("{number:#06x} is not a KMIP_VERSION_*")))
}

/// Gives the answer of the last request, none the first time, and receives
/// in `out` the next one, or the end.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_steps_next(
    steps: *mut kmip_agility_steps,
    payload: *const u8,
    len: usize,
    failure: *const c_char,
    connection_lost: bool,
    out: *mut kmip_agility_step,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the caller's structure.
        let step = unsafe { sized_mut(out, "out") }?;
        // Emptied first: what a reused structure points to is not the
        // library's to free.
        *step = kmip_agility_step::empty(step.size);
        // SAFETY: null or a task of this library, which no other thread uses.
        let steps = unsafe { steps.as_mut() }.ok_or_else(|| Failure::argument("steps is null"))?;
        let message;
        let answer = if !failure.is_null() {
            // Whatever it holds, it is the answer: the new key of a rotation
            // must not be lost for a text.
            // SAFETY: not null, and the header says it ends with a zero byte.
            message = unsafe { std::ffi::CStr::from_ptr(failure) }.to_string_lossy();
            Some(SendAnswer::Failed {
                message: &message,
                connection_lost,
            })
        } else if !payload.is_null() {
            // SAFETY: the header says `payload` has `len` bytes.
            let bytes = unsafe { std::slice::from_raw_parts(payload, len) };
            Some(SendAnswer::Payload(bytes))
        } else {
            None
        };
        let owned = |text_of: Option<String>| text_of.map_or(ptr::null_mut(), given);
        match steps.steps.next(answer)? {
            Next::Send(request) => {
                let items = Ttlv::structure(Tag::Attributes, request.items);
                let items = kmipkit::ttlv::encode(&items)
                    .map_err(|why| Failure::new(crate::INTERNAL, why.to_string()))?;
                step.operation = request.operation.value();
                step.maximum_items = request.maximum_items.unwrap_or(0);
                step.offset_items = request.offset_items.unwrap_or(0);
                step.has_offset = request.offset.is_some();
                step.offset = request.offset.unwrap_or(0);
                step.unique_identifier = owned(request.unique_identifier);
                (step.items, step.items_len) = give_bytes(items);
            }
            Next::Done(done) => {
                step.json = owned(done.json);
                step.problems = done.problems.iter().fold(0, |all, kind| all | bit(*kind));
                if let Some(key) = done.key {
                    step.unique_identifier = given(key.unique_identifier.to_string());
                    step.public_key = owned(key.public_key.map(|id| id.to_string()));
                }
            }
            _ => {
                return Err(Failure::new(
                    crate::INTERNAL,
                    "a step this library does not know",
                ));
            }
        }
        Ok(())
    })
}

/// `KMIP_AGILITY_PROBLEM_*`.
fn bit(kind: RotationProblemKind) -> u32 {
    match kind {
        RotationProblemKind::NameNotMoved => 1,
        RotationProblemKind::NotActive => 1 << 1,
        RotationProblemKind::Dates => 1 << 2,
        RotationProblemKind::ReplacedNotActive => 1 << 3,
        RotationProblemKind::NotMarked => 1 << 4,
        RotationProblemKind::Unread => 1 << 5,
        // Of a later kmipkit-agility: there is a problem, whatever it is.
        _ => 1 << 31,
    }
}

/// `value` for the caller, to free with `kmip_agility_string_free`.
fn given(value: String) -> *mut c_char {
    CString::into_raw(text(value))
}

/// Frees what a step points to, and empties it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_step_free(step: *mut kmip_agility_step) {
    guard_void(|| {
        // SAFETY: null or the caller's structure.
        let Ok(step) = (unsafe { sized_mut(step, "step") }) else {
            return;
        };
        // SAFETY: what `kmip_agility_steps_next` gave.
        unsafe {
            kmip_agility_string_free(step.unique_identifier);
            kmip_agility_string_free(step.public_key);
            kmip_agility_string_free(step.json);
            free_bytes(step.items, step.items_len);
        }
        *step = kmip_agility_step::empty(step.size);
    })
}

/// Frees a task under way, ended or not. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_steps_free(steps: *mut kmip_agility_steps) {
    guard_void(|| {
        if !steps.is_null() {
            // SAFETY: a task this library began, not freed before.
            drop(unsafe { Box::from_raw(steps) });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The statuses and the bits are those of the header, all different.
    #[test]
    fn every_kind_is_one_of_the_header() {
        let header = include_str!("../include/kmipkit_agility.h").replace("\r\n", "\n");
        let defines = |name: &str, value: u32| {
            let line = format!("#define KMIP_AGILITY_{name} {value}u\n");
            assert!(header.contains(&line), "{line}");
        };
        let why = String::new;
        for (error, name, status) in [
            (KeyError::NotFound(why()), "NOT_FOUND", 125),
            (KeyError::Several(why()), "SEVERAL", 126),
            (KeyError::NotAsRecipe(why()), "NOT_AS_RECIPE", 127),
            (KeyError::NotKnown(why()), "NOT_KNOWN", 128),
            (KeyError::Expired(why()), "EXPIRED", 129),
        ] {
            assert_eq!(Failure::from(StepsError::Key(error)).status, status);
            defines(&format!("STATUS_{name}"), status);
        }
        assert_eq!(Failure::from(StepsError::Sending).status, 130);
        defines("STATUS_SENDING", 130);
        for (kind, name) in [
            (RotationProblemKind::NameNotMoved, "NAME_NOT_MOVED"),
            (RotationProblemKind::NotActive, "NOT_ACTIVE"),
            (RotationProblemKind::Dates, "DATES"),
            (
                RotationProblemKind::ReplacedNotActive,
                "REPLACED_NOT_ACTIVE",
            ),
            (RotationProblemKind::NotMarked, "NOT_MARKED"),
            (RotationProblemKind::Unread, "UNREAD"),
        ] {
            defines(&format!("PROBLEM_{name}"), bit(kind));
        }
    }
}
