//! What crosses the boundary: the plain C types of the header, how what C
//! gives is read, and who owns what the library gives back.
//!
//! The rule is one (kmipkit.h): what the caller gives is only read during
//! the call; what the library gives belongs to an object the caller frees.

use std::any::Any;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroizing;

use crate::status::Failure;

/// Bytes: a pointer and how many. A null pointer means "none", which is
/// not the same as empty.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_bytes {
    /// The first byte, or null.
    pub data: *const u8,
    /// How many bytes.
    pub len: usize,
}

impl kmip_bytes {
    /// No bytes at all.
    pub const NONE: kmip_bytes = kmip_bytes {
        data: ptr::null(),
        len: 0,
    };

    /// No bytes, which is not "none": a pointer to something real. Rust's
    /// own pointer for an empty slice is an address nothing lives at, which
    /// a language whose collector looks at every pointer (Go) takes for a
    /// corrupted one.
    pub(crate) const EMPTY: kmip_bytes = kmip_bytes { data: &0, len: 0 };

    /// The bytes of `bytes`, which must outlive the use of the result.
    pub(crate) fn of(bytes: &[u8]) -> kmip_bytes {
        if bytes.is_empty() {
            return kmip_bytes::EMPTY;
        }
        kmip_bytes {
            data: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    /// A copy of the bytes; `None` if the pointer is null.
    ///
    /// # Safety
    /// `data` is null or points to `len` readable bytes.
    pub(crate) unsafe fn read(&self) -> Option<Vec<u8>> {
        if self.data.is_null() {
            None
        } else if self.len == 0 {
            Some(Vec::new())
        } else {
            // SAFETY: the caller's promise.
            Some(unsafe { std::slice::from_raw_parts(self.data, self.len) }.to_vec())
        }
    }
}

/// Bytes the library allocated and the caller frees (`kmip_buffer_free`).
#[repr(C)]
#[derive(Debug)]
pub struct kmip_buffer {
    /// The first byte, or null.
    pub data: *mut u8,
    /// How many bytes.
    pub len: usize,
}

impl kmip_buffer {
    pub(crate) fn new(bytes: Vec<u8>) -> kmip_buffer {
        let bytes = Box::into_raw(bytes.into_boxed_slice());
        kmip_buffer {
            data: bytes.cast(),
            len: bytes.len(),
        }
    }
}

/// Frees a buffer the library filled, erasing it first, and empties the
/// structure. Null and an empty structure are accepted.
///
/// # Safety
/// `buffer` is null or a buffer this library filled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_buffer_free(buffer: *mut kmip_buffer) {
    // SAFETY: null or a valid buffer (kmipkit.h).
    let Some(buffer) = (unsafe { buffer.as_mut() }) else {
        return;
    };
    if !buffer.data.is_null() {
        let bytes = ptr::slice_from_raw_parts_mut(buffer.data, buffer.len);
        // SAFETY: made by `kmip_buffer::new` and not freed yet.
        drop(Zeroizing::new(unsafe { Box::from_raw(bytes) }.into_vec()));
    }
    buffer.data = ptr::null_mut();
    buffer.len = 0;
}

/// Frees text the library returned as `char *`. Null is accepted.
///
/// # Safety
/// `text` is null or text this library returned for the caller to free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_string_free(text: *mut c_char) {
    if !text.is_null() {
        // SAFETY: made by `CString::into_raw` in `owned_text`.
        drop(unsafe { CString::from_raw(text) });
    }
}

/// Text for the caller to free with `kmip_string_free`.
pub(crate) fn owned_text(text: &str) -> *mut c_char {
    c_string(text).into_raw()
}

/// `text` as C text. C text ends at the first zero byte, so one inside is
/// where it ends.
pub(crate) fn c_string(text: &str) -> CString {
    let end = text.find('\0').unwrap_or(text.len());
    CString::new(&text[..end]).expect("no zero byte is left")
}

/// C text that lives as long as the program, for names the library knows.
pub(crate) fn static_text(text: &'static str) -> *const c_char {
    static TEXTS: OnceLock<Mutex<HashMap<&'static str, CString>>> = OnceLock::new();
    let mut texts = TEXTS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // The pointer is to the heap of the CString, which is never dropped.
    texts.entry(text).or_insert_with(|| c_string(text)).as_ptr()
}

/// Reads C text; `None` if the pointer is null.
///
/// # Safety
/// `text` is null or points to text that ends with a zero byte.
pub(crate) unsafe fn text(text: *const c_char) -> Result<Option<String>, Failure> {
    if text.is_null() {
        return Ok(None);
    }
    // SAFETY: the caller's promise.
    let text = unsafe { CStr::from_ptr(text) };
    match text.to_str() {
        Ok(text) => Ok(Some(text.to_string())),
        Err(_) => Err(Failure::argument("the text is not UTF-8")),
    }
}

/// Reads C text that must be there.
///
/// # Safety
/// As [`text`].
pub(crate) unsafe fn required_text(pointer: *const c_char) -> Result<String, Failure> {
    // SAFETY: the caller's promise.
    unsafe { text(pointer) }?.ok_or_else(|| Failure::argument("the text is required"))
}

/// Several values in a row: a pointer and how many.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_list<T> {
    /// The first value, or null.
    pub items: *const T,
    /// How many values.
    pub count: usize,
}

impl<T> Clone for kmip_list<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for kmip_list<T> {}

impl<T> kmip_list<T> {
    /// No values, and not even an empty list.
    pub const NONE: kmip_list<T> = kmip_list {
        items: ptr::null(),
        count: 0,
    };

    /// Whether the pointer is null.
    pub(crate) fn is_none(&self) -> bool {
        self.items.is_null()
    }

    /// The values.
    ///
    /// # Safety
    /// `items` is null or points to `count` values.
    pub(crate) unsafe fn values(&self) -> &[T] {
        if self.items.is_null() || self.count == 0 {
            &[]
        } else {
            // SAFETY: the caller's promise.
            unsafe { std::slice::from_raw_parts(self.items, self.count) }
        }
    }
}

/// What a result of the library points into: everything it allocated to
/// fill a C structure, freed together. What may hold a secret is erased.
#[derive(Default)]
pub struct kmip_owner {
    kept: Vec<Box<dyn Any>>,
}

impl kmip_owner {
    /// Keeps `value` until the owner is freed and says where it is.
    pub(crate) fn keep<T: 'static>(&mut self, value: T) -> *const T {
        let value = Box::new(value);
        let pointer: *const T = &*value;
        self.kept.push(value);
        pointer
    }

    /// Keeps a copy of `text` as C text.
    pub(crate) fn text(&mut self, text: &str) -> *const c_char {
        let end = text.find('\0').unwrap_or(text.len());
        let mut bytes = Zeroizing::new(Vec::with_capacity(end + 1));
        bytes.extend_from_slice(&text.as_bytes()[..end]);
        bytes.push(0);
        let pointer = bytes.as_ptr();
        self.kept.push(Box::new(bytes));
        pointer.cast()
    }

    /// Keeps a copy of `bytes`.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> kmip_bytes {
        // An empty Vec has no allocation: keep one byte so that the pointer
        // is not mistaken for "none".
        let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len().max(1)));
        copy.extend_from_slice(bytes);
        let kept = kmip_bytes {
            data: copy.as_ptr(),
            len: copy.len(),
        };
        self.kept.push(Box::new(copy));
        kept
    }

    /// Keeps `values` as a list. An empty one still has a pointer.
    pub(crate) fn list<T: 'static>(&mut self, values: Vec<T>) -> kmip_list<T> {
        let mut values = values;
        values.reserve(1);
        let list = kmip_list {
            items: values.as_ptr(),
            count: values.len(),
        };
        self.kept.push(Box::new(values));
        list
    }
}

/// Fills a structure of the caller that starts with its size: as much of
/// `value` as the caller's structure has room for, after the size, which is
/// left as the caller set it. A caller with an older (shorter) header gets
/// the fields it knows; one with a newer header keeps what it set in the
/// fields this library does not have (zero, from its _INIT macro).
///
/// # Safety
/// `pointer` points to a structure whose first field is its size, with at
/// least that many writable bytes.
pub(crate) unsafe fn write_sized<T>(pointer: *mut T, value: &T) -> Result<(), Failure> {
    if pointer.is_null() {
        return Err(Failure::argument("the structure is required"));
    }
    // SAFETY: the first field of every such structure is a `usize`.
    let size = unsafe { pointer.cast::<usize>().read_unaligned() };
    if size < size_of::<usize>() {
        return Err(Failure::argument(
            "the size field of the structure is not set: start from its _INIT macro",
        ));
    }
    let start = size_of::<usize>();
    let end = size.min(size_of::<T>());
    // SAFETY: both have at least `end` bytes and do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(
            ptr::from_ref(value).cast::<u8>().add(start),
            pointer.cast::<u8>().add(start),
            end - start,
        );
    }
    Ok(())
}

/// Reads a structure the caller declared with an older (shorter) or newer
/// (longer) header: `size`, its first field, says how much of it there is.
/// What the caller's structure does not have is zero, which in every
/// structure of the ABI means "not given".
///
/// # Safety
/// `pointer` points to a structure whose first field is its size, with at
/// least that many readable bytes, and `T` is valid when all its bytes are
/// zero.
pub(crate) unsafe fn sized<T>(pointer: *const T) -> Result<T, Failure> {
    if pointer.is_null() {
        return Err(Failure::argument("the structure is required"));
    }
    // SAFETY: the first field of every such structure is a `usize`.
    let size = unsafe { pointer.cast::<usize>().read_unaligned() };
    if size < size_of::<usize>() {
        return Err(Failure::argument(
            "the size field of the structure is not set: start from its _INIT macro",
        ));
    }
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    // SAFETY: both have at least this many bytes and do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(
            pointer.cast::<u8>(),
            value.as_mut_ptr().cast::<u8>(),
            size.min(size_of::<T>()),
        );
        Ok(value.assume_init())
    }
}
