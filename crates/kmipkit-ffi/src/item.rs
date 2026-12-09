//! `kmip_item`: one item of a KMIP message, a value with its tag or a
//! structure of other items. Any structure of the protocol can be built and
//! read with it, which is what makes the ABI complete: a field the header
//! does not spell out as a C type is given and received as an item.

use std::ffi::c_char;
use std::ptr;

use kmipkit::codec::{self, Naming, json, xml};
use kmipkit::spec::{Enumeration, Tag};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{self, TagId, Ttlv, Value};

use crate::memory::{self, kmip_buffer, kmip_bytes, kmip_list};
use crate::status::{Failure, guard, guard_pointer, kmip_error, kmip_status};

/// An item of a message: a value with its tag, or a structure of items.
/// One the caller made (`kmip_item_structure` and the like,
/// `kmip_item_clone`, `kmip_item_decode`) is freed with `kmip_item_free`;
/// one got from another object belongs to that object.
pub type kmip_item = Ttlv;

fn new(tag: u32, value: Value) -> *mut kmip_item {
    guard_pointer(|| {
        let tag = TagId::new(tag).ok()?;
        Some(Box::into_raw(Box::new(Ttlv::new(tag, value))))
    })
}

/// The item behind a pointer of the caller, or `None` if it is null.
pub(crate) fn borrowed<'a>(item: *const kmip_item) -> Option<&'a kmip_item> {
    // SAFETY: null, or an item of this library that is alive (kmipkit.h).
    unsafe { item.as_ref() }
}

/// The item behind a pointer that must not be null.
pub(crate) fn required<'a>(item: *const kmip_item) -> Result<&'a kmip_item, Failure> {
    borrowed(item).ok_or_else(|| Failure::argument("the item is required"))
}

/// An empty structure. Null if `tag` is not a tag.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_structure(tag: u32) -> *mut kmip_item {
    new(tag, Value::Structure(Vec::new()))
}

/// An Integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_integer(tag: u32, value: i32) -> *mut kmip_item {
    new(tag, Value::Integer(value))
}

/// A Long Integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_long_integer(tag: u32, value: i64) -> *mut kmip_item {
    new(tag, Value::LongInteger(value))
}

/// A Big Integer: two's complement, big endian.
///
/// # Safety
/// `data` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_big_integer(
    tag: u32,
    data: *const u8,
    len: usize,
) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    match unsafe { (kmip_bytes { data, len }).read() } {
        Some(bytes) => new(tag, Value::BigInteger(bytes)),
        None => ptr::null_mut(),
    }
}

/// An Enumeration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_enumeration(tag: u32, value: u32) -> *mut kmip_item {
    new(tag, Value::Enumeration(value))
}

/// A Boolean.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_boolean(tag: u32, value: bool) -> *mut kmip_item {
    new(tag, Value::Boolean(value))
}

/// # Safety
/// `text` is C text.
unsafe fn textual(tag: u32, text: *const c_char, value: fn(String) -> Value) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    match unsafe { memory::text(text) } {
        Ok(Some(text)) => new(tag, value(text)),
        _ => ptr::null_mut(),
    }
}

/// A Text String. Null if `text` is null or not UTF-8.
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_text(tag: u32, text: *const c_char) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    unsafe { textual(tag, text, Value::TextString) }
}

/// A Byte String.
///
/// # Safety
/// `data` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_bytes(tag: u32, data: *const u8, len: usize) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    match unsafe { (kmip_bytes { data, len }).read() } {
        Some(bytes) => new(tag, Value::ByteString(bytes)),
        None => ptr::null_mut(),
    }
}

/// A Date Time: seconds since 1970-01-01 UTC.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_date_time(tag: u32, seconds: i64) -> *mut kmip_item {
    new(tag, Value::DateTime(seconds))
}

/// An Interval: seconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_interval(tag: u32, seconds: u32) -> *mut kmip_item {
    new(tag, Value::Interval(seconds))
}

/// A Date Time Extended: microseconds since 1970-01-01 UTC.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_date_time_extended(
    tag: u32,
    microseconds: i64,
) -> *mut kmip_item {
    new(tag, Value::DateTimeExtended(microseconds))
}

/// An Identifier (KMIP 3.0).
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_identifier(tag: u32, text: *const c_char) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    unsafe { textual(tag, text, Value::Identifier) }
}

/// The identifier of an object inside a structure built by hand (the
/// *Unique Identifier* of an *Encryption Key Information*, for example),
/// in the type the version of the connection gives it: a Text String in
/// KMIP 2.x, an Identifier from 3.0. `version` is a `KMIP_VERSION_*`,
/// usually `kmip_client_version(client)`. Null if `text` is null or not
/// UTF-8, or `version` is not a version.
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_unique_identifier(
    tag: u32,
    text: *const c_char,
    version: u32,
) -> *mut kmip_item {
    let value = match crate::client::version(version) {
        Ok(version) if version >= kmipkit::Version::V3_0 => Value::Identifier,
        Ok(_) => Value::TextString,
        Err(_) => return ptr::null_mut(),
    };
    // SAFETY: the caller's promise.
    unsafe { textual(tag, text, value) }
}

/// An Integer that is a bit mask, given unsigned as the constants of the
/// header are (`KMIP_CRYPTOGRAPHIC_USAGE_MASK_*`...).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_mask(tag: u32, bits: u32) -> *mut kmip_item {
    new(tag, Value::Integer(bits.cast_signed()))
}

/// A Reference (KMIP 3.0).
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_reference(tag: u32, text: *const c_char) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    unsafe { textual(tag, text, Value::Reference) }
}

/// A Name Reference (KMIP 3.0).
///
/// # Safety
/// `text` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_name_reference(tag: u32, text: *const c_char) -> *mut kmip_item {
    // SAFETY: the caller's promise.
    unsafe { textual(tag, text, Value::NameReference) }
}

/// Adds `child` at the end of the structure `parent`, which becomes its
/// owner: `child` is not to be used or freed afterwards, whatever the
/// result. Returns whether it was added (it is not if either is null or
/// `parent` is not a structure), so that calls can be nested and checked
/// once: `ok &= kmip_item_add(p, kmip_item_integer(...))`.
///
/// # Safety
/// `parent` is null or an item the caller owns; `child` is null or an item
/// the caller owns and gives away.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_add(parent: *mut kmip_item, child: *mut kmip_item) -> bool {
    if child.is_null() {
        return false;
    }
    // SAFETY: the caller owns `child` and gives it.
    let child = unsafe { Box::from_raw(child) };
    // SAFETY: null or an item the caller owns.
    match unsafe { parent.as_mut() } {
        Some(Ttlv {
            value: Value::Structure(children),
            ..
        }) => {
            children.push(*child);
            true
        }
        _ => false,
    }
}

/// A copy of an item, for the caller to free. Null if `item` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_clone(item: *const kmip_item) -> *mut kmip_item {
    guard_pointer(|| Some(Box::into_raw(Box::new(borrowed(item)?.clone()))))
}

/// Frees an item the caller owns, with everything in it. Null is accepted.
///
/// # Safety
/// `item` is null or an item the caller owns: one a `kmip_item_*` function
/// returned as `kmip_item *` and that was not added to another.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_free(item: *mut kmip_item) {
    if !item.is_null() {
        // SAFETY: the caller's promise. `Value` erases itself when dropped.
        drop(unsafe { Box::from_raw(item) });
    }
}

/// The tag of an item, or 0 if it is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_tag(item: *const kmip_item) -> u32 {
    borrowed(item).map_or(0, |item| item.tag.raw())
}

/// The type of an item (`KMIP_ITEM_TYPE_*`), or 0 if it is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_type(item: *const kmip_item) -> u32 {
    borrowed(item).map_or(0, |item| item.value.item_type().value())
}

/// How many items a structure has; 0 if it is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_count(item: *const kmip_item) -> usize {
    borrowed(item).map_or(0, |item| item.children().len())
}

fn or_null(item: Option<&kmip_item>) -> *const kmip_item {
    item.map_or(ptr::null(), |item| item)
}

/// The item at `index` of a structure, or null. It belongs to the
/// structure: it lives while it does and is not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_at(item: *const kmip_item, index: usize) -> *const kmip_item {
    or_null(borrowed(item).and_then(|item| item.children().get(index)))
}

/// The first item with tag `tag` directly inside a structure, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_child(item: *const kmip_item, tag: u32) -> *const kmip_item {
    or_null(
        borrowed(item).and_then(|item| item.children().iter().find(|child| child.tag.raw() == tag)),
    )
}

fn find(item: &kmip_item, tag: u32) -> Option<&kmip_item> {
    if item.tag.raw() == tag {
        return Some(item);
    }
    item.children().iter().find_map(|child| find(child, tag))
}

/// The first item with tag `tag` anywhere inside `item` (or `item`
/// itself), looking in depth and in order; null if there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_find(item: *const kmip_item, tag: u32) -> *const kmip_item {
    or_null(borrowed(item).and_then(|item| find(item, tag)))
}

/// Writes `value` where `out` says and returns true, if there is one.
fn give<T>(out: *mut T, value: Option<T>) -> bool {
    match value {
        Some(value) if !out.is_null() => {
            // SAFETY: the caller gave a place to write one value (kmipkit.h).
            unsafe { out.write(value) };
            true
        }
        _ => false,
    }
}

/// The value of an Integer. False, and `out` untouched, if it is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_integer(item: *const kmip_item, out: *mut i32) -> bool {
    give(
        out,
        borrowed(item).and_then(|item| match item.value {
            Value::Integer(value) => Some(value),
            _ => None,
        }),
    )
}

/// The value of a Long Integer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_long_integer(item: *const kmip_item, out: *mut i64) -> bool {
    give(
        out,
        borrowed(item).and_then(|item| match item.value {
            Value::LongInteger(value) => Some(value),
            _ => None,
        }),
    )
}

/// The value of an Enumeration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_enumeration(item: *const kmip_item, out: *mut u32) -> bool {
    give(
        out,
        borrowed(item).and_then(|item| match item.value {
            Value::Enumeration(value) => Some(value),
            _ => None,
        }),
    )
}

/// The value of a Boolean.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_boolean(item: *const kmip_item, out: *mut bool) -> bool {
    give(
        out,
        borrowed(item).and_then(|item| match item.value {
            Value::Boolean(value) => Some(value),
            _ => None,
        }),
    )
}

/// The value of a Date Time (seconds) or a Date Time Extended
/// (microseconds).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_date_time(item: *const kmip_item, out: *mut i64) -> bool {
    give(
        out,
        borrowed(item).and_then(|item| match item.value {
            Value::DateTime(value) | Value::DateTimeExtended(value) => Some(value),
            _ => None,
        }),
    )
}

/// The value of an Interval.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_interval(item: *const kmip_item, out: *mut u32) -> bool {
    give(
        out,
        borrowed(item).and_then(|item| match item.value {
            Value::Interval(value) => Some(value),
            _ => None,
        }),
    )
}

fn text_of(item: &kmip_item) -> Option<&str> {
    match &item.value {
        Value::TextString(text)
        | Value::Identifier(text)
        | Value::Reference(text)
        | Value::NameReference(text) => Some(text),
        _ => None,
    }
}

/// The text of a Text String, Identifier, Reference or Name Reference, as
/// UTF-8 bytes that belong to the item and do **not** end with a zero
/// byte; `data` is null if the item has no text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_text(item: *const kmip_item) -> kmip_bytes {
    borrowed(item)
        .and_then(text_of)
        .map_or(kmip_bytes::NONE, |text| kmip_bytes::of(text.as_bytes()))
}

/// The same text as C text, for the caller to free with
/// `kmip_string_free`; null if the item has no text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_copy_text(item: *const kmip_item) -> *mut c_char {
    guard_pointer(|| Some(memory::owned_text(text_of(borrowed(item)?)?)))
}

/// The bytes of a Byte String or Big Integer, which belong to the item;
/// `data` is null if it is neither.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_bytes(item: *const kmip_item) -> kmip_bytes {
    match borrowed(item).map(|item| &item.value) {
        Some(Value::ByteString(bytes) | Value::BigInteger(bytes)) => kmip_bytes::of(bytes),
        _ => kmip_bytes::NONE,
    }
}

/// The item as text for a person: names instead of numbers, one item per
/// line. For the caller to free with `kmip_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_describe(item: *const kmip_item) -> *mut c_char {
    guard_pointer(|| Some(memory::owned_text(&codec::describe(borrowed(item)?))))
}

/// TTLV, the binary encoding of the specification.
pub const KMIP_ENCODING_TTLV: u32 = 0;
/// JSON, as the KMIP profiles define it.
pub const KMIP_ENCODING_JSON: u32 = 1;
/// XML, as the KMIP profiles define it.
pub const KMIP_ENCODING_XML: u32 = 2;

/// The encoding a number of the header (`KMIP_ENCODING_*`) names.
pub(crate) fn encoding(number: u32) -> Result<Encoding, Failure> {
    match number {
        KMIP_ENCODING_TTLV => Ok(Encoding::Ttlv),
        KMIP_ENCODING_JSON => Ok(Encoding::Json),
        KMIP_ENCODING_XML => Ok(Encoding::Xml),
        _ => Err(Failure::argument(
            "the encoding is not one of KMIP_ENCODING_*",
        )),
    }
}

/// An encoding of a later Rust library that `encoding` never gives.
fn unknown_encoding() -> Failure {
    Failure::argument("the encoding is not one of KMIP_ENCODING_*")
}

fn codec_failure(error: impl std::fmt::Display) -> Failure {
    Failure::argument(error.to_string())
}

/// Writes an item in one of the three encodings: the bytes of TTLV, or the
/// UTF-8 text of JSON or XML (with no zero byte at the end). `out`, from
/// `KMIP_BUFFER_INIT`, is for the caller to free with `kmip_buffer_free`.
///
/// # Safety
/// `out` points to a `kmip_buffer` with at least `size` bytes; `error` is
/// null or a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_encode(
    item: *const kmip_item,
    encoding_number: u32,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = required(item)?;
        let bytes = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::encode(item).map_err(codec_failure)?,
            Encoding::Json => json::encode(item).map_err(codec_failure)?.into_bytes(),
            Encoding::Xml => xml::encode(item).map_err(codec_failure)?.into_bytes(),
            _ => return Err(unknown_encoding()),
        };
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { kmip_buffer::give(out, bytes) }
    })
}

/// Reads an item from one of the three encodings. `out` receives an item
/// for the caller to free.
///
/// # Safety
/// `data` points to `len` bytes; `out` to a place for a pointer; `error` is
/// null or a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_decode(
    encoding_number: u32,
    data: *const u8,
    len: usize,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        let bytes = unsafe { (kmip_bytes { data, len }).read() }
            .ok_or_else(|| Failure::argument("data is required"))?;
        let text = || std::str::from_utf8(&bytes).map_err(codec_failure);
        let item = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::decode(&bytes).map_err(codec_failure)?,
            Encoding::Json => json::decode(text()?).map_err(codec_failure)?,
            Encoding::Xml => xml::decode(text()?).map_err(codec_failure)?,
            _ => return Err(unknown_encoding()),
        };
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a place for a pointer.
        unsafe { out.write(Box::into_raw(Box::new(item))) };
        Ok(())
    })
}

/// How names are written and read in JSON and XML, besides the names of
/// the specification.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_naming {
    /// `sizeof(kmip_naming)`: set by `KMIP_NAMING_INIT`.
    pub size: usize,
    /// The products (`kmip_vendor_product`) whose names are understood
    /// when reading.
    pub vendors: kmip_list<*const c_char>,
    /// Whether their items are written by name instead of in hexadecimal.
    pub vendor_names: bool,
    /// Whether the enumeration values of KMIP are written in hexadecimal
    /// instead of by name.
    pub hexadecimal_enumerations: bool,
    /// Whether the tags of KMIP are written in hexadecimal instead of by
    /// name.
    pub hexadecimal_tags: bool,
    /// Whether masks are written as their numbers instead of the names of
    /// their bits.
    pub mask_numbers: bool,
    /// JSON only: whether Integer, Long Integer, Interval, Date-Time
    /// Extended and Boolean values are written as hexadecimal strings
    /// instead of JSON numbers and booleans.
    pub hexadecimal_numbers: bool,
    /// JSON only: whether Date-Time values are written in hexadecimal
    /// instead of ISO 8601 text.
    pub hexadecimal_date_times: bool,
    /// Whether structures are written with their type.
    pub structure_types: bool,
    /// XML only: whether the root element is in KMIP's namespace.
    pub xml_namespace: bool,
    /// Whether reading accepts only the forms the KMIP Profiles define,
    /// instead of also a name that differs from KMIP's only in underscores
    /// and a hexadecimal number with fewer digits than its width.
    pub strict_reading: bool,
}

/// # Safety
/// `naming` is null or points to a `kmip_naming` the caller initialised.
pub(crate) unsafe fn naming(naming: *const kmip_naming) -> Result<Naming, Failure> {
    if naming.is_null() {
        return Ok(Naming::default());
    }
    // SAFETY: the caller's promise; the structure starts with its size.
    let naming: kmip_naming = unsafe { memory::sized(naming) }?;
    let mut vendors = Vec::new();
    // SAFETY: a list of C text of the caller (kmipkit.h).
    for product in unsafe { naming.vendors.values() } {
        vendors.push(
            crate::client::vendor(*product).ok_or_else(|| {
                Failure::argument("vendors: the library knows no product called so")
            })?,
        );
    }
    let mut names = Naming::default();
    names.vendors = vendors;
    names.vendor_names = naming.vendor_names;
    names.hexadecimal_enumerations = naming.hexadecimal_enumerations;
    names.hexadecimal_tags = naming.hexadecimal_tags;
    names.mask_numbers = naming.mask_numbers;
    names.hexadecimal_numbers = naming.hexadecimal_numbers;
    names.hexadecimal_date_times = naming.hexadecimal_date_times;
    names.structure_types = naming.structure_types;
    names.xml_namespace = naming.xml_namespace;
    names.strict_reading = naming.strict_reading;
    Ok(names)
}

/// `kmip_item_encode` with the names said by `names` (null: those of the
/// specification only), which TTLV does not use.
///
/// # Safety
/// As `kmip_item_encode`; `names` is null or a `kmip_naming`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_encode_naming(
    item: *const kmip_item,
    encoding_number: u32,
    names: *const kmip_naming,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = required(item)?;
        // SAFETY: the caller's promise.
        let names = unsafe { naming(names) }?;
        let bytes = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::encode(item).map_err(codec_failure)?,
            Encoding::Json => json::encode_naming(item, &names)
                .map_err(codec_failure)?
                .into_bytes(),
            Encoding::Xml => xml::encode_naming(item, &names)
                .map_err(codec_failure)?
                .into_bytes(),
            _ => return Err(unknown_encoding()),
        };
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { kmip_buffer::give(out, bytes) }
    })
}

/// `kmip_item_decode` with the names said by `names` (null: those of the
/// specification only), which TTLV does not use.
///
/// # Safety
/// As `kmip_item_decode`; `names` is null or a `kmip_naming`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_decode_naming(
    encoding_number: u32,
    data: *const u8,
    len: usize,
    names: *const kmip_naming,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let (bytes, names) = unsafe { ((kmip_bytes { data, len }).read(), naming(names)?) };
        let bytes = bytes.ok_or_else(|| Failure::argument("data is required"))?;
        let text = || std::str::from_utf8(&bytes).map_err(codec_failure);
        let limits = ttlv::Limits::default();
        let item = match encoding(encoding_number)? {
            Encoding::Ttlv => ttlv::decode(&bytes).map_err(codec_failure)?,
            Encoding::Json => {
                json::decode_naming(text()?, &limits, &names).map_err(codec_failure)?
            }
            Encoding::Xml => xml::decode_naming(text()?, &limits, &names).map_err(codec_failure)?,
            _ => return Err(unknown_encoding()),
        };
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a place for a pointer.
        unsafe { out.write(Box::into_raw(Box::new(item))) };
        Ok(())
    })
}

/// The bits of a mask by the names the specification gives them, joined
/// with `" | "` (`"Encrypt | Decrypt"`); a bit the standard does not define
/// is written as its number, and no bit at all as `"0"`. `tag` says which
/// mask (`KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK`...). For the caller to free
/// with `kmip_string_free`. Null if the tag does not hold a mask.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_mask_describe(tag: u32, bits: u32) -> *mut c_char {
    guard_pointer(|| {
        let tag = Tag::from_value(tag)?;
        if !kmipkit::spec::holds_mask(tag) {
            return None;
        }
        let names: Vec<String> = (0..u32::BITS)
            .map(|bit| 1u32 << bit)
            .filter(|bit| bits & bit != 0)
            .map(|bit| match kmipkit::spec::value_name(tag, bit) {
                Some(name) => name.to_string(),
                None => format!("{bit:#010X}"),
            })
            .collect();
        let text = if names.is_empty() {
            "0".to_string()
        } else {
            names.join(" | ")
        };
        Some(memory::owned_text(&text))
    })
}

/// The name of a tag in the specification (`"Unique Identifier"`), or null
/// if the standard does not define it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_name(tag: u32) -> *const c_char {
    Tag::from_value(tag).map_or(ptr::null(), |tag| memory::static_text(tag.name()))
}

/// Whether the specification of `version` (`KMIP_VERSION_*`) defines the
/// tag. False if either is not one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_tag_in_version(tag: u32, version: u32) -> bool {
    match (Tag::from_value(tag), crate::client::version(version)) {
        (Some(tag), Ok(version)) => tag.is_defined_in(version),
        _ => false,
    }
}

/// The version of the binary interface this header describes. It changes
/// only when a program compiled against an older header could misbehave
/// with this library: a function removed or with another signature, a
/// structure changed other than by a field added at the end of one that
/// starts with its `size`, a constant of the library that changed its
/// value. Adding a function, a constant or such a field keeps it. A
/// program compares it with `kmip_abi_version()` before anything else;
/// the bindings refuse a library of another ABI. The rule is
/// docs/decisions/0021-versions-and-releases.md.
pub const KMIP_ABI_VERSION: u32 = 1;

/// The version of the binary interface of the library that is running:
/// what `KMIP_ABI_VERSION` was when it was built. A program compiled
/// against a header with another number must not use it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_abi_version() -> u32 {
    KMIP_ABI_VERSION
}

/// The version of the library (`"0.1.0"`), for information: which release
/// it is. Whether a program can use it is `kmip_abi_version()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_library_version() -> *const c_char {
    memory::static_text(env!("CARGO_PKG_VERSION"))
}

/// The name the specification gives to a value of the enumeration the tag
/// holds (`"Symmetric Key"` for `KMIP_TAG_OBJECT_TYPE` and
/// `KMIP_OBJECT_TYPE_SYMMETRIC_KEY`; `"Active"` for a *State*), or to one
/// bit of the mask it holds. Null if the tag holds neither or the standard
/// does not define the value. The tag says which enumeration: that of an
/// operation is `KMIP_TAG_OPERATION`, that of a *Result Reason*
/// `KMIP_TAG_RESULT_REASON`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_value_name(tag: u32, value: u32) -> *const c_char {
    Tag::from_value(tag)
        .and_then(|tag| kmipkit::spec::value_name(tag, value))
        .map_or(ptr::null(), memory::static_text)
}

/// The key (or secret) of an object as bytes: what is inside the *Key
/// Material* of a Symmetric Key, a Secret Data, a key in PKCS #8... as long
/// as it is not wrapped. `object` is the item of a response (`object` of
/// Get, for example), `version` the one of the client that got it
/// (`kmip_client_version`), and `out` (from `KMIP_BUFFER_INIT`) receives a
/// copy to free with `kmip_buffer_free`. Fails if the object has no such
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_object_key_bytes(
    object: *const kmip_item,
    version: u32,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use kmipkit::protocol::objects::ManagedObject;
    guard(error, || {
        let version = crate::client::version(version)?;
        let object = ManagedObject::decode(required(object)?, version)?;
        let bytes = object.key_bytes().ok_or_else(|| {
            Failure::argument(
                "the object has no key in bytes (it may be wrapped, or split in fields)",
            )
        })?;
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        // SAFETY: the caller gave a buffer (from KMIP_BUFFER_INIT).
        unsafe { kmip_buffer::give(out, bytes.to_vec()) }
    })
}
