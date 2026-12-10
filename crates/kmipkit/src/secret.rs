//! Values that are erased from memory when they are dropped.
//!
//! Freeing memory does not clear it: a key that was in a `Vec<u8>` stays in
//! the process until something else overwrites it, and can end up in a core
//! dump or in swap. [`Secret`] overwrites its value with zeros on drop, using
//! the [`zeroize`] crate so that the compiler cannot remove the write.
//!
//! The fields of [`protocol`](crate::protocol) that hold key material,
//! passwords or the data of cryptographic operations are `Secret`s;
//! [`docs/secrets.md`] lists them and says what is, and is not, erased.
//!
//! [`docs/secrets.md`]: https://github.com/NeverWe1come/KMIPKit/blob/main/docs/secrets.md
//!
//! ```
//! use kmipkit::Secret;
//!
//! let key = Secret::from(vec![0x2B; 32]);
//! assert_eq!(key.len(), 32);               // reads like the value inside
//! assert_eq!(format!("{key:?}"), "<redacted>");
//! let copy: Vec<u8> = key.to_vec();        // a copy that is NOT erased
//! # let _ = copy;
//! ```

use std::fmt;
use std::ops::Deref;

use zeroize::{Zeroize, Zeroizing};

/// What `Debug` shows in place of a secret.
pub(crate) const REDACTED: &str = "<redacted>";

/// A value that is overwritten with zeros when dropped: `Secret<Vec<u8>>`
/// for bytes, `Secret<String>` for text.
///
/// It dereferences to the value inside, so it is read like one, but only
/// read: there is no `DerefMut`. A value that could be changed in place could
/// be moved out (`std::mem::take`) or grown (`push`, `extend`), and a buffer
/// that grows leaves its old copy in freed memory, unerased. To change a
/// secret, make a new one. Copying the value out (`to_vec`, `to_string`)
/// makes a copy that is the caller's to erase. `Debug` never shows the
/// value, and `==` takes the same time wherever the first difference is.
#[derive(Clone, Default)]
pub struct Secret<T: Zeroize>(Zeroizing<T>);

impl<T: Zeroize> Secret<T> {
    /// Takes ownership of `value`, which is erased when the secret is dropped.
    pub fn new(value: T) -> Secret<T> {
        Secret(Zeroizing::new(value))
    }

    /// The value, to change in place: for the crate alone, which takes care
    /// not to grow a buffer beyond what it reserved.
    pub(crate) fn value_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> From<T> for Secret<T> {
    fn from(value: T) -> Secret<T> {
        Secret::new(value)
    }
}

impl From<&[u8]> for Secret<Vec<u8>> {
    fn from(bytes: &[u8]) -> Secret<Vec<u8>> {
        Secret::new(bytes.to_vec())
    }
}

impl<const N: usize> From<&[u8; N]> for Secret<Vec<u8>> {
    fn from(bytes: &[u8; N]) -> Secret<Vec<u8>> {
        Secret::new(bytes.to_vec())
    }
}

/// The array given is erased once copied. An array is `Copy`, so the one the
/// caller still has (or the bytes a move left behind) is a copy this cannot
/// reach: the caller's to erase.
impl<const N: usize> From<[u8; N]> for Secret<Vec<u8>> {
    fn from(mut bytes: [u8; N]) -> Secret<Vec<u8>> {
        let secret = Secret::new(bytes.to_vec());
        bytes.zeroize();
        secret
    }
}

impl From<&str> for Secret<String> {
    fn from(text: &str) -> Secret<String> {
        Secret::new(text.to_string())
    }
}

impl<T: Zeroize> Deref for Secret<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize + AsRef<[u8]>> AsRef<[u8]> for Secret<T> {
    fn as_ref(&self) -> &[u8] {
        (*self.0).as_ref()
    }
}

impl AsRef<str> for Secret<String> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<T: Zeroize + AsRef<[u8]>> PartialEq for Secret<T> {
    /// Compares in constant time for values of the same length.
    fn eq(&self, other: &Secret<T>) -> bool {
        let (a, b): (&[u8], &[u8]) = (self.as_ref(), other.as_ref());
        a.len() == b.len() && openssl::memcmp::eq(a, b)
    }
}

impl<T: Zeroize + AsRef<[u8]>> Eq for Secret<T> {}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_like_the_value_inside() {
        let key = Secret::from(vec![1u8, 2, 3]);
        assert_eq!(key.len(), 3);
        assert_eq!(key.as_slice(), [1, 2, 3]);
        let password = Secret::from("hunter2");
        assert_eq!(password.as_str(), "hunter2");
    }

    #[test]
    fn debug_does_not_show_the_value() {
        assert_eq!(format!("{:?}", Secret::from("hunter2")), "<redacted>");
        assert_eq!(
            format!("{:?}", Some(Secret::from(b"key"))),
            "Some(<redacted>)"
        );
    }

    #[test]
    fn equality_compares_the_values() {
        assert_eq!(Secret::from(b"abc"), Secret::from(b"abc"));
        assert_ne!(Secret::from(b"abc"), Secret::from(b"abd"));
        assert_ne!(Secret::from(b"abc"), Secret::from(b"abcd"));
        assert_eq!(Secret::from(b""), Secret::<Vec<u8>>::default());
    }

    #[test]
    fn the_value_is_erased_in_place() {
        // What drop does, observed while the memory is still ours to read.
        let mut key = Secret::from(vec![0xAAu8; 16]);
        key.0.zeroize();
        assert!(key.is_empty());
        assert!(key.capacity() >= 16);
    }
}
