use std::fmt;

use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::civil::Timestamp;

/// A SHA-256 over a canonical encoding of expanded data, for comparing copies within one run.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentHash(pub [u8; 32]);

impl ContentHash {
    /// The hash of `value`'s canonical encoding. It identifies behavior within one run,
    /// for comparing copies; it is not meant to be stored or compared across versions.
    pub(crate) fn of<T: Canonical + ?Sized>(value: &T) -> Self {
        let mut e = Encoder(Sha256::new());
        value.encode(&mut e);
        ContentHash(e.0.finalize().into())
    }

    /// Displays as the first 12 hex digits, for human-readable reports.
    pub fn short(&self) -> ShortHash {
        ShortHash(self.0[..6].try_into().unwrap())
    }
}

/// Displays as 64 hex digits, honoring the caller's width and alignment.
impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(f, &self.0)
    }
}

fn hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    let mut buf = [0u8; 64];
    for (i, b) in bytes.iter().enumerate() {
        buf[2 * i] = b"0123456789abcdef"[(b >> 4) as usize];
        buf[2 * i + 1] = b"0123456789abcdef"[(b & 0xf) as usize];
    }
    f.pad(std::str::from_utf8(&buf[..2 * bytes.len()]).map_err(|_| fmt::Error)?)
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHash({})", self.short())
    }
}

impl Serialize for ContentHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// A byte encoding that is the same on every platform and compiler version, unlike what
/// [`std::hash::Hash`] feeds a hasher, and that never encodes two values the same way.
/// Content hashes are computed over it.
pub(crate) trait Canonical {
    fn encode(&self, e: &mut Encoder);
}

/// Writes a canonical encoding straight into SHA-256: integers little-endian, byte
/// strings and sequences prefixed with their length as a u64.
pub(crate) struct Encoder(Sha256);

impl Encoder {
    pub fn bool(&mut self, v: bool) {
        self.0.update([v as u8]);
    }

    pub fn i32(&mut self, v: i32) {
        self.0.update(v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.0.update(v.to_le_bytes());
    }

    pub fn timestamp(&mut self, t: Timestamp) {
        self.0.update(t.unix_secs().to_le_bytes());
    }

    pub fn str(&mut self, s: &str) {
        self.u64(s.len() as u64);
        self.0.update(s.as_bytes());
    }

    pub fn hash(&mut self, h: &ContentHash) {
        self.0.update(h.0);
    }

    pub fn seq<'a, T: Canonical + 'a>(&mut self, items: impl ExactSizeIterator<Item = &'a T>) {
        self.u64(items.len() as u64);
        for item in items {
            item.encode(self);
        }
    }
}

/// The first 6 bytes of a [`ContentHash`], displayed as 12 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ShortHash([u8; 6]);

impl fmt::Display for ShortHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(f, &self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        let h = ContentHash(Sha256::digest(b"").into());
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(h.to_string(), hex);
        assert_eq!(h.short().to_string(), &hex[..12]);
        assert_eq!(format!("{:<14}|", h.short()), format!("{}  |", &hex[..12]));
        assert_eq!(serde_json::to_string(&h).unwrap(), format!("\"{hex}\""));
    }

    struct Strs(Vec<&'static str>);

    impl Canonical for Strs {
        fn encode(&self, e: &mut Encoder) {
            self.0.iter().for_each(|s| e.str(s));
        }
    }

    #[test]
    fn length_prefixes_keep_values_apart() {
        let h = |v: Vec<&'static str>| ContentHash::of(&Strs(v));
        assert_ne!(h(vec!["AB", "C"]), h(vec!["A", "BC"]));
        assert_ne!(h(vec!["", "A"]), h(vec!["A", ""]));
        // The encoding is exactly: u64 length, then "AB".
        let bytes = [&2u64.to_le_bytes()[..], b"AB"].concat();
        assert_eq!(h(vec!["AB"]), ContentHash(Sha256::digest(&bytes).into()));
    }
}
