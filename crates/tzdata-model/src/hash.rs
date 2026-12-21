use std::fmt;

use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};

/// A SHA-256 over a canonical serialization of expanded data.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentHash(pub [u8; 32]);

impl ContentHash {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        ContentHash(Sha256::digest(bytes).into())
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
        let h = ContentHash::of(b"");
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(h.to_string(), hex);
        assert_eq!(h.short().to_string(), &hex[..12]);
        assert_eq!(format!("{:<14}|", h.short()), format!("{}  |", &hex[..12]));
        assert_eq!(serde_json::to_string(&h).unwrap(), format!("\"{hex}\""));
    }
}
