//! Paths as filesystems and archives hold them: bytes, which need not be UTF-8. Two
//! paths are the same only if their bytes are, so no two files are ever taken for one.
//! Paths are held as [`RawPath`]s, from the command line on; [`Path`] is only the view
//! the filesystem's calls take.

use std::borrow::Borrow;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::ops::Deref;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

/// A path, or a part of one, as bytes. Displayed and serialized as [`Escaped`] text.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawPath(Vec<u8>);

impl RawPath {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The path as the filesystem's calls take it.
    pub fn as_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.0))
    }
}

impl AsRef<Path> for RawPath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

impl From<OsString> for RawPath {
    fn from(s: OsString) -> Self {
        RawPath(s.into_vec())
    }
}

impl From<PathBuf> for RawPath {
    fn from(path: PathBuf) -> Self {
        path.into_os_string().into()
    }
}

impl From<&Path> for RawPath {
    fn from(path: &Path) -> Self {
        RawPath(path.as_os_str().as_bytes().to_vec())
    }
}

impl From<Vec<u8>> for RawPath {
    fn from(bytes: Vec<u8>) -> Self {
        RawPath(bytes)
    }
}

impl From<&[u8]> for RawPath {
    fn from(bytes: &[u8]) -> Self {
        RawPath(bytes.to_vec())
    }
}

impl From<String> for RawPath {
    fn from(s: String) -> Self {
        RawPath(s.into_bytes())
    }
}

impl From<&str> for RawPath {
    fn from(s: &str) -> Self {
        RawPath(s.as_bytes().to_vec())
    }
}

impl Deref for RawPath {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// So that maps keyed by paths can be searched by `&[u8]`; the order is the same.
impl Borrow<[u8]> for RawPath {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq<str> for RawPath {
    fn eq(&self, other: &str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl PartialEq<&str> for RawPath {
    fn eq(&self, other: &&str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl fmt::Display for RawPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Escaped(&self.0).fmt(f)
    }
}

impl fmt::Debug for RawPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let escaped = Escaped(&self.0);
        write!(f, "\"{escaped}\"")
    }
}

impl Serialize for RawPath {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// Bytes as text that tells any two apart: UTF-8 as itself, but a backslash as `\\`,
/// and each byte that isn't part of UTF-8 as `\xNN`. Text with neither is unchanged, so
/// the paths and zone names of real systems read as they are. Width and alignment pad
/// the escaped text.
#[derive(Clone, Copy)]
pub struct Escaped<'a>(pub &'a [u8]);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Escaped(bytes) = *self;
        if let Ok(text) = std::str::from_utf8(bytes)
            && !text.contains('\\')
        {
            return f.pad(text);
        }
        let mut out = String::with_capacity(bytes.len() + 8);
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    c => out.push(c),
                }
            }
            for &b in chunk.invalid() {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend(['\\', 'x', char::from(HEX[usize::from(b >> 4)]), char::from(HEX[usize::from(b & 15)])]);
            }
        }
        f.pad(&out)
    }
}

/// The zone name for a path below a zoneinfo root, as [`Escaped`] text: a zone name is
/// text, and every name in the tz database is ASCII, so this is the path itself; other
/// bytes are kept apart all the same.
pub fn zone_name(path: &[u8]) -> String {
    Escaped(path).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_only_what_it_must() {
        assert_eq!(Escaped(b"America/Port-au-Prince").to_string(), "America/Port-au-Prince");
        assert_eq!(Escaped("caf\u{e9}".as_bytes()).to_string(), "caf\u{e9}");
        assert_eq!(Escaped(b"bad\xff\xfe").to_string(), r"bad\xff\xfe");
        // A backslash is escaped too, so the bytes of `\xff` and the byte 0xff differ.
        assert_eq!(Escaped(br"bad\xff").to_string(), r"bad\\xff");
        assert_eq!(Escaped(b"a\\b").to_string(), r"a\\b");
        assert_eq!(format!("[{:<6}]", Escaped(b"\xff")), r"[\xff  ]");
        assert_eq!(format!("[{:<4}]", Escaped(b"ab")), "[ab  ]");
    }

    #[test]
    fn paths_are_bytes() {
        let (a, b) = (RawPath::from(&b"bad\xff"[..]), RawPath::from(&b"bad\xfe"[..]));
        assert_ne!(a, b);
        assert_ne!(a.to_string(), b.to_string());
        assert_eq!(serde_json::to_string(&a).unwrap(), r#""bad\\xff""#);
        assert_eq!(format!("{a:?}"), r#""bad\xff""#);
    }
}
