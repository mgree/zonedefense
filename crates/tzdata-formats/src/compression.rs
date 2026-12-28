//! A stream's compression, by its magic number. Gzip is undone; zstd, xz and bzip2 are
//! recognized, so that an error can name them, but not read.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read};

use thiserror::Error;

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Whether `head`, the start of a stream, is gzip's.
pub fn is_gzip(head: &[u8]) -> bool {
    head.starts_with(&GZIP_MAGIC)
}

/// A compression recognized but not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsupported {
    Zstd,
    Xz,
    Bzip2,
}

impl Unsupported {
    /// The compression `head`, the start of a stream, has, by its magic number.
    pub fn of(head: &[u8]) -> Option<Unsupported> {
        [
            (&[0x28, 0xb5, 0x2f, 0xfd][..], Unsupported::Zstd),
            (&[0xfd, b'7', b'z', b'X', b'Z', 0], Unsupported::Xz),
            (b"BZh", Unsupported::Bzip2),
        ]
        .into_iter()
        .find_map(|(magic, c)| head.starts_with(magic).then_some(c))
    }
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unsupported::Zstd => "zstd",
            Unsupported::Xz => "xz",
            Unsupported::Bzip2 => "bzip2",
        })
    }
}

#[derive(Debug, Error)]
pub enum DecompressError {
    #[error("{0}-compressed, which can't be read yet; decompress it first")]
    Unsupported(Unsupported),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// `reader`, gunzipped if it starts with gzip's magic number (gzip members one after
/// another, as `cat a.gz b.gz` makes, are read as one stream), else as it is.
pub fn gunzipped<'a>(mut reader: impl BufRead + 'a) -> io::Result<Box<dyn Read + 'a>> {
    Ok(if is_gzip(reader.fill_buf()?) { Box::new(flate2::read::MultiGzDecoder::new(reader)) } else { Box::new(reader) })
}

/// `reader` [`gunzipped`], or an error if it is compressed some way that can't be read.
pub fn decompressed<'a>(reader: impl Read + 'a) -> Result<Box<dyn Read + 'a>, DecompressError> {
    let mut reader = BufReader::with_capacity(64 << 10, reader);
    if let Some(c) = Unsupported::of(reader.fill_buf()?) {
        return Err(DecompressError::Unsupported(c));
    }
    Ok(gunzipped(reader)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn read_all(r: impl Read) -> Vec<u8> {
        let mut out = Vec::new();
        let mut r = r;
        r.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn undoes_gzip_and_names_the_rest() {
        let gzip = |bytes: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(bytes).unwrap();
            e.finish().unwrap()
        };
        assert_eq!(read_all(decompressed(&b"plain"[..]).unwrap()), b"plain");
        assert_eq!(read_all(decompressed(&gzip(b"one")[..]).unwrap()), b"one");
        let two = [gzip(b"one, "), gzip(b"two")].concat();
        assert_eq!(read_all(decompressed(&two[..]).unwrap()), b"one, two");
        assert_eq!(read_all(decompressed(&[][..]).unwrap()), b"");
        for (magic, c) in [
            (&[0x28, 0xb5, 0x2f, 0xfd][..], Unsupported::Zstd),
            (b"\xfd7zXZ\0", Unsupported::Xz),
            (b"BZh9", Unsupported::Bzip2),
        ] {
            let stream = [magic, &[0; 64]].concat();
            match decompressed(&stream[..]) {
                Err(DecompressError::Unsupported(x)) if x == c => {}
                Err(e) => panic!("{e:?}"),
                Ok(_) => panic!("{c} decompressed"),
            }
        }
    }
}
