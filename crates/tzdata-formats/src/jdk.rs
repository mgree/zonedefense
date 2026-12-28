//! The JDK's `lib/tzdb.dat`, written by `TzdbZoneRulesCompiler`.
//!
//! Only the header is read for now: the format version, the tzdb release labels and
//! the zone IDs. Decoding the serialized `ZoneRules` comes later.

use std::io::{self, BufRead, Read};

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TzdbDatError {
    #[error("not a tzdb.dat file")]
    BadMagic,
    #[error("unsupported tzdb.dat format version {0}")]
    UnsupportedVersion(u8),
    #[error("truncated tzdb.dat header")]
    Truncated,
    #[error("tzdb.dat string not UTF-8")]
    NotUtf8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzdbDatHeader {
    /// Release labels, such as `2024a`. Exactly one in every JDK since 8.
    pub releases: Vec<String>,
    /// Zone IDs, such as `Europe/Paris`.
    pub region_ids: Vec<String>,
}

/// Why a header couldn't be read from a stream: what is wrong with it, or the I/O error
/// that stopped the reading.
#[derive(Debug, Error)]
pub enum ReadError {
    #[error(transparent)]
    Format(#[from] TzdbDatError),
    #[error(transparent)]
    Io(io::Error),
}

/// Running out of input partway is a truncated header, as for a slice.
impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => ReadError::Format(TzdbDatError::Truncated),
            _ => ReadError::Io(e),
        }
    }
}

struct Reader<R> {
    r: R,
}

impl<R: Read> Reader<R> {
    fn u8(&mut self) -> Result<u8, ReadError> {
        let mut b = [0];
        self.r.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn u16(&mut self) -> Result<usize, ReadError> {
        let mut b = [0; 2];
        self.r.read_exact(&mut b)?;
        Ok(u16::from_be_bytes(b) as usize)
    }

    /// Java's `writeUTF`: a length, then modified UTF-8, which is UTF-8 for every
    /// string without NUL or characters outside the BMP. Zone IDs and release labels
    /// are ASCII.
    fn utf(&mut self) -> Result<String, ReadError> {
        let mut s = vec![0; self.u16()?];
        self.r.read_exact(&mut s)?;
        Ok(String::from_utf8(s).map_err(|_| TzdbDatError::NotUtf8)?)
    }

    fn header(&mut self) -> Result<TzdbDatHeader, ReadError> {
        let format = self.u8()?;
        match self.utf() {
            Ok(magic) if magic == "TZDB" => {}
            Err(ReadError::Io(e)) => return Err(ReadError::Io(e)),
            _ => return Err(TzdbDatError::BadMagic.into()),
        }
        if format != 1 {
            return Err(TzdbDatError::UnsupportedVersion(format).into());
        }
        let releases = (0..self.u16()?).map(|_| self.utf()).collect::<Result<_, _>>()?;
        let region_ids = (0..self.u16()?).map(|_| self.utf()).collect::<Result<_, _>>()?;
        Ok(TzdbDatHeader { releases, region_ids })
    }
}

/// Read the header: a format version byte (1), `TZDB`, the release labels and the
/// region IDs, as `TzdbZoneRulesProvider` reads them.
pub fn read_header(bytes: &[u8]) -> Result<TzdbDatHeader, TzdbDatError> {
    read_header_from(bytes).map_err(|e| match e {
        ReadError::Format(e) => e,
        ReadError::Io(e) => panic!("reading a slice fails only at its end, not with {e}"),
    })
}

/// [`read_header`] from a stream, reading no further than the header. The reads are
/// small, so `reader` should be buffered: a slice is, and a file can be wrapped in a
/// [`BufReader`](io::BufReader).
pub fn read_header_from(reader: impl BufRead) -> Result<TzdbDatHeader, ReadError> {
    Reader { r: reader }.header()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u16).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    fn header(format: u8, releases: &[&str], ids: &[&str]) -> Vec<u8> {
        let mut b = vec![format];
        utf(&mut b, "TZDB");
        for list in [releases, ids] {
            b.extend_from_slice(&(list.len() as u16).to_be_bytes());
            list.iter().for_each(|s| utf(&mut b, s));
        }
        b
    }

    use TzdbDatError::*;

    #[test]
    fn rejects_bad_headers() {
        assert_eq!(read_header(b"PK\x03\x04"), Err(BadMagic));
        assert_eq!(read_header(b""), Err(Truncated));
        assert_eq!(read_header(&header(2, &["2024a"], &[])), Err(UnsupportedVersion(2)));
        let good = header(1, &["2024a"], &["UTC"]);
        for n in 7..good.len() {
            assert_eq!(read_header(&good[..n]), Err(Truncated), "cut to {n}");
        }
        let mut bad = header(1, &["2024a"], &["UTC"]);
        *bad.last_mut().unwrap() = 0xff;
        assert_eq!(read_header(&bad), Err(NotUtf8));
    }

    /// A stream that fails partway gives its error; one that ends partway, a truncated
    /// header.
    #[test]
    fn reads_from_streams() {
        struct Fails;
        impl Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("disk on fire"))
            }
        }
        let good = header(1, &["2024a"], &["UTC", "Europe/Paris"]);
        for n in 0..good.len() {
            let failing = io::BufReader::new((&good[..n]).chain(Fails));
            match read_header_from(failing) {
                Err(ReadError::Io(e)) if e.to_string() == "disk on fire" => {}
                other => panic!("cut to {n}: {other:?}"),
            }
            let ended = io::BufReader::new(&good[..n]);
            // Cut within `TZDB`, it isn't a tzdb.dat; before or after, it's truncated.
            let expected = if (1..7).contains(&n) { BadMagic } else { Truncated };
            match read_header_from(ended) {
                Err(ReadError::Format(e)) if e == expected => {}
                other => panic!("cut to {n}: {other:?}"),
            }
        }
        let header = read_header_from(io::BufReader::new(&good[..])).unwrap();
        assert_eq!(header.region_ids, ["UTC", "Europe/Paris"]);
    }
}
