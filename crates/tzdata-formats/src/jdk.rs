//! The JDK's `lib/tzdb.dat`, written by `TzdbZoneRulesCompiler`.
//!
//! Only the header is read for now: the format version, the tzdb release labels and
//! the zone IDs. Decoding the serialized `ZoneRules` comes later.

use std::io::{self, Read};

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

/// A header field, or why it couldn't be read.
enum ReadError {
    Format(TzdbDatError),
    Io(io::Error),
}

impl From<TzdbDatError> for ReadError {
    fn from(e: TzdbDatError) -> Self {
        ReadError::Format(e)
    }
}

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
    read_header_from(bytes).expect("reading a slice fails only at its end")
}

/// [`read_header`] from a stream, reading no further than the header: the I/O error
/// that stopped it, or the header or what is wrong with it.
pub fn read_header_from(reader: impl Read) -> io::Result<Result<TzdbDatHeader, TzdbDatError>> {
    match (Reader { r: io::BufReader::new(reader) }).header() {
        Ok(header) => Ok(Ok(header)),
        Err(ReadError::Format(e)) => Ok(Err(e)),
        Err(ReadError::Io(e)) => Err(e),
    }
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

    #[test]
    fn rejects_bad_headers() {
        use TzdbDatError::*;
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
}
