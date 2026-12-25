//! The JDK's `lib/tzdb.dat`, written by `TzdbZoneRulesCompiler`.
//!
//! Only the header is read for now: the format version, the tzdb release labels and
//! the zone IDs. Decoding the serialized `ZoneRules` comes later.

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

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Result<u8, TzdbDatError> {
        let v = *self.b.get(self.i).ok_or(TzdbDatError::Truncated)?;
        self.i += 1;
        Ok(v)
    }

    fn u16(&mut self) -> Result<usize, TzdbDatError> {
        Ok(((self.u8()? as usize) << 8) | self.u8()? as usize)
    }

    /// Java's `writeUTF`: a length, then modified UTF-8, which is UTF-8 for every
    /// string without NUL or characters outside the BMP. Zone IDs and release labels
    /// are ASCII.
    fn utf(&mut self) -> Result<String, TzdbDatError> {
        let n = self.u16()?;
        let s = self.b.get(self.i..self.i + n).ok_or(TzdbDatError::Truncated)?;
        self.i += n;
        String::from_utf8(s.to_vec()).map_err(|_| TzdbDatError::NotUtf8)
    }
}

/// Read the header: a format version byte (1), `TZDB`, the release labels and the
/// region IDs, as `TzdbZoneRulesProvider` reads them.
pub fn read_header(bytes: &[u8]) -> Result<TzdbDatHeader, TzdbDatError> {
    let mut r = Reader { b: bytes, i: 0 };
    let format = r.u8()?;
    if r.utf().ok().as_deref() != Some("TZDB") {
        return Err(TzdbDatError::BadMagic);
    }
    if format != 1 {
        return Err(TzdbDatError::UnsupportedVersion(format));
    }
    let releases = (0..r.u16()?).map(|_| r.utf()).collect::<Result<_, _>>()?;
    let region_ids = (0..r.u16()?).map(|_| r.utf()).collect::<Result<_, _>>()?;
    Ok(TzdbDatHeader { releases, region_ids })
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
    fn reads_header() {
        let mut b = header(1, &["2024a"], &["Europe/Kyiv", "UTC"]);
        b.extend_from_slice(&[0, 0]);
        let h = read_header(&b).unwrap();
        assert_eq!(h.releases, ["2024a"]);
        assert_eq!(h.region_ids, ["Europe/Kyiv", "UTC"]);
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
