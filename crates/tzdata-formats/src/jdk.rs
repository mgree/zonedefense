//! The JDK's `lib/tzdb.dat`, written by `TzdbZoneRulesCompiler`.
//!
//! Only the header is read for now: the format version, the tzdb release labels and
//! the zone IDs. Decoding the serialized `ZoneRules` comes later.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TzdbDatError {
    #[error("not a tzdb.dat file")]
    BadMagic,
    #[error("truncated tzdb.dat header")]
    Truncated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzdbDatHeader {
    /// Release labels, such as `2024a`. Normally exactly one.
    pub versions: Vec<String>,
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

    /// Java's modified UTF-8 `writeUTF`; zone IDs are ASCII in practice.
    fn utf(&mut self) -> Result<String, TzdbDatError> {
        let n = self.u16()?;
        let s = self.b.get(self.i..self.i + n).ok_or(TzdbDatError::Truncated)?;
        self.i += n;
        Ok(String::from_utf8_lossy(s).into_owned())
    }
}

pub fn read_header(bytes: &[u8]) -> Result<TzdbDatHeader, TzdbDatError> {
    let mut r = Reader { b: bytes, i: 0 };
    if r.u8()? != 1 || r.utf()? != "TZDB" {
        return Err(TzdbDatError::BadMagic);
    }
    let versions = (0..r.u16()?).map(|_| r.utf()).collect::<Result<_, _>>()?;
    let region_ids = (0..r.u16()?).map(|_| r.utf()).collect::<Result<_, _>>()?;
    Ok(TzdbDatHeader { versions, region_ids })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u16).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn reads_header() {
        let mut b = vec![1];
        utf(&mut b, "TZDB");
        b.extend_from_slice(&1u16.to_be_bytes());
        utf(&mut b, "2024a");
        b.extend_from_slice(&2u16.to_be_bytes());
        utf(&mut b, "Europe/Kyiv");
        utf(&mut b, "UTC");
        b.extend_from_slice(&[0, 0]);
        let h = read_header(&b).unwrap();
        assert_eq!(h.versions, vec!["2024a"]);
        assert_eq!(h.region_ids, vec!["Europe/Kyiv", "UTC"]);
        assert_eq!(read_header(b"PK\x03\x04"), Err(TzdbDatError::BadMagic));
    }
}
