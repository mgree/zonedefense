//! TZif (RFC 8536) reading and writing.

use thiserror::Error;
use tzdata_model::{LocalTimeType, PosixTz, RawZone, Timestamp};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TzifError {
    #[error("not a TZif file")]
    BadMagic,
    #[error("unsupported TZif version byte {0:#04x}")]
    BadVersion(u8),
    #[error("truncated TZif data")]
    Truncated,
    #[error("invalid TZif data: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Footer(#[from] tzdata_model::posix::ParseError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzifType {
    pub utoff: i32,
    pub is_dst: bool,
    pub abbr: String,
}

/// The data of one TZif file. When the file has a 64-bit (version 2+) block, that block
/// is the one read; the version 1 block is ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tzif {
    /// 1 to 4.
    pub version: u8,
    /// Transition times as stored: seconds since 1970, but counting leap seconds in a
    /// file with leap records, so not Unix time until [`Tzif::to_raw_zone`] converts them.
    pub transitions: Vec<i64>,
    pub transition_types: Vec<u8>,
    pub types: Vec<TzifType>,
    /// Leap-second records: (occurrence, cumulative correction).
    pub leaps: Vec<(i64, i32)>,
    /// The POSIX TZ footer; `None` for version 1 data, `Some("")` for an empty footer.
    pub footer: Option<String>,
}

pub fn is_tzif(bytes: &[u8]) -> bool {
    bytes.starts_with(b"TZif")
}

struct Header {
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

const HEADER_LEN: usize = 44;

impl Header {
    fn read(b: &[u8]) -> Result<(u8, Header), TzifError> {
        if !is_tzif(b) {
            return Err(TzifError::BadMagic);
        }
        if b.len() < HEADER_LEN {
            return Err(TzifError::Truncated);
        }
        let version = match b[4] {
            0 => 1,
            v @ b'2'..=b'4' => v - b'0',
            v => return Err(TzifError::BadVersion(v)),
        };
        let n = |i: usize| u32::from_be_bytes(b[20 + 4 * i..24 + 4 * i].try_into().unwrap()) as usize;
        Ok((
            version,
            Header { isutcnt: n(0), isstdcnt: n(1), leapcnt: n(2), timecnt: n(3), typecnt: n(4), charcnt: n(5) },
        ))
    }

    fn block_len(&self, time_size: usize) -> usize {
        self.timecnt * time_size
            + self.timecnt
            + self.typecnt * 6
            + self.charcnt
            + self.leapcnt * (time_size + 4)
            + self.isstdcnt
            + self.isutcnt
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TzifError> {
        let s = self.b.get(self.i..self.i + n).ok_or(TzifError::Truncated)?;
        self.i += n;
        Ok(s)
    }

    fn time(&mut self, size: usize) -> Result<i64, TzifError> {
        let s = self.take(size)?;
        Ok(if size == 4 {
            i32::from_be_bytes(s.try_into().unwrap()) as i64
        } else {
            i64::from_be_bytes(s.try_into().unwrap())
        })
    }

    fn i32(&mut self) -> Result<i32, TzifError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
}

impl Tzif {
    pub fn parse(bytes: &[u8]) -> Result<Tzif, TzifError> {
        let (version, h1) = Header::read(bytes)?;
        let v1_end = HEADER_LEN + h1.block_len(4);
        if version == 1 {
            return Self::parse_block(1, &h1, &bytes[HEADER_LEN..], 4).map(|(t, _)| t);
        }
        let rest = bytes.get(v1_end..).ok_or(TzifError::Truncated)?;
        let (version2, h2) = Header::read(rest)?;
        if version2 != version {
            return Err(TzifError::Invalid("header versions disagree"));
        }
        let (mut tzif, used) = Self::parse_block(version, &h2, &rest[HEADER_LEN..], 8)?;
        let footer = &rest[HEADER_LEN + used..];
        let footer = footer
            .strip_prefix(b"\n")
            .and_then(|f| f.iter().position(|&c| c == b'\n').map(|end| &f[..end]))
            .ok_or(TzifError::Invalid("missing footer"))?;
        let footer = std::str::from_utf8(footer).map_err(|_| TzifError::Invalid("footer is not UTF-8"))?;
        tzif.footer = Some(footer.to_string());
        Ok(tzif)
    }

    fn parse_block(version: u8, h: &Header, b: &[u8], tsize: usize) -> Result<(Tzif, usize), TzifError> {
        if h.typecnt == 0 {
            return Err(TzifError::Invalid("no local time types"));
        }
        if h.charcnt == 0 {
            return Err(TzifError::Invalid("no abbreviation characters"));
        }
        let mut r = Reader { b, i: 0 };
        let transitions = (0..h.timecnt).map(|_| r.time(tsize)).collect::<Result<Vec<_>, _>>()?;
        if transitions.windows(2).any(|w| w[0] >= w[1]) {
            return Err(TzifError::Invalid("transition times not ascending"));
        }
        let transition_types = r.take(h.timecnt)?.to_vec();
        if transition_types.iter().any(|&t| t as usize >= h.typecnt) {
            return Err(TzifError::Invalid("transition type out of range"));
        }
        let mut raw_types = Vec::with_capacity(h.typecnt);
        for _ in 0..h.typecnt {
            let utoff = r.i32()?;
            let t = r.take(2)?;
            raw_types.push((utoff, t[0], t[1] as usize));
        }
        let chars = r.take(h.charcnt)?;
        let mut types = Vec::with_capacity(h.typecnt);
        for (utoff, is_dst, idx) in raw_types {
            if is_dst > 1 {
                return Err(TzifError::Invalid("bad isdst flag"));
            }
            let tail = chars.get(idx..).ok_or(TzifError::Invalid("abbreviation index out of range"))?;
            let end = tail.iter().position(|&c| c == 0).ok_or(TzifError::Invalid("unterminated abbreviation"))?;
            types.push(TzifType {
                utoff,
                is_dst: is_dst == 1,
                abbr: String::from_utf8_lossy(&tail[..end]).into_owned(),
            });
        }
        let mut leaps = Vec::with_capacity(h.leapcnt);
        for _ in 0..h.leapcnt {
            let occ = r.time(tsize)?;
            leaps.push((occ, r.i32()?));
        }
        r.take(h.isstdcnt + h.isutcnt)?;
        Ok((Tzif { version, transitions, transition_types, types, leaps, footer: None }, r.i))
    }

    fn ltt(&self, idx: u8) -> LocalTimeType {
        let t = &self.types[idx as usize];
        LocalTimeType { utoff: t.utoff, is_dst: t.is_dst, abbr: t.abbr.clone() }
    }

    /// Convert to the canonical raw form. Times in leap-second ("right") files are
    /// converted to POSIX time, so they compare equal to their POSIX counterparts.
    pub fn to_raw_zone(&self) -> Result<RawZone, TzifError> {
        let correction = |t: i64| -> i64 {
            match self.leaps.partition_point(|(occ, _)| *occ <= t) {
                0 => 0,
                i => self.leaps[i - 1].1 as i64,
            }
        };
        let transitions = self
            .transitions
            .iter()
            .zip(&self.transition_types)
            .map(|(&t, &ty)| (Timestamp::from_unix_secs(t - correction(t)), self.ltt(ty)))
            .collect();
        let footer = match self.footer.as_deref() {
            None | Some("") => None,
            Some(f) => Some(PosixTz::parse(f)?),
        };
        Ok(RawZone { initial: Some(self.ltt(0)), transitions, footer, limited_2038: self.version == 1 })
    }

    /// Serialize. Version 2+ output carries a version 1 block holding the transitions
    /// that fit in 32 bits, as zic's "fat" output does; leap records are not supported.
    pub fn to_bytes(&self) -> Vec<u8> {
        assert!(self.leaps.is_empty(), "writing leap-second records is not supported");
        let mut chars: Vec<u8> = Vec::new();
        let mut abbr_idx = Vec::new();
        for t in &self.types {
            let needle: Vec<u8> = t.abbr.bytes().chain([0]).collect();
            let at = chars.windows(needle.len()).position(|w| w == needle).unwrap_or_else(|| {
                chars.extend_from_slice(&needle);
                chars.len() - needle.len()
            });
            abbr_idx.push(at as u8);
        }
        let mut out = Vec::new();
        let block = |out: &mut Vec<u8>, version: u8, tsize: usize| {
            let keep: Vec<usize> = (0..self.transitions.len())
                .filter(|&i| tsize == 8 || i32::try_from(self.transitions[i]).is_ok())
                .collect();
            out.extend_from_slice(b"TZif");
            out.push(if version == 1 { 0 } else { b'0' + version });
            out.extend_from_slice(&[0; 15]);
            for n in [0, 0, 0, keep.len(), self.types.len(), chars.len()] {
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
            for &i in &keep {
                let t = self.transitions[i];
                if tsize == 4 {
                    out.extend_from_slice(&(t as i32).to_be_bytes());
                } else {
                    out.extend_from_slice(&t.to_be_bytes());
                }
            }
            for &i in &keep {
                out.push(self.transition_types[i]);
            }
            for (t, &idx) in self.types.iter().zip(&abbr_idx) {
                out.extend_from_slice(&t.utoff.to_be_bytes());
                out.push(t.is_dst as u8);
                out.push(idx);
            }
            out.extend_from_slice(&chars);
        };
        block(&mut out, self.version, 4);
        if self.version >= 2 {
            block(&mut out, self.version, 8);
            out.push(b'\n');
            out.extend_from_slice(self.footer.as_deref().unwrap_or("").as_bytes());
            out.push(b'\n');
        }
        out
    }
}

/// Parse TZif bytes straight to a raw zone.
pub fn parse_raw(bytes: &[u8]) -> Result<RawZone, TzifError> {
    Tzif::parse(bytes)?.to_raw_zone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tzdata_model::Window;
    use tzdata_model::civil::parse_time;

    fn sample(version: u8) -> Tzif {
        Tzif {
            version,
            transitions: vec![-2_717_650_800, 1_710_054_000, 1_730_613_600, 3_000_000_000],
            transition_types: vec![1, 2, 1, 2],
            types: vec![
                TzifType { utoff: -17_762, is_dst: false, abbr: "LMT".into() },
                TzifType { utoff: -18_000, is_dst: false, abbr: "EST".into() },
                TzifType { utoff: -14_400, is_dst: true, abbr: "EDT".into() },
            ],
            leaps: vec![],
            footer: (version >= 2).then(|| "EST5EDT,M3.2.0,M11.1.0".into()),
        }
    }

    #[test]
    fn round_trip_v2() {
        let t = sample(2);
        assert_eq!(Tzif::parse(&t.to_bytes()).unwrap(), t);
        let t4 = sample(4);
        assert_eq!(Tzif::parse(&t4.to_bytes()).unwrap(), t4);
    }

    #[test]
    fn v1_drops_64_bit_times() {
        let t = sample(1);
        let parsed = Tzif::parse(&t.to_bytes()).unwrap();
        // Both 1883 and 2065 fall outside the 32-bit range.
        assert_eq!(parsed.transitions.len(), 2);
        assert_eq!(parsed.footer, None);
        assert!(parsed.to_raw_zone().unwrap().limited_2038);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(Tzif::parse(b"nope"), Err(TzifError::BadMagic));
        let mut b = sample(2).to_bytes();
        b.truncate(b.len() - 10);
        assert!(Tzif::parse(&b).is_err());
        let mut b = sample(2).to_bytes();
        b[4] = b'9';
        assert_eq!(Tzif::parse(&b), Err(TzifError::BadVersion(b'9')));
    }

    #[test]
    fn leap_second_times_are_converted() {
        let mut posix = sample(2);
        posix.transitions.pop();
        posix.transition_types.pop();
        let mut right = posix.clone();
        right.leaps = vec![(78_796_800, 1), (1_483_228_826, 27)];
        for t in right.transitions.iter_mut() {
            if *t > 1_483_228_826 {
                *t += 27;
            }
        }
        let w = Window::years(1970, 2040);
        assert_eq!(posix.to_raw_zone().unwrap().expand(w), right.to_raw_zone().unwrap().expand(w));
    }

    #[test]
    fn system_new_york_if_present() {
        let Ok(bytes) = std::fs::read("/usr/share/zoneinfo/America/New_York") else {
            return;
        };
        let z = parse_raw(&bytes).unwrap().expand(Window::default());
        let at = |s| z.at(parse_time(s).unwrap()).abbr.clone();
        assert_eq!(at("2024-03-10T06:59:59Z"), "EST");
        assert_eq!(at("2024-03-10T07:00:00Z"), "EDT");
        assert_eq!(at("2049-07-01"), "EDT");
    }
}
