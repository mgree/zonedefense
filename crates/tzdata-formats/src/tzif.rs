//! TZif (RFC 9636) reading and writing.

use std::io::{self, BufRead, BufReader, Read, Write as _};

use thiserror::Error;
use tzdata_model::posix::ParseError;
use tzdata_model::{LocalTimeType, PosixTz, RawZone, Timestamp};

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum TzifError {
    #[error("not a TZif file")]
    BadMagic,
    #[error("unsupported TZif version byte {0:#04x}")]
    BadVersion(u8),
    #[error("truncated TZif data")]
    Truncated,
    #[error("the two headers give different versions")]
    HeaderVersionsDisagree,
    #[error("no local time types")]
    NoTypes,
    #[error("no abbreviation characters")]
    NoAbbreviationChars,
    #[error("transition times not ascending")]
    TransitionsNotAscending,
    #[error("transition to type {0}, past the last type")]
    TypeOutOfRange(u8),
    #[error("isdst flag {0}, not 0 or 1")]
    BadIsDst(u8),
    #[error("abbreviation index {0} past the abbreviation characters")]
    AbbrOutOfRange(usize),
    #[error("abbreviation at index {0} not NUL-terminated")]
    AbbrUnterminated(usize),
    #[error("abbreviation not UTF-8")]
    AbbrNotUtf8,
    #[error("abbreviation {0:?} contains NUL")]
    AbbrContainsNul(String),
    #[error("abbreviations too long to index with a byte")]
    TooManyAbbrChars,
    #[error("leap-second records not ascending")]
    LeapsNotAscending,
    #[error("time {0} does not fit in version 1's 32 bits")]
    TimeOutOfRange32(i64),
    #[error("version 1 data cannot have a footer")]
    FooterInVersion1,
    #[error("missing footer")]
    MissingFooter,
    #[error("footer not UTF-8")]
    FooterNotUtf8,
    #[error(transparent)]
    Footer(#[from] ParseError),
}

/// A TZif version. Version 2 adds 64-bit times and the footer; 3 widens the footer's rule
/// times; 4 relaxes the leap-second table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    V1,
    V2,
    V3,
    V4,
}

impl Version {
    fn from_byte(b: u8) -> Result<Version, TzifError> {
        match b {
            0 => Ok(Version::V1),
            b'2' => Ok(Version::V2),
            b'3' => Ok(Version::V3),
            b'4' => Ok(Version::V4),
            _ => Err(TzifError::BadVersion(b)),
        }
    }

    fn byte(self) -> u8 {
        match self {
            Version::V1 => 0,
            Version::V2 => b'2',
            Version::V3 => b'3',
            Version::V4 => b'4',
        }
    }
}

/// The data of one TZif file. Only [`Tzif::parse`] and [`Tzif::new`] make one, so it is
/// always consistent. When a file has a 64-bit (version 2+) block, that block is the one
/// read and the version 1 block is ignored. The isstd and isut indicators are skipped:
/// reading a file as a zone never uses them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tzif {
    version: Version,
    transitions: Vec<(i64, u8)>,
    types: Vec<LocalTimeType>,
    leaps: Vec<(i64, i32)>,
    footer: Option<PosixTz>,
}

pub fn is_tzif(bytes: &[u8]) -> bool {
    bytes.starts_with(b"TZif")
}

/// What [`read`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Sniffed {
    /// Input that starts with the TZif magic number: a whole TZif file, or, when the
    /// input ends early, the part there was, for [`Tzif::parse`] to find truncated.
    Tzif(Vec<u8>),
    /// Input that doesn't start with the magic number.
    NotTzif,
}

/// Read one TZif file from `reader`: exactly the bytes its headers say it holds, so a
/// file that only starts like TZif, or data after one, is never read. Input that isn't
/// TZif costs a read of 4 bytes.
pub fn read(mut reader: impl Read) -> io::Result<Sniffed> {
    /// Read `n` more bytes into `out`; false if the input ended first.
    fn part(r: &mut impl Read, out: &mut Vec<u8>, n: u64) -> io::Result<bool> {
        Ok(r.take(n).read_to_end(out)? as u64 == n)
    }
    // The magic number first, unbuffered: most files read are not TZif.
    let mut out = Vec::with_capacity(HEADER_LEN);
    if !part(&mut reader, &mut out, 4)? || !is_tzif(&out) {
        return Ok(Sniffed::NotTzif);
    }
    let mut r = BufReader::with_capacity(8 << 10, reader);
    let whole = |out| Ok(Sniffed::Tzif(out));
    if !part(&mut r, &mut out, HEADER_LEN as u64 - 4)? {
        return whole(out);
    }
    let Ok((version, h1)) = Header::read(&out) else { return whole(out) };
    if !part(&mut r, &mut out, h1.block_len(Width::Bits32))? || version == Version::V1 {
        return whole(out);
    }
    let second = out.len();
    if !part(&mut r, &mut out, HEADER_LEN as u64)? {
        return whole(out);
    }
    let Ok((_, h2)) = Header::read(&out[second..]) else { return whole(out) };
    if !part(&mut r, &mut out, h2.block_len(Width::Bits64))? {
        return whole(out);
    }
    // The footer: a newline, the TZ string, a newline. Read through the first newline;
    // if that was the leading one, read through the closing one.
    let footer = out.len();
    r.read_until(b'\n', &mut out)?;
    if out[footer..] == *b"\n" {
        r.read_until(b'\n', &mut out)?;
    }
    whole(out)
}

/// How wide a data block's times are: 32 bits in the version 1 block, 64 in the block
/// versions 2 and up add.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Width {
    Bits32,
    Bits64,
}

impl Width {
    fn bytes(self) -> usize {
        match self {
            Width::Bits32 => 4,
            Width::Bits64 => 8,
        }
    }

    fn fits(self, t: i64) -> bool {
        self == Width::Bits64 || i32::try_from(t).is_ok()
    }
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
    fn read(b: &[u8]) -> Result<(Version, Header), TzifError> {
        if !is_tzif(b) {
            return Err(TzifError::BadMagic);
        }
        if b.len() < HEADER_LEN {
            return Err(TzifError::Truncated);
        }
        let version = Version::from_byte(b[4])?;
        let n = |i: usize| u32::from_be_bytes(b[20 + 4 * i..24 + 4 * i].try_into().unwrap()) as usize;
        Ok((
            version,
            Header { isutcnt: n(0), isstdcnt: n(1), leapcnt: n(2), timecnt: n(3), typecnt: n(4), charcnt: n(5) },
        ))
    }

    /// The length of the data block the header describes. Counts are 32 bits, so this
    /// can't overflow 64.
    fn block_len(&self, width: Width) -> u64 {
        let [time, timecnt, typecnt, charcnt, leapcnt, isstdcnt, isutcnt] =
            [width.bytes(), self.timecnt, self.typecnt, self.charcnt, self.leapcnt, self.isstdcnt, self.isutcnt]
                .map(|n| n as u64);
        timecnt * time + timecnt + typecnt * 6 + charcnt + leapcnt * (time + 4) + isstdcnt + isutcnt
    }

    /// Where the data block ends in `b`, which starts with the block: an error unless
    /// `b` holds all of it.
    fn block_end(&self, width: Width, b: &[u8]) -> Result<usize, TzifError> {
        usize::try_from(self.block_len(width)).ok().filter(|&n| n <= b.len()).ok_or(TzifError::Truncated)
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

    fn time(&mut self, width: Width) -> Result<i64, TzifError> {
        let s = self.take(width.bytes())?;
        Ok(match width {
            Width::Bits32 => i32::from_be_bytes(s.try_into().unwrap()) as i64,
            Width::Bits64 => i64::from_be_bytes(s.try_into().unwrap()),
        })
    }

    fn i32(&mut self) -> Result<i32, TzifError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
}

/// A data block's transitions, types and leap records.
type BlockData = (Vec<(i64, u8)>, Vec<LocalTimeType>, Vec<(i64, i32)>);

/// The abbreviation characters for `types`, each abbreviation NUL-terminated and stored
/// once (one that ends another shares its bytes), and each type's index into them.
fn abbr_table(types: &[LocalTimeType]) -> (Vec<u8>, Vec<usize>) {
    let mut chars: Vec<u8> = Vec::new();
    let mut idx = Vec::with_capacity(types.len());
    for t in types {
        let needle: Vec<u8> = t.abbr.bytes().chain([0]).collect();
        let at = match chars.windows(needle.len()).position(|w| w == needle) {
            Some(at) => at,
            None => {
                chars.extend_from_slice(&needle);
                chars.len() - needle.len()
            }
        };
        idx.push(at);
    }
    (chars, idx)
}

impl Tzif {
    /// Check and assemble TZif data. Transition times are as stored: seconds since 1970,
    /// but counting leap seconds when there are leap records (`(occurrence, cumulative
    /// correction)`), so not Unix time until [`Tzif::to_raw_zone`] converts them. Each
    /// transition names an index into `types`; the first type is in effect before the
    /// first transition.
    pub fn new(
        version: Version,
        transitions: Vec<(i64, u8)>,
        types: Vec<LocalTimeType>,
        leaps: Vec<(i64, i32)>,
        footer: Option<PosixTz>,
    ) -> Result<Tzif, TzifError> {
        if types.is_empty() {
            return Err(TzifError::NoTypes);
        }
        if transitions.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(TzifError::TransitionsNotAscending);
        }
        if let Some(&(_, ty)) = transitions.iter().find(|(_, ty)| *ty as usize >= types.len()) {
            return Err(TzifError::TypeOutOfRange(ty));
        }
        if leaps.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(TzifError::LeapsNotAscending);
        }
        if let Some(t) = types.iter().find(|t| t.abbr.contains('\0')) {
            return Err(TzifError::AbbrContainsNul(t.abbr.clone()));
        }
        if abbr_table(&types).1.iter().any(|&i| i > u8::MAX as usize) {
            return Err(TzifError::TooManyAbbrChars);
        }
        if version == Version::V1 {
            if footer.is_some() {
                return Err(TzifError::FooterInVersion1);
            }
            let mut times = transitions.iter().map(|&(t, _)| t).chain(leaps.iter().map(|&(t, _)| t));
            if let Some(t) = times.find(|&t| i32::try_from(t).is_err()) {
                return Err(TzifError::TimeOutOfRange32(t));
            }
        }
        Ok(Tzif { version, transitions, types, leaps, footer })
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn transitions(&self) -> &[(i64, u8)] {
        &self.transitions
    }

    pub fn types(&self) -> &[LocalTimeType] {
        &self.types
    }

    pub fn leaps(&self) -> &[(i64, i32)] {
        &self.leaps
    }

    pub fn footer(&self) -> Option<&PosixTz> {
        self.footer.as_ref()
    }

    pub fn parse(bytes: &[u8]) -> Result<Tzif, TzifError> {
        let (version, h1) = Header::read(bytes)?;
        if version == Version::V1 {
            let ((transitions, types, leaps), _) = Self::parse_block(&h1, &bytes[HEADER_LEN..], Width::Bits32)?;
            return Tzif::new(version, transitions, types, leaps, None);
        }
        let rest = &bytes[HEADER_LEN..];
        let rest = &rest[h1.block_end(Width::Bits32, rest)?..];
        let (version2, h2) = Header::read(rest)?;
        if version2 != version {
            return Err(TzifError::HeaderVersionsDisagree);
        }
        let ((transitions, types, leaps), used) = Self::parse_block(&h2, &rest[HEADER_LEN..], Width::Bits64)?;
        let footer = rest[HEADER_LEN + used..]
            .strip_prefix(b"\n")
            .and_then(|f| f.iter().position(|&c| c == b'\n').map(|end| &f[..end]))
            .ok_or(TzifError::MissingFooter)?;
        let footer = std::str::from_utf8(footer).map_err(|_| TzifError::FooterNotUtf8)?;
        let footer = if footer.is_empty() { None } else { Some(PosixTz::parse(footer)?) };
        Tzif::new(version, transitions, types, leaps, footer)
    }

    /// Read one data block, returning it and the bytes it took.
    fn parse_block(h: &Header, b: &[u8], width: Width) -> Result<(BlockData, usize), TzifError> {
        if h.charcnt == 0 {
            return Err(TzifError::NoAbbreviationChars);
        }
        // Checked first, so that counts in a header can't size allocations the data
        // doesn't back.
        h.block_end(width, b)?;
        let mut r = Reader { b, i: 0 };
        let times = (0..h.timecnt).map(|_| r.time(width)).collect::<Result<Vec<_>, _>>()?;
        let transitions = times.into_iter().zip(r.take(h.timecnt)?.iter().copied()).collect();
        let mut raw_types = Vec::with_capacity(h.typecnt);
        for _ in 0..h.typecnt {
            let utoff = r.i32()?;
            let t = r.take(2)?;
            raw_types.push((utoff, t[0], t[1] as usize));
        }
        let chars = r.take(h.charcnt)?;
        let mut types = Vec::with_capacity(h.typecnt);
        for (utoff, is_dst, idx) in raw_types {
            let is_dst = match is_dst {
                0 => false,
                1 => true,
                b => return Err(TzifError::BadIsDst(b)),
            };
            let tail = chars.get(idx..).filter(|t| !t.is_empty()).ok_or(TzifError::AbbrOutOfRange(idx))?;
            let end = tail.iter().position(|&c| c == 0).ok_or(TzifError::AbbrUnterminated(idx))?;
            let abbr = std::str::from_utf8(&tail[..end]).map_err(|_| TzifError::AbbrNotUtf8)?;
            types.push(LocalTimeType { utoff, is_dst, abbr: abbr.to_string() });
        }
        let mut leaps = Vec::with_capacity(h.leapcnt);
        for _ in 0..h.leapcnt {
            let occ = r.time(width)?;
            leaps.push((occ, r.i32()?));
        }
        r.take(h.isstdcnt + h.isutcnt)?;
        Ok(((transitions, types, leaps), r.i))
    }

    /// Convert to the canonical raw form. Times in leap-second ("right") files are
    /// converted to POSIX time, so they compare equal to their POSIX counterparts.
    pub fn to_raw_zone(&self) -> RawZone {
        let correction = |t: i64| -> i64 {
            match self.leaps.partition_point(|(occ, _)| *occ <= t) {
                0 => 0,
                i => self.leaps[i - 1].1 as i64,
            }
        };
        let transitions = self
            .transitions
            .iter()
            .map(|&(t, ty)| (Timestamp::from_unix_secs(t - correction(t)), self.types[ty as usize].clone()))
            .collect();
        RawZone {
            initial: self.types[0].clone(),
            transitions,
            footer: self.footer.clone(),
            limited_2038: self.version == Version::V1,
        }
    }

    /// Serialize, for building test files. Version 2+ output carries a version 1 block
    /// holding the times that fit in 32 bits, as zic's "fat" output does.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_block(&mut out, Width::Bits32);
        if self.version != Version::V1 {
            self.write_block(&mut out, Width::Bits64);
            out.push(b'\n');
            if let Some(footer) = &self.footer {
                write!(out, "{footer}").expect("writing to a Vec can't fail");
            }
            out.push(b'\n');
        }
        out
    }

    /// Write a header and a data block with times of the given width. The 32-bit block
    /// keeps only the times that fit, and when it drops earlier transitions it starts with
    /// one at the earliest 32-bit time, so the type in effect from then on is still right.
    fn write_block(&self, out: &mut Vec<u8>, width: Width) {
        let fits = |t: i64| width.fits(t);
        let mut transitions: Vec<(i64, u8)> = self.transitions.iter().copied().filter(|&(t, _)| fits(t)).collect();
        let earliest = i32::MIN as i64;
        let dropped = self.transitions.iter().rev().find(|&&(t, _)| !fits(t) && t < earliest);
        if let Some(&(_, ty)) = dropped
            && transitions.first().is_none_or(|&(t, _)| t != earliest)
        {
            transitions.insert(0, (earliest, ty));
        }
        let leaps: Vec<_> = self.leaps.iter().filter(|(t, _)| fits(*t)).collect();
        let (chars, abbr_idx) = abbr_table(&self.types);
        let time = |out: &mut Vec<u8>, t: i64| match width {
            Width::Bits32 => out.extend_from_slice(&(t as i32).to_be_bytes()),
            Width::Bits64 => out.extend_from_slice(&t.to_be_bytes()),
        };
        out.extend_from_slice(b"TZif");
        out.push(self.version.byte());
        out.extend_from_slice(&[0; 15]);
        for n in [0, 0, leaps.len(), transitions.len(), self.types.len(), chars.len()] {
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        for &(t, _) in &transitions {
            time(out, t);
        }
        out.extend(transitions.iter().map(|&(_, ty)| ty));
        for (t, &idx) in self.types.iter().zip(&abbr_idx) {
            out.extend_from_slice(&t.utoff.to_be_bytes());
            out.push(t.is_dst as u8);
            out.push(u8::try_from(idx).expect("Tzif::new checks abbreviation indices"));
        }
        out.extend_from_slice(&chars);
        for &&(t, corr) in &leaps {
            time(out, t);
            out.extend_from_slice(&corr.to_be_bytes());
        }
    }
}

/// Parse TZif bytes straight to a raw zone.
pub fn parse_raw(bytes: &[u8]) -> Result<RawZone, TzifError> {
    Ok(Tzif::parse(bytes)?.to_raw_zone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tzdata_model::Timestamp;
    use tzdata_model::Window;
    use tzdata_model::civil::parse_time;

    fn ltt(utoff: i32, is_dst: bool, abbr: &str) -> LocalTimeType {
        LocalTimeType { utoff, is_dst, abbr: abbr.into() }
    }

    fn eastern() -> Vec<LocalTimeType> {
        vec![ltt(-17_762, false, "LMT"), ltt(-18_000, false, "EST"), ltt(-14_400, true, "EDT")]
    }

    fn footer(s: &str) -> Option<PosixTz> {
        Some(PosixTz::parse(s).unwrap())
    }

    /// US Eastern-like data; before 1901 and after 2038 only from version 2 on.
    fn sample(version: Version) -> Tzif {
        let mut transitions = vec![(-2_717_650_800, 1), (1_710_054_000, 2), (1_730_613_600, 1), (3_000_000_000, 2)];
        let mut tail = footer("EST5EDT,M3.2.0,M11.1.0");
        if version == Version::V1 {
            transitions.retain(|&(t, _)| i32::try_from(t).is_ok());
            tail = None;
        }
        Tzif::new(version, transitions, eastern(), vec![], tail).unwrap()
    }

    #[test]
    fn round_trips() {
        for v in [Version::V1, Version::V2, Version::V3, Version::V4] {
            let t = sample(v);
            assert_eq!(Tzif::parse(&t.to_bytes()).unwrap(), t, "{v:?}");
        }
    }

    #[test]
    fn version_1_has_one_block() {
        let bytes = sample(Version::V1).to_bytes();
        assert_eq!(bytes.windows(4).filter(|w| w == b"TZif").count(), 1);
        assert!(parse_raw(&bytes).unwrap().limited_2038);
        assert!(!parse_raw(&sample(Version::V2).to_bytes()).unwrap().limited_2038);
    }

    /// A version 1 reader of a version 2+ file sees the right type from 1901 on, though
    /// the earlier transitions don't fit in 32 bits.
    #[test]
    fn version_1_block_starts_with_the_type_in_effect() {
        let bytes = sample(Version::V2).to_bytes();
        let (_, h1) = Header::read(&bytes).unwrap();
        let mut v1 = bytes[..HEADER_LEN + h1.block_len(Width::Bits32) as usize].to_vec();
        v1[4] = 0;
        let earliest = i32::MIN as i64;
        assert_eq!(Tzif::parse(&v1).unwrap().transitions(), [(earliest, 1), (1_710_054_000, 2), (1_730_613_600, 1)]);
        // Nothing is added when nothing is dropped.
        let v1_only = sample(Version::V1);
        assert_eq!(Tzif::parse(&v1_only.to_bytes()).unwrap(), v1_only);
    }

    /// The 64-bit block is the one read, even when the version 1 block says otherwise.
    #[test]
    fn reads_the_64_bit_block() {
        let fat = sample(Version::V2);
        let fat_bytes = fat.to_bytes();
        let (_, h1) = Header::read(&fat_bytes).unwrap();
        let other = Tzif::new(Version::V1, vec![(0, 0)], vec![ltt(3600, false, "AAA")], vec![], None).unwrap();
        let mut bytes = other.to_bytes();
        bytes[4] = b'2';
        bytes.extend_from_slice(&fat_bytes[HEADER_LEN + h1.block_len(Width::Bits32) as usize..]);
        assert_eq!(Tzif::parse(&bytes).unwrap(), fat);
    }

    #[test]
    fn shares_abbreviation_suffixes() {
        let t = Tzif::new(Version::V2, vec![], vec![ltt(7200, true, "CEST"), ltt(-18_000, false, "EST")], vec![], None)
            .unwrap();
        let bytes = t.to_bytes();
        assert_eq!(Header::read(&bytes).unwrap().1.charcnt, 5);
        assert_eq!(Tzif::parse(&bytes).unwrap(), t);
    }

    #[test]
    fn empty_abbreviation() {
        let t =
            Tzif::new(Version::V2, vec![(0, 1)], vec![ltt(0, false, ""), ltt(3600, false, "X")], vec![], None).unwrap();
        assert_eq!(Tzif::parse(&t.to_bytes()).unwrap(), t);
    }

    #[test]
    fn version_3_footer_hours_past_24() {
        let t = Tzif::new(Version::V3, vec![], eastern(), vec![], footer("EST5EDT,0/0,J365/25")).unwrap();
        let parsed = Tzif::parse(&t.to_bytes()).unwrap();
        assert_eq!(parsed, t);
        assert!(parsed.footer().unwrap().is_permanent_dst());
    }

    #[test]
    fn leap_records_round_trip() {
        let leaps = vec![(78_796_800, 1), (94_694_401, 2), (1_483_228_826, 27)];
        let t = Tzif::new(Version::V4, sample(Version::V4).transitions, eastern(), leaps, None).unwrap();
        assert_eq!(Tzif::parse(&t.to_bytes()).unwrap(), t);
    }

    #[test]
    fn new_rejects_inconsistent_data() {
        use TzifError::*;
        let new = Tzif::new;
        assert_eq!(new(Version::V2, vec![], vec![], vec![], None), Err(NoTypes));
        assert_eq!(new(Version::V2, vec![(5, 0), (5, 1)], eastern(), vec![], None), Err(TransitionsNotAscending));
        assert_eq!(new(Version::V2, vec![(6, 0), (5, 1)], eastern(), vec![], None), Err(TransitionsNotAscending));
        assert_eq!(new(Version::V2, vec![(5, 3)], eastern(), vec![], None), Err(TypeOutOfRange(3)));
        assert_eq!(new(Version::V2, vec![], eastern(), vec![(9, 2), (8, 1)], None), Err(LeapsNotAscending));
        assert_eq!(
            new(Version::V2, vec![], vec![ltt(0, false, "A\0B")], vec![], None),
            Err(AbbrContainsNul("A\0B".into()))
        );
        let many = (0..100).map(|i| ltt(i, false, &format!("A{i:02}"))).collect();
        assert_eq!(new(Version::V2, vec![], many, vec![], None), Err(TooManyAbbrChars));
        assert_eq!(new(Version::V1, vec![], eastern(), vec![], footer("UTC0")), Err(FooterInVersion1));
        assert_eq!(new(Version::V1, vec![(1 << 31, 1)], eastern(), vec![], None), Err(TimeOutOfRange32(1 << 31)));
        assert_eq!(new(Version::V1, vec![], eastern(), vec![(-(1 << 32), 1)], None), Err(TimeOutOfRange32(-(1 << 32))));
    }

    /// Offsets of the parts of a version 2+ file's 64-bit block.
    struct Layout {
        header: usize,
        times: usize,
        idxs: usize,
        types: usize,
        chars: usize,
        footer: usize,
    }

    fn layout(b: &[u8]) -> Layout {
        let (_, h1) = Header::read(b).unwrap();
        let header = HEADER_LEN + h1.block_len(Width::Bits32) as usize;
        let (_, h) = Header::read(&b[header..]).unwrap();
        let times = header + HEADER_LEN;
        let idxs = times + 8 * h.timecnt;
        let types = idxs + h.timecnt;
        let chars = types + 6 * h.typecnt;
        let footer = chars + h.charcnt + 12 * h.leapcnt + h.isstdcnt + h.isutcnt;
        Layout { header, times, idxs, types, chars, footer }
    }

    #[test]
    fn parse_rejects_each_kind_of_corruption() {
        use TzifError::*;
        let good = sample(Version::V2).to_bytes();
        let l = layout(&good);
        let corrupt = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            Tzif::parse(&b)
        };
        assert_eq!(Tzif::parse(b"nope"), Err(BadMagic));
        assert_eq!(corrupt(&|b| b[4] = b'9'), Err(BadVersion(b'9')));
        assert_eq!(corrupt(&|b| b[l.header + 4] = b'3'), Err(HeaderVersionsDisagree));
        assert_eq!(corrupt(&|b| b[l.header + 40..l.header + 44].fill(0)), Err(NoAbbreviationChars));
        assert_eq!(corrupt(&|b| b.copy_within(l.times..l.times + 8, l.times + 8)), Err(TransitionsNotAscending));
        assert_eq!(corrupt(&|b| b[l.idxs] = 7), Err(TypeOutOfRange(7)));
        assert_eq!(corrupt(&|b| b[l.types + 4] = 2), Err(BadIsDst(2)));
        assert_eq!(corrupt(&|b| b[l.types + 5] = 200), Err(AbbrOutOfRange(200)));
        assert_eq!(corrupt(&|b| b[l.footer - 1] = b'X'), Err(AbbrUnterminated(8)));
        assert_eq!(corrupt(&|b| b[l.chars] = 0xff), Err(AbbrNotUtf8));
        assert_eq!(corrupt(&|b| b[l.footer] = b' '), Err(MissingFooter));
        assert_eq!(corrupt(&|b| b[l.footer + 1] = 0xff), Err(FooterNotUtf8));
        let bad_rule = corrupt(&|b| {
            b.truncate(l.footer);
            b.extend_from_slice(b"\nEST5EDT\n");
        });
        match bad_rule {
            Err(Footer(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn every_truncation_is_an_error() {
        let leaps = Tzif::new(Version::V2, vec![(1_000, 1)], eastern(), vec![(500, 1)], footer("EST5")).unwrap();
        for t in [sample(Version::V1), sample(Version::V2), leaps] {
            let bytes = t.to_bytes();
            for n in 0..bytes.len() {
                assert!(Tzif::parse(&bytes[..n]).is_err(), "{:?} cut to {n} bytes", t.version());
            }
        }
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
        }

        fn pick<T: Clone>(&mut self, xs: &[T]) -> T {
            xs[self.below(xs.len() as u64) as usize].clone()
        }
    }

    /// Our writer and reader could share a misreading of the format, so jiff reads the
    /// file too. Without the footer and leap records: jiff refuses a footer that
    /// disagrees with the last transition, which random files often have, and ignores
    /// leap seconds. The footer and leap seconds are checked against other readers on
    /// real files (tests/readers.rs).
    fn agrees_with_jiff(tzif: &Tzif) {
        let plain =
            Tzif::new(tzif.version(), tzif.transitions().to_vec(), tzif.types().to_vec(), vec![], None).unwrap();
        let bytes = plain.to_bytes();
        let theirs = jiff::tz::TimeZone::tzif("generated", &bytes).unwrap_or_else(|e| panic!("jiff: {e}: {plain:?}"));
        let ours = parse_raw(&bytes).unwrap().expand(Window::years(1800, 2300));
        let mut instants = vec![Timestamp::from_unix_secs(-3_000_000_001)];
        instants.extend(plain.transitions().iter().flat_map(|&(t, _)| [t - 1, t]).map(Timestamp::from_unix_secs));
        for t in instants {
            let info = theirs.to_offset_info(jiff::Timestamp::from_second(t.unix_secs()).unwrap());
            let l = ours.at(t);
            assert_eq!(
                (l.utoff, l.is_dst, l.abbr.as_str()),
                (info.offset().seconds(), info.dst().is_dst(), info.abbreviation()),
                "at {t}: {plain:?}"
            );
        }
    }

    #[test]
    fn generated_files_round_trip() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let abbrs = ["LMT", "EST", "EDT", "CEST", "", "+0530", "-00"];
        let footers = [
            "UTC0",
            "EST5EDT,M3.2.0,M11.1.0",
            "<+0530>-5:30",
            "IST-1GMT0,M10.5.0,M3.5.0/1",
            "<-02>2<-01>,M3.5.0/-1,M10.5.0/0",
            "EST5EDT,0/0,J365/25",
            "EST5EDT,59,300",
        ];
        for _ in 0..2_000 {
            let version = rng.pick(&[Version::V1, Version::V2, Version::V3, Version::V4]);
            let types: Vec<_> = (0..1 + rng.below(4))
                .map(|_| ltt(rng.below(100_000) as i32 - 50_000, rng.below(2) == 1, rng.pick(&abbrs)))
                .collect();
            let mut t = rng.below(6_000_000_000) as i64 - 3_000_000_000;
            let mut transitions = Vec::new();
            for _ in 0..rng.below(20) {
                t += 1 + rng.below(300_000_000) as i64;
                transitions.push((t, rng.below(types.len() as u64) as u8));
            }
            let mut leaps = Vec::new();
            let mut at = 0;
            for corr in 1..=rng.below(3) as i32 {
                at += 1 + rng.below(100_000_000) as i64;
                leaps.push((at, corr));
            }
            let mut tail = (rng.below(4) != 0).then(|| footer(rng.pick(&footers)).unwrap());
            if version == Version::V1 {
                transitions.retain(|&(t, _)| i32::try_from(t).is_ok());
                tail = None;
            }
            let tzif = Tzif::new(version, transitions, types, leaps, tail).unwrap();
            assert_eq!(Tzif::parse(&tzif.to_bytes()).as_ref(), Ok(&tzif));
            agrees_with_jiff(&tzif);
        }
    }

    #[test]
    fn real_new_york() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/debian-2026f/America/New_York");
        let bytes = std::fs::read(path).unwrap();
        let z = parse_raw(&bytes).unwrap().expand(Window::default());
        let at = |s| z.at(parse_time(s).unwrap()).abbr.clone();
        assert_eq!(at("2024-03-10T06:59:59Z"), "EST");
        assert_eq!(at("2024-03-10T07:00:00Z"), "EDT");
        assert_eq!(at("2049-07-01"), "EDT");
    }

    fn utc(version: Version) -> Vec<u8> {
        let footer = (version != Version::V1).then(|| PosixTz::parse("UTC0").unwrap());
        Tzif::new(version, vec![(0, 0)], vec![ltt(0, false, "UTC")], vec![], footer).unwrap().to_bytes()
    }

    /// `read` takes exactly the file, whatever follows it, and every prefix of a file
    /// that holds the magic number whole, for `parse` to find truncated.
    #[test]
    fn reads_exactly_one_file() {
        for version in [Version::V1, Version::V2, Version::V4] {
            let file = utc(version);
            let followed = [&file[..], b"\nmore data that is not part of it"].concat();
            assert_eq!(read(&followed[..]).unwrap(), Sniffed::Tzif(file.clone()), "{version:?}");
            for n in 0..file.len() {
                let Sniffed::Tzif(part) = read(&file[..n]).unwrap() else {
                    assert!(n < 4, "{version:?} cut to {n}");
                    continue;
                };
                assert_eq!(part, &file[..n], "{version:?} cut to {n}");
                assert!(Tzif::parse(&part).is_err(), "{version:?} cut to {n}");
            }
        }
        assert_eq!(read(&b"#!/bin/sh\necho hi\n"[..]).unwrap(), Sniffed::NotTzif);
    }

    /// Input that only starts like TZif is read only as far as a TZif file could go; a
    /// footer with no closing newline, to the end.
    #[test]
    fn reads_no_further_than_tzif_could() {
        // "TZif2" and zeros forever: empty counts, then a second header without magic.
        let Sniffed::Tzif(endless) = read(b"TZif2".chain(io::repeat(0))).unwrap() else { panic!() };
        assert_eq!(endless.len(), 2 * HEADER_LEN);
        let mut file = utc(Version::V2);
        file.truncate(file.len() - "UTC0\n".len());
        let unclosed = [&file[..], &[b'x'; 100_000]].concat();
        let Sniffed::Tzif(read) = read(&unclosed[..]).unwrap() else { panic!() };
        assert_eq!(read, unclosed);
        assert_eq!(Tzif::parse(&read), Err(TzifError::MissingFooter));
    }

    /// Counts in a header that the data doesn't back are truncation, not allocations.
    #[test]
    fn rejects_counts_without_data() {
        let mut file = utc(Version::V1);
        file[36..40].copy_from_slice(&u32::MAX.to_be_bytes()); // typecnt
        assert_eq!(Tzif::parse(&file), Err(TzifError::Truncated));
        assert_eq!(read(&file[..]).unwrap(), Sniffed::Tzif(file));
    }
}
