//! Instants, and proleptic Gregorian calendar arithmetic on them, without external crates.
//!
//! Proleptic: the Gregorian rules apply to every year, including those before the
//! calendar's adoption, and year 0 exists (1 BCE). TZif and POSIX TZ count time the same
//! way. The tests check every day from year -9999 to 9999 against `jiff`.

use std::fmt;
use std::ops::{Add, Sub};

use serde::{Serialize, Serializer};

pub const SECS_PER_DAY: i64 = 86_400;

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date for a count of days since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// The length of month `m` (1 to 12) of year `y`; `None` for a month out of range.
pub fn days_in_month(y: i64, m: u32) -> Option<u32> {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if is_leap(y) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

/// Day of week, 0 = Sunday.
pub fn weekday(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

/// Midnight UTC on January 1 of `y`.
pub fn year_start(y: i64) -> Timestamp {
    Timestamp::from_days(days_from_civil(y, 1, 1))
}

/// The UTC calendar year containing `t`.
pub fn year_of(t: Timestamp) -> i64 {
    civil_from_days(t.days()).0
}

/// An instant, as Unix time: seconds since 1970-01-01T00:00:00Z, not counting leap
/// seconds, which is how TZif and POSIX TZ count. Adding or subtracting an `i64` moves it
/// by that many seconds. Displays and serializes as `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    pub const MIN: Timestamp = Timestamp(i64::MIN);
    pub const MAX: Timestamp = Timestamp(i64::MAX);
    /// 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH: Timestamp = Timestamp(0);

    pub const fn from_unix_secs(secs: i64) -> Timestamp {
        Timestamp(secs)
    }

    pub const fn unix_secs(self) -> i64 {
        self.0
    }

    /// Midnight UTC at the start of day `days`, counted from 1970-01-01.
    pub const fn from_days(days: i64) -> Timestamp {
        Timestamp(days * SECS_PER_DAY)
    }

    /// The UTC day containing this instant, counted from 1970-01-01.
    pub const fn days(self) -> i64 {
        self.0.div_euclid(SECS_PER_DAY)
    }

    /// The UTC date containing this instant, for display.
    pub const fn date(self) -> UtcDate {
        UtcDate(self)
    }
}

impl Add<i64> for Timestamp {
    type Output = Timestamp;
    fn add(self, secs: i64) -> Timestamp {
        Timestamp(self.0 + secs)
    }
}

impl Sub<i64> for Timestamp {
    type Output = Timestamp;
    fn sub(self, secs: i64) -> Timestamp {
        Timestamp(self.0 - secs)
    }
}

/// Seconds from `other` to `self`.
impl Sub for Timestamp {
    type Output = i64;
    fn sub(self, other: Timestamp) -> i64 {
        self.0 - other.0
    }
}

/// Format into a stack buffer, then hand the text to [`fmt::Formatter::pad`], so the
/// caller's width, alignment and precision apply (`{:<24}`) without an allocation.
pub(crate) fn pad(f: &mut fmt::Formatter<'_>, args: fmt::Arguments<'_>) -> fmt::Result {
    struct Buf {
        bytes: [u8; 64],
        len: usize,
    }
    impl fmt::Write for Buf {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let end = self.len + s.len();
            self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }
    let mut buf = Buf { bytes: [0; 64], len: 0 };
    fmt::Write::write_fmt(&mut buf, args)?;
    // Only whole `&str`s are copied in, so the bytes are UTF-8.
    f.pad(std::str::from_utf8(&buf.bytes[..buf.len]).map_err(|_| fmt::Error)?)
}

/// Serializes as its display string.
impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = civil_from_days(self.days());
        let s = self.0.rem_euclid(SECS_PER_DAY);
        let (hh, mm, ss) = (s / 3600, s / 60 % 60, s % 60);
        pad(f, format_args!("{}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z", Year(y)))
    }
}

/// `Timestamp(2024-03-10T07:00:00Z)`.
impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Timestamp({self})")
    }
}

/// The UTC date containing a [`Timestamp`], displayed as `YYYY-MM-DD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UtcDate(Timestamp);

/// Serializes as its display string.
impl Serialize for UtcDate {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl fmt::Display for UtcDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = civil_from_days(self.0.days());
        pad(f, format_args!("{}-{m:02}-{d:02}", Year(y)))
    }
}

/// A year as RFC 9557 and jiff write it: four digits from 0 to 9999 (`0100`), otherwise
/// ISO 8601's expanded form, a sign and at least six digits (`-000100`, `+010000`).
struct Year(i64);

impl fmt::Display for Year {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0..=9999 => write!(f, "{:04}", self.0),
            y => write!(f, "{}{:06}", if y < 0 { '-' } else { '+' }, y.unsigned_abs()),
        }
    }
}

/// Seconds east of UTC, displayed as `UTC+05:30`, `UTC-03:00` or `UTC-04:56:02`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UtcOffset(pub i32);

/// Serializes as its display string.
impl Serialize for UtcOffset {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl fmt::Display for UtcOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { '-' } else { '+' };
        let a = self.0.unsigned_abs();
        let (hh, mm, ss) = (a / 3600, a / 60 % 60, a % 60);
        if ss == 0 {
            pad(f, format_args!("UTC{sign}{hh:02}:{mm:02}"))
        } else {
            pad(f, format_args!("UTC{sign}{hh:02}:{mm:02}:{ss:02}"))
        }
    }
}

/// Parse a time given on the command line, as UTC:
///
/// - `YYYY-MM-DD`: midnight UTC
/// - `YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MMZ`: the `Z` is required, so a local
///   time is never taken for UTC by mistake
/// - an optionally negative decimal integer: Unix seconds
///
/// Years are four digits, or a sign and six digits as [`Timestamp`] displays them
/// (`-000100-01-01`); every field is range-checked.
pub fn parse_time(s: &str) -> Option<Timestamp> {
    let s = s.trim();
    let digits = |s: &str, n: usize| -> Option<u32> {
        (s.len() == n && s.bytes().all(|c| c.is_ascii_digit())).then(|| s.parse().ok()).flatten()
    };
    if let Some(n) = s.strip_prefix('-').unwrap_or(s).bytes().all(|c| c.is_ascii_digit()).then(|| s.parse::<i64>()) {
        return n.ok().map(Timestamp);
    }
    let (date, time) = match s.split_once('T') {
        Some((d, t)) => (d, Some(t.strip_suffix('Z')?)),
        None => (s, None),
    };
    let (y, rest) = match date.as_bytes().first()? {
        sign @ (b'+' | b'-') => {
            let y = digits(date.get(1..7)?, 6)? as i64;
            // RFC 9557 has no negative zero.
            if *sign == b'-' && y == 0 {
                return None;
            }
            (if *sign == b'-' { -y } else { y }, &date[7..])
        }
        _ => (digits(date.get(..4)?, 4)? as i64, &date[4..]),
    };
    let mut it = rest.strip_prefix('-')?.split('-');
    let m = digits(it.next()?, 2)?;
    let d = digits(it.next()?, 2)?;
    if it.next().is_some() || d == 0 || d > days_in_month(y, m)? {
        return None;
    }
    let mut secs = 0i64;
    if let Some(t) = time {
        let parts: Vec<&str> = t.split(':').collect();
        if !(2..=3).contains(&parts.len()) {
            return None;
        }
        for (part, (max, mult)) in parts.iter().zip([(23, 3600), (59, 60), (59, 1)]) {
            let v = digits(part, 2)?;
            if v > max {
                return None;
            }
            secs += v as i64 * mult;
        }
    }
    Some(Timestamp::from_days(days_from_civil(y, m, d)) + secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_days() {
        for z in [-800_000i64, -1, 0, 1, 59, 10_000, 24_855, 2_932_896] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn formatting() {
        let ts = Timestamp::from_unix_secs;
        assert_eq!(ts(0).to_string(), "1970-01-01T00:00:00Z");
        assert_eq!(ts(2_147_483_647).to_string(), "2038-01-19T03:14:07Z");
        assert_eq!(ts(-1).to_string(), "1969-12-31T23:59:59Z");
        assert_eq!(format!("{:?}", ts(-1)), "Timestamp(1969-12-31T23:59:59Z)");
        assert_eq!(ts(-1).date().to_string(), "1969-12-31");
        assert_eq!(year_start(-100).date().to_string(), "-000100-01-01");
        assert_eq!(year_start(0).to_string(), "0000-01-01T00:00:00Z");
        assert_eq!(year_start(10_000).date().to_string(), "+010000-01-01");
        assert_eq!(UtcOffset(19_800).to_string(), "UTC+05:30");
        assert_eq!(UtcOffset(-10_800).to_string(), "UTC-03:00");
        assert_eq!(UtcOffset(-17_762).to_string(), "UTC-04:56:02");
        assert_eq!(UtcOffset(0).to_string(), "UTC+00:00");
        assert_eq!(serde_json::to_string(&ts(0)).unwrap(), "\"1970-01-01T00:00:00Z\"");
        // The caller's width and alignment apply.
        assert_eq!(format!("[{:<11}]", UtcOffset(3600)), "[UTC+01:00  ]");
        assert_eq!(format!("[{:>12}]", ts(0).date()), "[  1970-01-01]");
        // The most extreme values fit the buffer (`to_string` panics if formatting fails).
        // i64 seconds span about ±292,277,024,627 years around 1970.
        assert_eq!(Timestamp::MIN.to_string(), "-292277022657-01-27T08:29:52Z");
        assert_eq!(Timestamp::MAX.to_string(), "+292277026596-12-04T15:30:07Z");
        assert_eq!(UtcOffset(i32::MIN).to_string(), "UTC-596523:14:08");
        assert_eq!(weekday(0), 4);
    }

    #[test]
    fn parsing() {
        let secs = |s| parse_time(s).map(Timestamp::unix_secs);
        assert_eq!(secs("1970-01-02"), Some(86_400));
        assert_eq!(secs("2038-01-19T03:14:07Z"), Some(2_147_483_647));
        assert_eq!(parse_time("2026-12-21T10:30Z"), Some(parse_time("2026-12-21").unwrap() + 37_800));
        assert_eq!(secs("12345"), Some(12_345));
        assert_eq!(secs("-86400"), Some(-86_400));
        assert_eq!(parse_time(" 2024-02-29 "), Some(Timestamp::from_days(19_782)));
        assert_eq!(parse_time("-000100-01-01"), Some(year_start(-100)));
        assert_eq!(parse_time("+010000-01-01T12:00Z"), Some(year_start(10_000) + 43_200));
    }

    #[test]
    fn arithmetic() {
        let t = parse_time("2024-02-28T23:00Z").unwrap();
        assert_eq!(t + 7200, parse_time("2024-02-29T01:00Z").unwrap());
        assert_eq!(t - 82_800, parse_time("2024-02-28").unwrap());
        assert_eq!(parse_time("2024-03-01").unwrap() - t, 25 * 3600);
        assert_eq!(t.days(), 19_781);
        assert_eq!(Timestamp::from_unix_secs(-1).days(), -1);
        assert_eq!(year_start(2024), parse_time("2024-01-01").unwrap());
        assert_eq!(year_of(year_start(2024) - 1), 2023);
    }

    #[test]
    fn parsing_rejects() {
        for bad in [
            "2023-02-29",           // not a leap year
            "2024-13-01",           // month
            "2024-00-01",           // month
            "2024-04-31",           // day
            "2024-04-00",           // day
            "2024-4-1",             // field widths
            "24-04-01",             // field widths
            "2024-04-01-",          // trailing field
            "2024-04-01T10:00",     // no Z
            "2024-04-01 10:00Z",    // space separator
            "2024-04-01T24:00Z",    // hour
            "2024-04-01T10:60Z",    // minute
            "2024-04-01T10:00:60Z", // second (Unix time has no leap seconds)
            "2024-04-01T10:-5Z",    // sign
            "2024-04-01T+1:00Z",    // sign
            "2024-04-01T10Z",       // too few fields
            "2024-04-01T10:00:00:00Z",
            "2024-04-01T10:00+05:00",
            "-100-01-01",     // a signed year has six digits
            "-0100-01-01",    // a signed year has six digits
            "+2024-04-01",    // a signed year has six digits
            "-000000-01-01",  // no negative zero
            "--000100-01-01", // sign
            "+12345",
            "1e9",
            "",
        ] {
            assert_eq!(parse_time(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn month_lengths() {
        assert_eq!(days_in_month(2024, 2), Some(29));
        assert_eq!(days_in_month(1900, 2), Some(28));
        assert_eq!(days_in_month(2000, 2), Some(29));
        assert_eq!(days_in_month(2024, 0), None);
        assert_eq!(days_in_month(2024, 13), None);
    }

    /// Every day from -9999-01-01 to 9999-12-31: dates round-trip, follow one another,
    /// and weekdays cycle.
    #[test]
    fn every_day_is_consistent() {
        let first = days_from_civil(-9999, 1, 1);
        let last = days_from_civil(9999, 12, 31);
        let mut prev = civil_from_days(first - 1);
        for z in first..=last {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
            assert!((1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m).unwrap(), "{y}-{m}-{d}");
            let (py, pm, pd) = prev;
            let expected = if pd < days_in_month(py, pm).unwrap() {
                (py, pm, pd + 1)
            } else if pm < 12 {
                (py, pm + 1, 1)
            } else {
                (py + 1, 1, 1)
            };
            assert_eq!((y, m, d), expected);
            assert_eq!(weekday(z), (weekday(z - 1) + 1) % 7);
            prev = (y, m, d);
        }
    }

    /// The same span, against an independent implementation.
    #[test]
    fn every_day_matches_jiff() {
        use jiff::civil::{Date, Weekday};
        let mut date = Date::new(-9999, 1, 1).unwrap();
        for z in days_from_civil(-9999, 1, 1)..=days_from_civil(9999, 12, 31) {
            let (y, m, d) = civil_from_days(z);
            assert_eq!((y, m, d), (date.year() as i64, date.month() as u32, date.day() as u32));
            assert_eq!(days_in_month(y, m), Some(date.days_in_month() as u32));
            assert_eq!(is_leap(y), date.in_leap_year());
            assert_eq!(Weekday::from_sunday_zero_offset(weekday(z) as i8).unwrap(), date.weekday());
            assert_eq!(Timestamp::from_days(z).date().to_string(), date.to_string());
            if z < days_from_civil(9999, 12, 31) {
                date = date.tomorrow().unwrap();
            }
        }
    }

    /// Instants spread over jiff's whole range, against jiff's formatting.
    #[test]
    fn instants_match_jiff() {
        let (lo, hi) = (jiff::Timestamp::MIN.as_second(), jiff::Timestamp::MAX.as_second());
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut samples = vec![lo, hi, -1, 0, 1, i32::MAX as i64, i32::MIN as i64];
        for _ in 0..200_000 {
            // xorshift64*: deterministic, no extra dependency.
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let r = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
            samples.push(lo + (r % (hi - lo + 1) as u64) as i64);
        }
        for t in samples {
            let ts = jiff::Timestamp::from_second(t).unwrap();
            let dt = jiff::tz::Offset::UTC.to_datetime(ts);
            let want = ts.to_string();
            let t = Timestamp::from_unix_secs(t);
            assert_eq!(t.to_string(), want, "{t:?}");
            assert_eq!(parse_time(&want), Some(t), "{want}");
            assert_eq!(year_of(t), dt.year() as i64, "{t:?}");
        }
    }
}
