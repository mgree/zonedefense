//! POSIX TZ strings, as found in TZif footers (RFC 9636 section 3.3).
//!
//! Parsing follows RFC 9636 and zic's output: the IANA extensions (quoted names, rule
//! times from -167 to 167 hours) are accepted, and the POSIX leniencies zic never uses
//! (names under 3 characters, one-digit minutes, a daylight name without a rule) are not.
//! The tests check parsing and expansion against jiff's independent implementation.

use std::fmt;

use thiserror::Error;

use crate::LocalTimeType;
use crate::civil::{SECS_PER_DAY, Timestamp, days_from_civil, days_in_month, is_leap, weekday, year_of, year_start};

#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("invalid POSIX TZ string {input:?}: {reason}")]
pub struct ParseError {
    pub input: String,
    pub reason: &'static str,
}

/// When in the year a rule takes effect. Only the parser makes these, so the fields are
/// always in range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleDate {
    /// `Jn`: day 1..=365, February 29 is never counted.
    Julian1(u16),
    /// `n`: zero-based day 0..=365, counting February 29 in leap years.
    Julian0(u16),
    /// `Mm.w.d`: day `d` (0 = Sunday) of week `w` (1..=5, 5 = last) of month `m`.
    MonthWeekDay { month: u8, week: u8, day: u8 },
}

impl RuleDate {
    /// Zero-based day of year in year `y`.
    fn day_of_year(self, y: i64) -> i64 {
        match self {
            RuleDate::Julian1(n) => {
                let n = n as i64 - 1;
                if is_leap(y) && n >= 59 { n + 1 } else { n }
            }
            RuleDate::Julian0(n) => n as i64,
            RuleDate::MonthWeekDay { month, week, day } => {
                let m = month as u32;
                let len = days_in_month(y, m).expect("the parser checks the month") as i64;
                let first = days_from_civil(y, m, 1);
                let first_dow = weekday(first) as i64;
                let mut d = (day as i64 - first_dow).rem_euclid(7) + (week as i64 - 1) * 7;
                while d >= len {
                    d -= 7;
                }
                first + d - days_from_civil(y, 1, 1)
            }
        }
    }

    /// Zero-based day of year for the Julian forms, in a leap or common year; `None` for
    /// `Mm.w.d`, whose day depends on the year.
    fn julian_day(self, leap: bool) -> Option<i64> {
        match self {
            RuleDate::MonthWeekDay { .. } => None,
            julian => Some(julian.day_of_year(if leap { 2000 } else { 2001 })),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    start: RuleDate,
    /// Seconds after local midnight, in standard time.
    start_time: i32,
    end: RuleDate,
    /// Seconds after local midnight, in daylight time.
    end_time: i32,
}

/// A parsed POSIX TZ string. Only [`PosixTz::parse`] makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PosixTz {
    std: LocalTimeType,
    dst: Option<(LocalTimeType, Rule)>,
}

/// Longest abbreviation accepted, as in jiff.
const MAX_NAME_LEN: usize = 255;

impl PosixTz {
    /// Parse a TZ string as it appears in a TZif footer:
    ///
    /// ```text
    /// std offset [dst [offset] ,start[/time],end[/time]]
    /// EST 5       EDT          ,M3.2.0     ,M11.1.0          US Eastern
    /// <+0530>-5:30                                           standard time only
    /// IST-1GMT0,M10.5.0,M3.5.0/1                             Dublin: negative DST
    /// <-02>2<-01>,M3.5.0/-1,M10.5.0/0                        Nuuk: negative rule time
    /// EST5EDT,0/0,J365/25                                    permanent DST
    /// ```
    ///
    /// Subtleties:
    /// - Offsets count hours *west* of UTC: `EST5` is UTC-5. Stored with the usual sign.
    /// - Names: 3 to 255 letters, or `<...>` quoted with letters, digits, `+` and `-`.
    /// - Offset hours 0 to 24; minutes and seconds exactly two digits.
    /// - The daylight offset defaults to standard + 1 hour. Dublin's is *less* than
    ///   standard: winter is its "daylight" time.
    /// - A daylight name needs a rule; POSIX's implementation-defined default is refused.
    /// - Dates: `Jn` (1-365, Feb 29 never counted), `n` (0-365, Feb 29 counted),
    ///   `Mm.w.d` (weekday `d` of week `w` of month `m`; week 5 = last).
    /// - Rule times default to 02:00 and may run from -167 to 167 hours, reaching into
    ///   neighboring days. The start time is in standard time, the end time in daylight time.
    /// - Day `365` in a common year doesn't exist; that transition happens at the year's
    ///   end, 00:00 UTC on January 1, as in glibc and jiff.
    /// - Julian rules whose daylight period covers a whole year mean permanent daylight time.
    pub fn parse(s: &str) -> Result<PosixTz, ParseError> {
        let err = |reason| ParseError { input: s.to_string(), reason };
        let mut p = Parser { s: s.as_bytes(), i: 0 };
        let std_name = p.name().ok_or_else(|| err("bad standard time name"))?;
        let std_off = p.hms(24, 2).ok_or_else(|| err("bad standard time offset"))?;
        let std = LocalTimeType { utoff: -std_off, is_dst: false, abbr: std_name };
        if p.done() {
            return Ok(PosixTz { std, dst: None });
        }
        let dst_name = p.name().ok_or_else(|| err("bad daylight time name"))?;
        if p.done() {
            return Err(err("daylight time without a rule"));
        }
        let dst_utoff = if p.peek() == Some(b',') {
            std.utoff + 3600
        } else {
            -p.hms(24, 2).ok_or_else(|| err("bad daylight time offset"))?
        };
        let dst = LocalTimeType { utoff: dst_utoff, is_dst: true, abbr: dst_name };
        p.expect(b',').ok_or_else(|| err("expected ',' before rule"))?;
        let start = p.date().ok_or_else(|| err("bad rule start date"))?;
        let start_time = p.rule_time().ok_or_else(|| err("bad rule start time"))?;
        p.expect(b',').ok_or_else(|| err("expected ',' between rule dates"))?;
        let end = p.date().ok_or_else(|| err("bad rule end date"))?;
        let end_time = p.rule_time().ok_or_else(|| err("bad rule end time"))?;
        if !p.done() {
            return Err(err("trailing characters"));
        }
        Ok(PosixTz { std, dst: Some((dst, Rule { start, start_time, end, end_time })) })
    }

    /// Whether the rule's daylight period covers a whole year, in both leap and common
    /// years: the end of one period reaches the start of the next. Only Julian rules can
    /// (RFC 9636 section 3.3.1). Such a zone is on daylight time permanently.
    pub fn is_permanent_dst(&self) -> bool {
        let Some((dst, rule)) = &self.dst else {
            return false;
        };
        [false, true].into_iter().all(|leap| {
            let (Some(start), Some(end)) = (rule.start.julian_day(leap), rule.end.julian_day(leap)) else {
                return false;
            };
            let start = start * SECS_PER_DAY + rule.start_time as i64 - self.std.utoff as i64;
            let end = end * SECS_PER_DAY + rule.end_time as i64 - dst.utoff as i64;
            end - start >= if leap { 366 } else { 365 } * SECS_PER_DAY
        })
    }

    /// The local time type in effect at every instant, if it never changes: standard
    /// time without daylight time, or daylight time when it is permanent.
    pub fn steady_state(&self) -> Option<&LocalTimeType> {
        match &self.dst {
            None => Some(&self.std),
            Some((dst, _)) if self.is_permanent_dst() => Some(dst),
            Some(_) => None,
        }
    }

    /// Standard time.
    pub fn std(&self) -> &LocalTimeType {
        &self.std
    }

    /// The local time type the rule gives at `t`.
    pub fn at(&self, t: Timestamp) -> LocalTimeType {
        if let Some(steady) = self.steady_state() {
            return steady.clone();
        }
        // A rule that isn't steady changes twice a year, so two years back holds a change.
        let (_, ltt) = self.transitions(t - 2 * 366 * SECS_PER_DAY, t + 1).pop().expect("a change in two years");
        ltt
    }

    /// Rule transitions strictly between `after` and `before`, in time order. Transitions
    /// that fall at the same instant are all returned, in rule order; the last one wins.
    /// A zone in [`steady_state`](Self::steady_state) has none.
    pub fn transitions(&self, after: Timestamp, before: Timestamp) -> Vec<(Timestamp, LocalTimeType)> {
        let Some((dst, rule)) = &self.dst else {
            return Vec::new();
        };
        if self.is_permanent_dst() {
            return Vec::new();
        }
        let mut out = Vec::new();
        // Rule times of up to 167 hours and offsets can move a transition into a
        // neighboring year, never further.
        let first = year_of(after) - 1;
        let last = year_of(before) + 1;
        for y in first..=last {
            let (start_day, end_day) = (rule.start.day_of_year(y), rule.end.day_of_year(y));
            let jan1 = year_start(y);
            let instant = |date: RuleDate, day: i64, time: i32, utoff: i32| {
                if date == RuleDate::Julian0(365) && !is_leap(y) {
                    // A day that doesn't exist: the end of the year, as glibc and jiff do.
                    jan1 + 365 * SECS_PER_DAY
                } else {
                    jan1 + day * SECS_PER_DAY + time as i64 - utoff as i64
                }
            };
            // The start is given in standard time, the end in daylight time.
            let start = instant(rule.start, start_day, rule.start_time, self.std.utoff);
            let end = instant(rule.end, end_day, rule.end_time, dst.utoff);
            out.push((start, (y, 0), dst.clone()));
            out.push((end, (y, 1), self.std.clone()));
        }
        out.sort_by_key(|(t, seq, _)| (*t, *seq));
        out.into_iter().filter(|(t, _, _)| *t > after && *t < before).map(|(t, _, ltt)| (t, ltt)).collect()
    }
}

/// Prints a string that parses back to the same value, leaving out defaults: a daylight
/// offset one hour ahead of standard time, and 02:00 rule times.
impl fmt::Display for PosixTz {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fn name(f: &mut fmt::Formatter, s: &str) -> fmt::Result {
            if s.bytes().all(|c| c.is_ascii_alphabetic()) { f.write_str(s) } else { write!(f, "<{s}>") }
        }
        fn hms(f: &mut fmt::Formatter, secs: i32) -> fmt::Result {
            let sign = if secs < 0 { "-" } else { "" };
            let a = secs.unsigned_abs();
            write!(f, "{sign}{}", a / 3600)?;
            match (a / 60 % 60, a % 60) {
                (0, 0) => Ok(()),
                (m, 0) => write!(f, ":{m:02}"),
                (m, s) => write!(f, ":{m:02}:{s:02}"),
            }
        }
        fn date(f: &mut fmt::Formatter, date: RuleDate, time: i32) -> fmt::Result {
            match date {
                RuleDate::Julian1(n) => write!(f, "J{n}")?,
                RuleDate::Julian0(n) => write!(f, "{n}")?,
                RuleDate::MonthWeekDay { month, week, day } => write!(f, "M{month}.{week}.{day}")?,
            }
            if time != 7200 {
                f.write_str("/")?;
                hms(f, time)?;
            }
            Ok(())
        }
        name(f, &self.std.abbr)?;
        hms(f, -self.std.utoff)?;
        if let Some((dst, rule)) = &self.dst {
            name(f, &dst.abbr)?;
            if dst.utoff != self.std.utoff + 3600 {
                hms(f, -dst.utoff)?;
            }
            f.write_str(",")?;
            date(f, rule.start, rule.start_time)?;
            f.write_str(",")?;
            date(f, rule.end, rule.end_time)?;
        }
        Ok(())
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn done(&self) -> bool {
        self.i >= self.s.len()
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn expect(&mut self, c: u8) -> Option<()> {
        (self.peek()? == c).then(|| self.i += 1)
    }

    /// An abbreviation: letters, or `<...>` with letters, digits, `+` and `-`.
    fn name(&mut self) -> Option<String> {
        let quoted = self.peek()? == b'<';
        if quoted {
            self.i += 1;
        }
        let start = self.i;
        while self.peek().is_some_and(|c| {
            if quoted { c.is_ascii_alphanumeric() || c == b'+' || c == b'-' } else { c.is_ascii_alphabetic() }
        }) {
            self.i += 1;
        }
        let name = &self.s[start..self.i];
        if quoted {
            self.expect(b'>')?;
        }
        (3..=MAX_NAME_LEN).contains(&name.len()).then(|| String::from_utf8_lossy(name).into_owned())
    }

    /// A decimal number of `min_digits` to `max_digits` digits, at most `max`.
    fn num(&mut self, min_digits: usize, max_digits: usize, max: u32) -> Option<u32> {
        let start = self.i;
        while self.i - start < max_digits && self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        if self.i - start < min_digits || self.peek().is_some_and(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: u32 = std::str::from_utf8(&self.s[start..self.i]).ok()?.parse().ok()?;
        (n <= max).then_some(n)
    }

    /// `[+-]h[h[h]][:mm[:ss]]` in seconds, with the sign as written.
    fn hms(&mut self, max_hours: u32, hour_digits: usize) -> Option<i32> {
        let sign = match self.peek()? {
            b'+' => {
                self.i += 1;
                1
            }
            b'-' => {
                self.i += 1;
                -1
            }
            _ => 1,
        };
        let mut secs = self.num(1, hour_digits, max_hours)? as i32 * 3600;
        if self.peek() == Some(b':') {
            self.i += 1;
            secs += self.num(2, 2, 59)? as i32 * 60;
            if self.peek() == Some(b':') {
                self.i += 1;
                secs += self.num(2, 2, 59)? as i32;
            }
        }
        Some(sign * secs)
    }

    fn rule_time(&mut self) -> Option<i32> {
        if self.peek() == Some(b'/') {
            self.i += 1;
            self.hms(167, 3)
        } else {
            Some(7200)
        }
    }

    fn date(&mut self) -> Option<RuleDate> {
        match self.peek()? {
            b'J' => {
                self.i += 1;
                let n = self.num(1, 3, 365)?;
                (n >= 1).then_some(RuleDate::Julian1(n as u16))
            }
            b'M' => {
                self.i += 1;
                let month = self.num(1, 2, 12)?;
                self.expect(b'.')?;
                let week = self.num(1, 1, 5)?;
                self.expect(b'.')?;
                let day = self.num(1, 1, 6)?;
                (month >= 1 && week >= 1).then_some(RuleDate::MonthWeekDay {
                    month: month as u8,
                    week: week as u8,
                    day: day as u8,
                })
            }
            b'0'..=b'9' => Some(RuleDate::Julian0(self.num(1, 3, 365)? as u16)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_only(tz: PosixTz) -> crate::RawZone {
        crate::RawZone { initial: tz.std.clone(), transitions: vec![], footer: Some(tz), limited_2038: false }
    }

    fn year(tz: &str, y: i64) -> Vec<(String, i32, String)> {
        PosixTz::parse(tz)
            .unwrap()
            .transitions(year_start(y) - 1, year_start(y + 1))
            .into_iter()
            .map(|(t, l)| (t.to_string(), l.utoff, l.abbr))
            .collect()
    }

    #[test]
    fn us_eastern() {
        assert_eq!(
            year("EST5EDT,M3.2.0,M11.1.0", 2024),
            vec![
                ("2024-03-10T07:00:00Z".into(), -14400, "EDT".into()),
                ("2024-11-03T06:00:00Z".into(), -18000, "EST".into()),
            ]
        );
    }

    #[test]
    fn standard_only() {
        let tz = PosixTz::parse("<+0530>-5:30").unwrap();
        assert_eq!(tz.std.utoff, 19_800);
        assert_eq!(tz.std.abbr, "+0530");
        assert!(tz.dst.is_none());
        assert!(year("<+0530>-5:30", 2024).is_empty());
    }

    #[test]
    fn europe_last_sunday() {
        assert_eq!(
            year("CET-1CEST,M3.5.0,M10.5.0/3", 2025),
            vec![
                ("2025-03-30T01:00:00Z".into(), 7200, "CEST".into()),
                ("2025-10-26T01:00:00Z".into(), 3600, "CET".into()),
            ]
        );
    }

    #[test]
    fn negative_dst_dublin() {
        // Winter is "daylight" time with a negative save.
        assert_eq!(
            year("IST-1GMT0,M10.5.0,M3.5.0/1", 2025),
            vec![("2025-03-30T01:00:00Z".into(), 3600, "IST".into()), ("2025-10-26T01:00:00Z".into(), 0, "GMT".into()),]
        );
    }

    #[test]
    fn negative_rule_times() {
        // America/Nuuk style: transitions at -01:00 and 00:00 local.
        assert_eq!(
            year("<-02>2<-01>,M3.5.0/-1,M10.5.0/0", 2025),
            vec![
                ("2025-03-30T01:00:00Z".into(), -3600, "-01".into()),
                ("2025-10-26T01:00:00Z".into(), -7200, "-02".into()),
            ]
        );
    }

    #[test]
    fn permanent_dst() {
        // tzfile(5): "EST5EDT,0/0,J365/25" is daylight time all year. Each year's end
        // (Dec 31 25:00 EDT) and the next year's start (Jan 1 00:00 EST) coincide.
        // "/26" overlaps by an hour, which still means all year (RFC 9636 3.3.1).
        for s in ["EST5EDT,0/0,J365/25", "EST5EDT,0/0,J365/26", "EST5EDT,J1/0,J365/25", "EST5EDT,0/0,365/25"] {
            let tz = PosixTz::parse(s).unwrap();
            assert!(tz.is_permanent_dst(), "{s}");
            assert_eq!(tz.steady_state().unwrap().abbr, "EDT");
            assert!(tz.transitions(year_start(1900), year_start(2100)).is_empty(), "{s}");
            let z = rule_only(tz).expand(crate::Window::years(2020, 2030));
            assert_eq!((z.initial().abbr.as_str(), z.transitions().len()), ("EDT", 0), "{s}");
        }
        // An hour short of a year: two hours of EST every New Year.
        let tz = PosixTz::parse("EST5EDT,0/0,J365/23").unwrap();
        assert!(!tz.is_permanent_dst());
        assert_eq!(
            year("EST5EDT,0/0,J365/23", 2025),
            vec![
                ("2025-01-01T03:00:00Z".into(), -18000, "EST".into()),
                ("2025-01-01T05:00:00Z".into(), -14400, "EDT".into()),
            ]
        );
        // Not Julian: never permanent.
        assert!(!PosixTz::parse("EST5EDT,M1.1.0/0,M12.5.6/167").unwrap().is_permanent_dst());
    }

    #[test]
    fn julian_days() {
        assert_eq!(RuleDate::Julian1(60).day_of_year(2024), 60); // March 1
        assert_eq!(RuleDate::Julian1(60).day_of_year(2023), 59);
        assert_eq!(RuleDate::Julian0(59).day_of_year(2024), 59); // Feb 29
    }

    #[test]
    fn accepts_zic_output() {
        for s in [
            "UTC0",
            "<+0530>-5:30",
            "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45",
            "<-0330>3:30",
            "AEST-10AEDT,M10.1.0,M4.1.0/3",
            "EST5EDT,M3.2.0/2:00:00,M11.1.0/2:00:00",
            "<-04>4<-03>,M9.1.6/24,M4.1.6/24",
            "XXX3EDT4,0/0,J365/25",
            "<+00>-0<+02>-2,M3.5.0/1,M10.5.0/3",
            "ABC-24DEF,M12.5.6/167,J1/-167:59:59",
        ] {
            let ours = PosixTz::parse(s);
            assert!(ours.is_ok(), "{s}: {ours:?}");
            assert!(jiff::tz::TimeZone::posix(s).is_ok(), "jiff rejects {s}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        for s in [
            "",
            "EST",
            "ES5",            // name too short
            "<AB>5",          // name too short
            "<EST5",          // unterminated
            "<E S T>5",       // bad character
            "E1ST5",          // digit in unquoted name
            "EST25",          // offset hour
            "EST5:5",         // one-digit minutes
            "EST5:05:5",      // one-digit seconds
            "EST5:60",        // minutes
            "EST5EDT",        // daylight time without a rule
            "EST5EDT4",       // daylight time without a rule
            "EST5EDT,M3.2.0", // missing end
            "EST5EDT,M13.1.0,M11.1.0",
            "EST5EDT,M3.0.0,M11.1.0",
            "EST5EDT,M3.6.0,M11.1.0",
            "EST5EDT,M3.2.7,M11.1.0",
            "EST5EDT,M3.02.0,M11.1.0",
            "EST5EDT,J0,J365",
            "EST5EDT,J366,J365",
            "EST5EDT,366,365",
            "EST5EDT,0/168,365",
            "EST5EDT,0/-168,365",
            "EST5EDT,0/1:5,365",
            "EST5EDT,M3.2.0,M11.1.0x",
            "EST5EDT,,M11.1.0",
            "EST5 EDT,M3.2.0,M11.1.0",
        ] {
            let ours = PosixTz::parse(s);
            assert!(ours.is_err(), "{s}: {ours:?}");
            assert!(jiff::tz::TimeZone::posix(s).is_err(), "jiff accepts {s}");
        }
        let long = |n| format!("{}5", "A".repeat(n));
        assert!(PosixTz::parse(&long(255)).is_ok());
        assert!(PosixTz::parse(&long(256)).is_err());
        assert!(jiff::tz::TimeZone::posix(&long(256)).is_err());
    }

    /// Day 365 of a common year doesn't exist. glibc (checked with Python's `time` module
    /// on glibc 2.41) and jiff both put the transition at the end of the year.
    #[test]
    fn day_365_in_common_year() {
        let tz = PosixTz::parse("EST5EDT,365,0").unwrap();
        let changes = |y| -> Vec<(String, &'static str)> {
            tz.transitions(year_start(y), year_start(y + 1) + 1)
                .into_iter()
                .map(|(t, l)| (t.to_string(), if l.is_dst { "EDT" } else { "EST" }))
                .collect()
        };
        // 2022 is common: the start falls at the year's end.
        assert_eq!(changes(2022), [("2022-01-01T06:00:00Z".into(), "EST"), ("2023-01-01T00:00:00Z".into(), "EDT")]);
        // 2024 is leap: day 365 is December 31.
        assert_eq!(changes(2024), [("2024-01-01T06:00:00Z".into(), "EST"), ("2024-12-31T07:00:00Z".into(), "EDT")]);
    }

    /// xorshift64*: a deterministic generator, no extra dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
            xs[self.below(xs.len() as u64) as usize]
        }

        fn hms(&mut self, max_hours: u64, signed: bool) -> String {
            let sign = if signed { self.pick(&["", "", "+", "-"]) } else { "" };
            let mut s = format!("{sign}{}", self.below(max_hours + 1));
            if self.below(3) == 0 {
                s += &format!(":{:02}", self.below(60));
                if self.below(2) == 0 {
                    s += &format!(":{:02}", self.below(60));
                }
            }
            s
        }

        fn date(&mut self) -> String {
            let mut s = match self.below(3) {
                0 => format!("J{}", 1 + self.below(365)),
                1 => format!("{}", self.below(366)),
                _ => format!("M{}.{}.{}", 1 + self.below(12), 1 + self.below(5), self.below(7)),
            };
            if self.below(2) == 0 {
                s += &format!("/{}", self.hms(167, true));
            }
            s
        }

        /// A valid TZ string, weighted towards the cases that are easy to get wrong.
        fn tz(&mut self) -> String {
            let mut s = format!("{}{}", self.pick(&["EST", "<+0330>", "<-03>", "ABCD"]), self.hms(24, true));
            if self.below(5) != 0 {
                s += self.pick(&["EDT", "<+0430>", "<-02>", "WXYZ"]);
                if self.below(2) == 0 {
                    s += &self.hms(24, true);
                }
                s += &format!(",{},{}", self.date(), self.date());
            }
            s
        }
    }

    fn jiff_ts(t: Timestamp) -> jiff::Timestamp {
        jiff::Timestamp::from_second(t.unix_secs()).unwrap()
    }

    /// Expansion over 1900-2100 agrees with jiff: the state at the start and every
    /// change after it.
    fn check_against_jiff(s: &str) {
        let ours = PosixTz::parse(s).unwrap_or_else(|e| panic!("{e}"));
        let theirs = jiff::tz::TimeZone::posix(s).unwrap_or_else(|e| panic!("jiff: {s}: {e}"));
        let window = crate::Window::years(1900, 2100);
        let zone = rule_only(ours.clone()).expand(window);

        let state = |t: Timestamp| {
            let info = theirs.to_offset_info(jiff_ts(t));
            (info.offset().seconds(), info.dst().is_dst(), info.abbreviation().to_string())
        };
        let ltt = |l: &LocalTimeType| (l.utoff, l.is_dst, l.abbr.clone());
        assert_eq!(ltt(zone.initial()), state(window.start), "{s}: initial state");
        // A few cycles of the rule are enough to check `at`; every instant would be slow.
        for tr in zone.transitions().iter().take(10) {
            assert_eq!(ltt(&ours.at(tr.at)), state(tr.at), "{s}: at {}", tr.at);
            assert_eq!(ltt(&ours.at(tr.at - 1)), state(tr.at - 1), "{s}: at {} - 1", tr.at);
        }

        let mut expected = Vec::new();
        let mut current = state(window.start);
        for tr in theirs.following(jiff_ts(window.start)) {
            // jiff puts a transition on a day that doesn't exist (day 365 of a common
            // year) a nanosecond before the year ends; at whole seconds, the year's end.
            let ts = tr.timestamp();
            let t = Timestamp::from_unix_secs(ts.as_second() + i64::from(ts.subsec_nanosecond() > 0));
            if t >= window.end {
                break;
            }
            let next = (tr.offset().seconds(), tr.dst().is_dst(), tr.abbreviation().to_string());
            if next != current {
                expected.push((t, next.clone()));
                current = next;
            }
        }
        let got: Vec<_> = zone.transitions().iter().map(|tr| (tr.at, ltt(&tr.to))).collect();
        if got != expected {
            let first = got.iter().zip(&expected).position(|(a, b)| a != b).unwrap_or(got.len().min(expected.len()));
            panic!(
                "{s}: {} transitions vs jiff's {}; first difference at index {first}: ours {:?}, jiff {:?}",
                got.len(),
                expected.len(),
                got.get(first),
                expected.get(first),
            );
        }
    }

    #[test]
    fn expansion_matches_jiff_examples() {
        for s in [
            "EST5EDT,M3.2.0,M11.1.0",
            "CET-1CEST,M3.5.0,M10.5.0/3",
            "IST-1GMT0,M10.5.0,M3.5.0/1",
            "<-02>2<-01>,M3.5.0/-1,M10.5.0/0",
            "AEST-10AEDT,M10.1.0,M4.1.0/3",
            "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45",
            "EST5EDT,0/0,J365/25",
            "EST5EDT,0/0,J365/26",
            "EST5EDT,0/0,J365/23",
            "EST5EDT,M2.5.0,M2.5.6",
            "EST5EDT,J59/167,J60/-167",
            "EST5EDT,59,60",
            "EST5EDT,365,0",
            "<+0530>-5:30",
        ] {
            check_against_jiff(s);
        }
    }

    #[test]
    fn expansion_matches_jiff_random() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..3_000 {
            let s = rng.tz();
            check_against_jiff(&s);
            let tz = PosixTz::parse(&s).unwrap();
            assert_eq!(PosixTz::parse(&tz.to_string()), Ok(tz), "{s:?}");
        }
    }

    #[test]
    fn display() {
        for (s, shown) in [
            ("EST5EDT,M3.2.0,M11.1.0", "EST5EDT,M3.2.0,M11.1.0"),
            ("<+0530>-5:30", "<+0530>-5:30"),
            ("<EST>+5<EDT>4,M3.2.0/2:00:00,M11.1.0/02", "EST5EDT,M3.2.0,M11.1.0"),
            ("IST-1GMT0,M10.5.0,M3.5.0/1", "IST-1GMT0,M10.5.0,M3.5.0/1"),
            ("<-02>2<-01>,M3.5.0/-1,M10.5.0/0", "<-02>2<-01>,M3.5.0/-1,M10.5.0/0"),
            ("EST5EDT,0/0,J365/25", "EST5EDT,0/0,J365/25"),
            ("XXX-1:02:03YYY,59/-167:00:01,300", "XXX-1:02:03YYY,59/-167:00:01,300"),
        ] {
            assert_eq!(PosixTz::parse(s).unwrap().to_string(), shown, "{s}");
        }
    }

    /// Random edits of valid strings: both parsers accept exactly the same ones, and what
    /// we accept prints back to the same value.
    #[test]
    fn parser_agrees_with_jiff() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let alphabet = b"<>+-:.,/JM0123456789ESTDA";
        for _ in 0..50_000 {
            let mut s = rng.tz().into_bytes();
            for _ in 0..1 + rng.below(3) {
                let i = rng.below(s.len() as u64 + 1) as usize;
                let c = alphabet[rng.below(alphabet.len() as u64) as usize];
                match rng.below(3) {
                    0 => s.insert(i, c),
                    1 if i < s.len() => {
                        s.remove(i);
                    }
                    _ if i < s.len() => s[i] = c,
                    _ => {}
                }
            }
            let s = String::from_utf8(s).unwrap();
            let ours = PosixTz::parse(&s);
            let theirs = jiff::tz::TimeZone::posix(&s);
            assert_eq!(ours.is_ok(), theirs.is_ok(), "{s:?}: ours {ours:?}, jiff {theirs:?}");
            if let Ok(tz) = ours {
                assert_eq!(PosixTz::parse(&tz.to_string()), Ok(tz), "{s:?}");
            }
        }
    }
}
