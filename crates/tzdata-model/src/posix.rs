//! POSIX TZ strings, as found in TZif footers (RFC 8536 section 3.3).
//!
//! Supports the extensions TZif uses: angle-bracket quoted names, and rule times from
//! -167 to 167 hours.

use thiserror::Error;

use crate::LocalTimeType;
use crate::civil::{SECS_PER_DAY, days_from_civil, days_in_month, is_leap, weekday, year_of};

#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid POSIX TZ string {input:?}: {reason}")]
pub struct ParseError {
    pub input: String,
    pub reason: &'static str,
}

/// When in the year a rule takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleDate {
    /// `Jn`: day 1..=365, February 29 is never counted.
    Julian1(u16),
    /// `n`: zero-based day 0..=365, counting February 29 in leap years.
    Julian0(u16),
    /// `Mm.w.d`: day `d` (0 = Sunday) of week `w` (1..=5, 5 = last) of month `m`.
    MonthWeekDay { month: u8, week: u8, day: u8 },
}

impl RuleDate {
    /// Zero-based day of year in year `y`; `None` if the fields are out of range (which
    /// [`PosixTz::parse`] never produces).
    fn day_of_year(self, y: i64) -> Option<i64> {
        match self {
            RuleDate::Julian1(n @ 1..=365) => {
                let n = n as i64 - 1;
                Some(if is_leap(y) && n >= 59 { n + 1 } else { n })
            }
            RuleDate::Julian0(n @ 0..=365) => Some(n as i64),
            RuleDate::MonthWeekDay { month, week: week @ 1..=5, day: day @ 0..=6 } => {
                let m = month as u32;
                let len = days_in_month(y, m)? as i64;
                let first = days_from_civil(y, m, 1);
                let first_dow = weekday(first) as i64;
                let mut d = (day as i64 - first_dow).rem_euclid(7) + (week as i64 - 1) * 7;
                while d >= len {
                    d -= 7;
                }
                Some(first + d - days_from_civil(y, 1, 1))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub start: RuleDate,
    /// Seconds after local midnight, in standard time.
    pub start_time: i32,
    pub end: RuleDate,
    /// Seconds after local midnight, in daylight time.
    pub end_time: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PosixTz {
    pub std: LocalTimeType,
    pub dst: Option<(LocalTimeType, Rule)>,
}

impl PosixTz {
    pub fn parse(s: &str) -> Result<PosixTz, ParseError> {
        let err = |reason| ParseError { input: s.to_string(), reason };
        let mut p = Parser { s: s.as_bytes(), i: 0 };
        let std_name = p.name().ok_or_else(|| err("bad standard time name"))?;
        let std_off = p.offset(24).ok_or_else(|| err("bad standard time offset"))?;
        let std = LocalTimeType { utoff: -std_off, is_dst: false, abbr: std_name };
        if p.done() {
            return Ok(PosixTz { std, dst: None });
        }
        let dst_name = p.name().ok_or_else(|| err("bad daylight time name"))?;
        let dst_utoff = if p.peek() != Some(b',') && !p.done() {
            -p.offset(24).ok_or_else(|| err("bad daylight time offset"))?
        } else {
            std.utoff + 3600
        };
        let dst = LocalTimeType { utoff: dst_utoff, is_dst: true, abbr: dst_name };
        let rule = if p.done() {
            // POSIX leaves this implementation-defined; tzcode uses the US rules.
            Rule {
                start: RuleDate::MonthWeekDay { month: 3, week: 2, day: 0 },
                start_time: 7200,
                end: RuleDate::MonthWeekDay { month: 11, week: 1, day: 0 },
                end_time: 7200,
            }
        } else {
            p.expect(b',').ok_or_else(|| err("expected ',' before rule"))?;
            let start = p.date().ok_or_else(|| err("bad rule start date"))?;
            let start_time = p.rule_time().ok_or_else(|| err("bad rule start time"))?;
            p.expect(b',').ok_or_else(|| err("expected ',' between rule dates"))?;
            let end = p.date().ok_or_else(|| err("bad rule end date"))?;
            let end_time = p.rule_time().ok_or_else(|| err("bad rule end time"))?;
            Rule { start, start_time, end, end_time }
        };
        if !p.done() {
            return Err(err("trailing characters"));
        }
        Ok(PosixTz { std, dst: Some((dst, rule)) })
    }

    /// Rule transitions strictly between `after` and `before`, in time order. Transitions
    /// that fall at the same instant are all returned, in rule order; the last one wins.
    /// A rule built by hand with out-of-range dates yields no transitions.
    pub fn transitions(&self, after: i64, before: i64) -> Vec<(i64, LocalTimeType)> {
        let Some((dst, rule)) = &self.dst else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let first = year_of(after) - 1;
        let last = year_of(before) + 1;
        for y in first..=last {
            let (Some(start_day), Some(end_day)) = (rule.start.day_of_year(y), rule.end.day_of_year(y)) else {
                return Vec::new();
            };
            let jan1 = days_from_civil(y, 1, 1) * SECS_PER_DAY;
            let start = jan1 + start_day * SECS_PER_DAY + rule.start_time as i64 - self.std.utoff as i64;
            let end = jan1 + end_day * SECS_PER_DAY + rule.end_time as i64 - dst.utoff as i64;
            out.push((start, (y, 0), dst.clone()));
            out.push((end, (y, 1), self.std.clone()));
        }
        out.sort_by_key(|(t, seq, _)| (*t, *seq));
        out.into_iter().filter(|(t, _, _)| *t > after && *t < before).map(|(t, _, ltt)| (t, ltt)).collect()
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

    fn name(&mut self) -> Option<String> {
        let start = self.i;
        let name = if self.peek()? == b'<' {
            self.i += 1;
            let s = self.i;
            while self.peek()?.is_ascii_alphanumeric() || matches!(self.peek()?, b'+' | b'-') {
                self.i += 1;
            }
            let name = &self.s[s..self.i];
            self.expect(b'>')?;
            name
        } else {
            while self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
                self.i += 1;
            }
            &self.s[start..self.i]
        };
        (!name.is_empty()).then(|| String::from_utf8_lossy(name).into_owned())
    }

    fn num(&mut self, max: u32) -> Option<u32> {
        let start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        let n: u32 = std::str::from_utf8(&self.s[start..self.i]).ok()?.parse().ok()?;
        (n <= max).then_some(n)
    }

    /// `[+-]hh[:mm[:ss]]` in seconds, with the sign as written.
    fn hms(&mut self, max_hours: u32) -> Option<i32> {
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
        let mut secs = self.num(max_hours)? as i32 * 3600;
        if self.peek() == Some(b':') {
            self.i += 1;
            secs += self.num(59)? as i32 * 60;
            if self.peek() == Some(b':') {
                self.i += 1;
                secs += self.num(59)? as i32;
            }
        }
        Some(sign * secs)
    }

    fn offset(&mut self, max_hours: u32) -> Option<i32> {
        self.hms(max_hours)
    }

    fn rule_time(&mut self) -> Option<i32> {
        if self.peek() == Some(b'/') {
            self.i += 1;
            self.hms(167)
        } else {
            Some(7200)
        }
    }

    fn date(&mut self) -> Option<RuleDate> {
        match self.peek()? {
            b'J' => {
                self.i += 1;
                let n = self.num(365)?;
                (n >= 1).then_some(RuleDate::Julian1(n as u16))
            }
            b'M' => {
                self.i += 1;
                let month = self.num(12)?;
                self.expect(b'.')?;
                let week = self.num(5)?;
                self.expect(b'.')?;
                let day = self.num(6)?;
                (month >= 1 && week >= 1).then_some(RuleDate::MonthWeekDay {
                    month: month as u8,
                    week: week as u8,
                    day: day as u8,
                })
            }
            _ => Some(RuleDate::Julian0(self.num(365)? as u16)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::civil::{format_utc, year_start};

    fn year(tz: &str, y: i64) -> Vec<(String, i32, String)> {
        PosixTz::parse(tz)
            .unwrap()
            .transitions(year_start(y) - 1, year_start(y + 1))
            .into_iter()
            .map(|(t, l)| (format_utc(t), l.utoff, l.abbr))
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
    fn no_rule_defaults_to_us() {
        assert_eq!(year("EST5EDT", 2024), year("EST5EDT,M3.2.0,M11.1.0", 2024));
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
        // tzfile(5): "EST5EDT,0/0,J365/25" is daylight time all year.
        let tz = PosixTz::parse("EST5EDT,0/0,J365/25").unwrap();
        let ts = tz.transitions(year_start(2023), year_start(2026));
        let last = ts.iter().rev().find(|(t, _)| *t <= year_start(2025) + 5 * 3600).unwrap();
        assert!(last.1.is_dst);
    }

    #[test]
    fn julian_days() {
        assert_eq!(RuleDate::Julian1(60).day_of_year(2024), Some(60)); // March 1
        assert_eq!(RuleDate::Julian1(60).day_of_year(2023), Some(59));
        assert_eq!(RuleDate::Julian0(59).day_of_year(2024), Some(59)); // Feb 29
        assert_eq!(RuleDate::Julian1(0).day_of_year(2024), None);
        assert_eq!(RuleDate::MonthWeekDay { month: 13, week: 1, day: 0 }.day_of_year(2024), None);
        assert_eq!(RuleDate::MonthWeekDay { month: 3, week: 0, day: 0 }.day_of_year(2024), None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(PosixTz::parse("").is_err());
        assert!(PosixTz::parse("EST5EDT,M13.1.0,M11.1.0").is_err());
        assert!(PosixTz::parse("EST5EDT,M3.2.0").is_err());
        assert!(PosixTz::parse("<EST5").is_err());
    }
}
