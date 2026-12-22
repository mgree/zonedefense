use serde::Serialize;

use std::fmt;

use crate::civil::{UtcOffset, year_start};
use crate::hash::ContentHash;
use crate::posix::PosixTz;

/// The last instant representable in 32-bit TZif data.
pub const Y2038: i64 = i32::MAX as i64;

/// An offset from UTC with its daylight-saving flag and abbreviation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct LocalTimeType {
    /// Seconds east of UTC.
    pub utoff: i32,
    pub is_dst: bool,
    pub abbr: String,
}

/// `UTC-05:00 EST`, or `UTC-04:00 EDT (DST)`. Abbreviations can be 255 bytes, more than
/// the stack buffer behind padding holds, so this ignores width and alignment.
impl fmt::Display for LocalTimeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let offset = UtcOffset(self.utoff);
        let abbr = &self.abbr;
        let dst = if self.is_dst { " (DST)" } else { "" };
        write!(f, "{offset} {abbr}{dst}")
    }
}

impl LocalTimeType {
    /// Appends an unambiguous encoding, for hashing. The abbreviation's length is a u32:
    /// TZif bounds abbreviations only by its u32 character count.
    fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.utoff.to_le_bytes());
        buf.push(self.is_dst as u8);
        let len = u32::try_from(self.abbr.len()).expect("abbreviation longer than u32::MAX bytes");
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(self.abbr.as_bytes());
    }
}

/// The range of time over which zones are expanded and compared: `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Window {
    pub start: i64,
    pub end: i64,
}

impl Window {
    /// January 1 of `from` up to January 1 of `to`, UTC.
    pub fn years(from: i64, to: i64) -> Window {
        Window { start: year_start(from), end: year_start(to) }
    }

    pub fn intersect(self, other: Window) -> Window {
        Window { start: self.start.max(other.start), end: self.end.min(other.end) }
    }
}

impl Default for Window {
    fn default() -> Self {
        Window::years(1970, 2100)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Transition {
    pub at: i64,
    pub to: LocalTimeType,
}

/// A zone as a source format describes it, before expansion.
#[derive(Clone, Debug, Default)]
pub struct RawZone {
    /// The local time type in effect before the first transition.
    pub initial: Option<LocalTimeType>,
    /// Explicit transitions, in time order.
    pub transitions: Vec<(i64, LocalTimeType)>,
    /// Rule for times after the last explicit transition.
    pub footer: Option<PosixTz>,
    /// The source can only describe times up to 2038-01-19 (32-bit TZif without a footer).
    pub limited_2038: bool,
}

/// A zone expanded over a window: the local time type at the window's start, then every
/// change of local time type inside the window. Normalized: no transition repeats the
/// type already in effect, and no two transitions share an instant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Zone {
    pub window: Window,
    pub initial: LocalTimeType,
    pub transitions: Vec<Transition>,
    pub limited_2038: bool,
}

impl RawZone {
    pub fn expand(&self, window: Window) -> Zone {
        let mut events: Vec<(i64, LocalTimeType)> = self.transitions.clone();
        events.sort_by_key(|(t, _)| *t);
        let initial = self
            .initial
            .clone()
            .or_else(|| events.first().map(|(_, l)| l.clone()))
            .or_else(|| self.footer.as_ref().map(|f| f.steady_state().unwrap_or(&f.std).clone()))
            .unwrap_or(LocalTimeType { utoff: 0, is_dst: false, abbr: "-00".into() });
        if let Some(footer) = &self.footer {
            let after = match events.last() {
                Some((t, _)) => *t,
                // Without explicit transitions the rule governs all time; start a year
                // early so the state at the window's start is right.
                None => window.start - 366 * 86_400,
            };
            if after < window.end {
                events.extend(footer.transitions(after, window.end));
            }
        }

        let mut state = initial;
        let mut out: Vec<Transition> = Vec::new();
        for (t, ltt) in events {
            if t <= window.start {
                state = ltt;
                continue;
            }
            if t >= window.end {
                break;
            }
            if out.last().is_some_and(|last| last.at == t) {
                out.pop();
            }
            let current = out.last().map(|tr| &tr.to).unwrap_or(&state);
            if *current != ltt {
                out.push(Transition { at: t, to: ltt });
            }
        }
        Zone { window, initial: state, transitions: out, limited_2038: self.limited_2038 }
    }
}

impl Zone {
    /// The local time type in effect at `t`, which must lie in the window.
    pub fn at(&self, t: i64) -> &LocalTimeType {
        match self.transitions.partition_point(|tr| tr.at <= t) {
            0 => &self.initial,
            i => &self.transitions[i - 1].to,
        }
    }

    pub fn content_hash(&self) -> ContentHash {
        let mut buf = Vec::with_capacity(32 + self.transitions.len() * 16);
        buf.extend_from_slice(b"zonedefense-zone-v1\0");
        buf.extend_from_slice(&self.window.start.to_le_bytes());
        buf.extend_from_slice(&self.window.end.to_le_bytes());
        self.initial.encode_into(&mut buf);
        for tr in &self.transitions {
            buf.extend_from_slice(&tr.at.to_le_bytes());
            tr.to.encode_into(&mut buf);
        }
        ContentHash::of(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::civil::parse_time;

    fn ltt(utoff: i32, is_dst: bool, abbr: &str) -> LocalTimeType {
        LocalTimeType { utoff, is_dst, abbr: abbr.into() }
    }

    fn t(s: &str) -> i64 {
        parse_time(s).unwrap()
    }

    #[test]
    fn long_abbreviations_encode_their_full_length() {
        let mut buf = Vec::new();
        ltt(0, false, &"A".repeat(256)).encode_into(&mut buf);
        assert_eq!(buf[5..9], 256u32.to_le_bytes());
        assert_eq!(buf.len(), 4 + 1 + 4 + 256);
    }

    #[test]
    fn fat_and_slim_expand_identically() {
        let est = ltt(-18000, false, "EST");
        let edt = ltt(-14400, true, "EDT");
        let footer = PosixTz::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let window = Window::years(2020, 2030);
        let slim = RawZone {
            initial: Some(est.clone()),
            transitions: vec![(t("2007-11-04T06:00:00Z"), est.clone())],
            footer: Some(footer.clone()),
            limited_2038: false,
        };
        let mut fat = slim.clone();
        fat.transitions.extend(footer.transitions(t("2007-11-05"), t("2037-12-31")));
        // A redundant transition must not change the result either.
        fat.transitions.push((t("2021-06-01"), edt.clone()));
        fat.transitions.sort_by_key(|(t, _)| *t);
        let a = slim.expand(window);
        let b = fat.expand(window);
        assert_eq!(a, b);
        assert_eq!(a.content_hash(), b.content_hash());
        assert_eq!(a.initial, est);
        assert_eq!(a.transitions.len(), 20);
        assert_eq!(a.at(t("2024-07-01")), &edt);
        assert_eq!(a.at(t("2024-03-10T06:59:59Z")), &est);
        assert_eq!(a.at(t("2024-03-10T07:00:00Z")), &edt);
    }

    #[test]
    fn footer_only_zone() {
        let raw = RawZone {
            initial: None,
            transitions: vec![],
            footer: Some(PosixTz::parse("CET-1CEST,M3.5.0,M10.5.0/3").unwrap()),
            limited_2038: false,
        };
        let z = raw.expand(Window::years(2024, 2025));
        assert_eq!(z.initial.abbr, "CET");
        assert_eq!(z.transitions.len(), 2);
    }

    #[test]
    fn y2038_limit_shows_after_last_transition() {
        let est = ltt(-18000, false, "EST");
        let edt = ltt(-14400, true, "EDT");
        let raw = RawZone {
            initial: Some(est.clone()),
            transitions: vec![(t("2037-03-08T07:00:00Z"), edt.clone()), (t("2037-11-01T06:00:00Z"), est.clone())],
            footer: None,
            limited_2038: true,
        };
        let z = raw.expand(Window::years(2036, 2040));
        assert_eq!(z.at(t("2039-07-01")), &est);
        assert!(z.limited_2038);
    }
}
