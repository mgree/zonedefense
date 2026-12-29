use serde::Serialize;

use std::fmt;

use crate::civil::{Timestamp, UtcOffset, year_start};
use crate::hash::{Canonical, ContentHash, Encoder};
use crate::posix::PosixTz;

/// The last instant representable in 32-bit TZif data.
pub const Y2038: Timestamp = Timestamp::from_unix_secs(i32::MAX as i64);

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

impl Canonical for LocalTimeType {
    fn encode(&self, e: &mut Encoder) {
        e.i32(self.utoff);
        e.bool(self.is_dst);
        e.str(&self.abbr);
    }
}

/// The range of time over which zones are expanded and compared: `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Window {
    pub start: Timestamp,
    pub end: Timestamp,
}

impl Window {
    /// The first year of the default window.
    pub const DEFAULT_FROM_YEAR: i64 = 1970;
    /// The year the default window ends at, exclusive.
    pub const DEFAULT_TO_YEAR: i64 = 2100;

    /// January 1 of `from` up to January 1 of `to`, UTC.
    pub fn years(from: i64, to: i64) -> Window {
        Window { start: year_start(from), end: year_start(to) }
    }

    pub fn intersect(self, other: Window) -> Window {
        Window { start: self.start.max(other.start), end: self.end.min(other.end) }
    }
}

impl Canonical for Window {
    fn encode(&self, e: &mut Encoder) {
        e.timestamp(self.start);
        e.timestamp(self.end);
    }
}

impl Default for Window {
    fn default() -> Self {
        Window::years(Window::DEFAULT_FROM_YEAR, Window::DEFAULT_TO_YEAR)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Transition {
    pub at: Timestamp,
    pub to: LocalTimeType,
}

impl Canonical for Transition {
    fn encode(&self, e: &mut Encoder) {
        e.timestamp(self.at);
        self.to.encode(e);
    }
}

/// A zone as a source format describes it, before expansion.
#[derive(Clone, Debug)]
pub struct RawZone {
    /// The local time type in effect before the first transition.
    pub initial: LocalTimeType,
    /// Explicit transitions, in time order.
    pub transitions: Vec<(Timestamp, LocalTimeType)>,
    /// Rule for times after the last explicit transition.
    pub footer: Option<PosixTz>,
    /// The source can only describe times up to 2038-01-19 (32-bit TZif without a footer).
    pub limited_2038: bool,
}

/// A zone expanded over a window: the local time type at the window's start, then every
/// change of local time type inside the window. Normalized: no transition repeats the
/// type already in effect, and no two transitions share an instant. Only
/// [`RawZone::expand`] makes one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Zone {
    window: Window,
    initial: LocalTimeType,
    transitions: Vec<Transition>,
    limited_2038: bool,
}

impl RawZone {
    /// The zone's behavior over `window`: its explicit transitions, then the footer
    /// rule's after the last of them, reduced to the type in effect at the window's start
    /// and every real change inside it. Two sources that describe the same behavior, such
    /// as fat and slim TZif files, expand to equal zones.
    pub fn expand(&self, window: Window) -> Zone {
        let mut events: Vec<(Timestamp, LocalTimeType)> = self.transitions.clone();
        events.sort_by_key(|(t, _)| *t);
        let mut state = self.initial.clone();
        if let Some(footer) = &self.footer {
            let after = match events.last_mut() {
                // Readers follow the rule after the last explicit transition, and glibc
                // from that transition's own second. zic keeps the two consistent; where a
                // file doesn't, the rule wins.
                Some((t, ltt)) => {
                    *ltt = footer.at(*t);
                    *t
                }
                // Without explicit transitions the rule governs all time, as jiff and
                // Python's zoneinfo read it. (glibc ignores the rule and uses the
                // initial type throughout; zic never writes such a file.)
                None => {
                    state = footer.at(window.start);
                    window.start
                }
            };
            if after < window.end {
                events.extend(footer.transitions(after, window.end));
            }
        }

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
    pub fn window(&self) -> Window {
        self.window
    }

    /// The local time type at the window's start.
    pub fn initial(&self) -> &LocalTimeType {
        &self.initial
    }

    /// Every change of local time type inside the window, in time order.
    pub fn transitions(&self) -> &[Transition] {
        &self.transitions
    }

    /// Whether the source only describes times up to 2038 (32-bit TZif without a footer).
    pub fn limited_2038(&self) -> bool {
        self.limited_2038
    }

    /// The local time type in effect at `t`, which must lie in the window.
    pub fn at(&self, t: Timestamp) -> &LocalTimeType {
        match self.transitions.partition_point(|tr| tr.at <= t) {
            0 => &self.initial,
            i => &self.transitions[i - 1].to,
        }
    }

    /// A hash of the zone's behavior over its window: equal for any two zones that agree
    /// at every instant, whatever their source.
    pub fn content_hash(&self) -> ContentHash {
        ContentHash::of(self)
    }
}

impl Canonical for Zone {
    fn encode(&self, e: &mut Encoder) {
        // `limited_2038` is left out: it describes the source, and its effect on behavior
        // is already in the transitions.
        self.window.encode(e);
        self.initial.encode(e);
        e.seq(self.transitions.iter());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::civil::parse_time;

    fn ltt(utoff: i32, is_dst: bool, abbr: &str) -> LocalTimeType {
        LocalTimeType { utoff, is_dst, abbr: abbr.into() }
    }

    fn t(s: &str) -> Timestamp {
        parse_time(s).unwrap()
    }

    /// Every field that describes behavior changes the hash; `limited_2038`, which
    /// describes the source, doesn't. A field left out of the encoding would make
    /// different zones compare identical.
    #[test]
    fn content_hash_covers_every_field() {
        let base = Zone {
            window: Window::years(2020, 2030),
            initial: ltt(-18000, false, "EST"),
            transitions: vec![Transition { at: t("2024-03-10T07:00:00Z"), to: ltt(-14400, true, "EDT") }],
            limited_2038: false,
        };
        let h = base.content_hash();
        type Change = fn(&mut Zone);
        let variants: [(&str, Change); 9] = [
            ("window start", |z| z.window.start = z.window.start + 1),
            ("window end", |z| z.window.end = z.window.end - 1),
            ("utoff", |z| z.initial.utoff += 1),
            ("is_dst", |z| z.initial.is_dst = true),
            ("abbr", |z| z.initial.abbr.push('X')),
            ("transition time", |z| z.transitions[0].at = z.transitions[0].at + 1),
            ("transition type", |z| z.transitions[0].to.utoff += 1),
            ("transition dropped", |z| z.transitions.clear()),
            ("transition added", |z| {
                z.transitions.push(Transition { at: t("2024-11-03T06:00:00Z"), to: ltt(-18000, false, "EST") })
            }),
        ];
        for (what, change) in variants {
            let mut z = base.clone();
            change(&mut z);
            assert_ne!(z.content_hash(), h, "{what}");
        }
        let limited = Zone { limited_2038: true, ..base.clone() };
        assert_eq!(limited.content_hash(), h);
    }

    #[test]
    fn fat_and_slim_expand_identically() {
        let est = ltt(-18000, false, "EST");
        let edt = ltt(-14400, true, "EDT");
        let footer = PosixTz::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let window = Window::years(2020, 2030);
        let slim = RawZone {
            initial: est.clone(),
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
        // The rule governs all time, whatever the initial type says.
        let raw = RawZone {
            initial: ltt(0, false, "XXX"),
            transitions: vec![],
            footer: Some(PosixTz::parse("CET-1CEST,M3.5.0,M10.5.0/3").unwrap()),
            limited_2038: false,
        };
        let z = raw.expand(Window::years(2024, 2025));
        assert_eq!(z.initial.abbr, "CET");
        assert_eq!(z.transitions.len(), 2);
        // A window that opens in summer opens in daylight time.
        let z = raw.expand(Window { start: t("2024-07-01"), end: t("2025-07-01") });
        assert_eq!(z.initial.abbr, "CEST");
        let abbrs: Vec<_> = z.transitions.iter().map(|tr| (tr.at, tr.to.abbr.as_str())).collect();
        assert_eq!(abbrs, [(t("2024-10-27T01:00:00Z"), "CET"), (t("2025-03-30T01:00:00Z"), "CEST")]);
    }

    #[test]
    fn y2038_limit_shows_after_last_transition() {
        let est = ltt(-18000, false, "EST");
        let edt = ltt(-14400, true, "EDT");
        let raw = RawZone {
            initial: est.clone(),
            transitions: vec![(t("2037-03-08T07:00:00Z"), edt.clone()), (t("2037-11-01T06:00:00Z"), est.clone())],
            footer: None,
            limited_2038: true,
        };
        let z = raw.expand(Window::years(2036, 2040));
        assert_eq!(z.at(t("2039-07-01")), &est);
        assert!(z.limited_2038);
    }

    fn explicit(initial: &LocalTimeType, transitions: &[(&str, &LocalTimeType)]) -> RawZone {
        RawZone {
            initial: initial.clone(),
            transitions: transitions.iter().map(|(at, l)| (t(at), (*l).clone())).collect(),
            footer: None,
            limited_2038: false,
        }
    }

    /// A transition at the window's start is the initial state; one at its end is outside.
    #[test]
    fn window_edges() {
        let (a, b, c) = (ltt(0, false, "AAA"), ltt(3600, false, "BBB"), ltt(7200, false, "CCC"));
        let w = Window::years(2020, 2021);
        let z = explicit(&a, &[("2020-01-01", &b), ("2020-12-31T23:59:59Z", &c), ("2021-01-01", &a)]).expand(w);
        assert_eq!(z.initial, b);
        assert_eq!(z.transitions, [Transition { at: t("2020-12-31T23:59:59Z"), to: c.clone() }]);
        let z = explicit(&a, &[("2019-12-31T23:59:59Z", &b)]).expand(w);
        assert_eq!((z.initial, z.transitions.len()), (b, 0));
    }

    #[test]
    fn no_transitions() {
        let a = ltt(3600, false, "AAA");
        let z = explicit(&a, &[]).expand(Window::years(2020, 2021));
        assert_eq!((&z.initial, z.transitions.len()), (&a, 0));
    }

    /// Of several transitions at one instant, the last wins; if it restores the type
    /// already in effect, there is no transition at all.
    #[test]
    fn transitions_at_one_instant() {
        let (a, b, c) = (ltt(0, false, "AAA"), ltt(3600, false, "BBB"), ltt(7200, false, "CCC"));
        let w = Window::years(2020, 2021);
        let z = explicit(&a, &[("2020-06-01", &b), ("2020-06-01", &c)]).expand(w);
        assert_eq!(z.transitions, [Transition { at: t("2020-06-01"), to: c.clone() }]);
        let z = explicit(&a, &[("2020-06-01", &b), ("2020-06-01", &a)]).expand(w);
        assert_eq!(z.transitions, []);
        let z = explicit(&a, &[("2020-03-01", &b), ("2020-06-01", &c), ("2020-06-01", &b)]).expand(w);
        assert_eq!(z.transitions, [Transition { at: t("2020-03-01"), to: b.clone() }]);
    }

    /// Normalization drops only exact repeats: a change of abbreviation or DST flag alone
    /// is still a transition.
    #[test]
    fn metadata_changes_are_transitions() {
        let a = ltt(0, false, "AAA");
        let renamed = ltt(0, false, "BBB");
        let dst = ltt(0, true, "AAA");
        let z = explicit(&a, &[("2020-03-01", &a), ("2020-06-01", &renamed), ("2020-09-01", &dst)])
            .expand(Window::years(2020, 2021));
        assert_eq!(z.transitions.iter().map(|tr| tr.to.clone()).collect::<Vec<_>>(), [renamed, dst]);
    }

    /// A file whose last transition disagrees with its footer: here a switch to EST in
    /// June, when the rule says EDT. zic never writes this. Given the same file built by
    /// hand, glibc 2.43 and Python's zoneinfo both follow the rule after the transition
    /// and report EDT in July 2020. At the transition's own second they differ: glibc
    /// already follows the rule (EDT), zoneinfo still uses the transition's type (EST).
    /// We follow glibc.
    #[test]
    fn footer_wins_over_inconsistent_last_transition() {
        let (est, edt) = (ltt(-18000, false, "EST"), ltt(-14400, true, "EDT"));
        let raw = RawZone {
            footer: Some(PosixTz::parse("EST5EDT,M3.2.0,M11.1.0").unwrap()),
            ..explicit(&est, &[("2020-06-01", &est)])
        };
        let z = raw.expand(Window::years(2020, 2022));
        // Before the transition, the file's initial type applies.
        assert_eq!(z.at(t("2020-05-31T23:59:59Z")), &est);
        assert_eq!(z.at(t("2020-06-01")), &edt, "glibc's reading");
        assert_eq!(z.at(t("2020-07-01")), &edt);
        assert_eq!(z.at(t("2020-12-01")), &est);
        assert_eq!(z.at(t("2021-07-01")), &edt);
    }
}
