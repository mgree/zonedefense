//! Compare tz database instances zone by zone and classify each difference by what it can break.

pub mod known;
pub mod render;

use std::fmt;

use serde::Serialize;
use tzdata_model::civil::{civil_from_days, days_from_civil, days_in_month};
use tzdata_model::{LocalTimeType, Timestamp, TzdbInstance, Window, Y2038, Zone};

/// How a difference between two copies of a zone matters, most severe first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DifferenceSeverity {
    /// The copies give different UTC offsets right now.
    Current,
    /// The copies will give different UTC offsets in the future: a rule change one of
    /// them lacks.
    Future,
    /// Future differences that start in 2038 because one copy is 32-bit data with no
    /// rule for later times.
    Limit2038,
    /// The zone exists in only one copy.
    Missing,
    /// The zone exists in only one copy, and the other has it under another name.
    Renamed,
    /// The copies disagreed in the recent past: one lacks a correction.
    Recent,
    /// The copies disagree about older times since 1970.
    Past,
    /// The copies disagree only about times before 1970.
    Historical,
    /// Same UTC offsets throughout; only abbreviations or DST flags differ.
    Metadata,
}

impl DifferenceSeverity {
    pub const ALL: [DifferenceSeverity; 9] = [
        DifferenceSeverity::Current,
        DifferenceSeverity::Future,
        DifferenceSeverity::Limit2038,
        DifferenceSeverity::Missing,
        DifferenceSeverity::Renamed,
        DifferenceSeverity::Recent,
        DifferenceSeverity::Past,
        DifferenceSeverity::Historical,
        DifferenceSeverity::Metadata,
    ];
}

/// `current`, `limit-2038` and so on, in text and JSON alike. Honors width and alignment
/// (`{:<11}`).
impl fmt::Display for DifferenceSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            DifferenceSeverity::Current => "current",
            DifferenceSeverity::Future => "future",
            DifferenceSeverity::Limit2038 => "limit-2038",
            DifferenceSeverity::Missing => "missing",
            DifferenceSeverity::Renamed => "renamed",
            DifferenceSeverity::Recent => "recent",
            DifferenceSeverity::Past => "past",
            DifferenceSeverity::Historical => "historical",
            DifferenceSeverity::Metadata => "metadata",
        })
    }
}

impl Serialize for DifferenceSeverity {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The current time; differences are classified relative to it.
    pub now: Timestamp,
    /// Past differences ending after this count as [`DifferenceSeverity::Recent`].
    pub recent_since: Timestamp,
}

impl Options {
    /// Differences in the `recent_years` before `now` count as recent.
    pub fn new(now: Timestamp, recent_years: i64) -> Options {
        Options { now, recent_since: years_before(now, recent_years) }
    }
}

/// The same UTC date and time `years` years before `t`; February 29 becomes February 28
/// in a common year.
fn years_before(t: Timestamp, years: i64) -> Timestamp {
    let midnight = Timestamp::from_days(t.days());
    let (y, m, d) = civil_from_days(t.days());
    let y = y - years;
    let d = d.min(days_in_month(y, m).expect("civil_from_days gives a month from 1 to 12"));
    Timestamp::from_days(days_from_civil(y, m, d)) + (t - midnight)
}

/// An interval `[start, end)` over which two copies of a zone disagree.
#[derive(Clone, Debug, Serialize)]
pub struct Divergence {
    pub start: Timestamp,
    pub end: Timestamp,
    pub left: LocalTimeType,
    pub right: LocalTimeType,
    pub severity: DifferenceSeverity,
}

impl Divergence {
    pub fn offset_differs(&self) -> bool {
        self.left.utoff != self.right.utoff
    }

    /// `2027-03-14T05:00:00Z to 2027-11-07T04:00:00Z: UTC-02:00 -02 (DST) vs UTC-03:00 -03`;
    /// an interval running to `window`'s end says so.
    pub fn display(&self, window: Window) -> DivergenceDisplay<'_> {
        DivergenceDisplay { divergence: self, window }
    }
}

/// See [`Divergence::display`].
pub struct DivergenceDisplay<'a> {
    divergence: &'a Divergence,
    window: Window,
}

impl fmt::Display for DivergenceDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.divergence;
        write!(f, "{} to ", d.start)?;
        if d.end >= self.window.end {
            write!(f, "end of window ({})", self.window.end)?;
        } else {
            write!(f, "{}", d.end)?;
        }
        write!(f, ": {} vs {}", d.left, d.right)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Side {
    Left,
    Right,
}

#[derive(Clone, Debug, Serialize)]
pub struct ZoneDiff {
    pub name: String,
    pub severity: DifferenceSeverity,
    /// For a zone present in one copy only, which one.
    pub only_in: Option<Side>,
    /// For a renamed zone, the name the other copy uses.
    pub counterpart: Option<String>,
    pub note: Option<String>,
    pub divergences: Vec<Divergence>,
}

/// Intervals where two zones disagree, classified.
pub fn divergences(a: &Zone, b: &Zone, opts: &Options) -> Vec<Divergence> {
    let w = a.window().intersect(b.window());
    let mut times: Vec<Timestamp> =
        a.transitions().iter().chain(b.transitions()).map(|t| t.at).filter(|&t| t > w.start && t < w.end).collect();
    times.sort_unstable();
    times.dedup();
    let mut bounds = Vec::with_capacity(times.len() + 2);
    bounds.push(w.start);
    bounds.extend(times);
    bounds.push(w.end);

    let limited = a.limited_2038() || b.limited_2038();
    let mut out: Vec<Divergence> = Vec::new();
    for iv in bounds.windows(2) {
        let (s, e) = (iv[0], iv[1]);
        let (la, lb) = (a.at(s), b.at(s));
        if la == lb {
            continue;
        }
        if let Some(last) = out.last_mut()
            && last.end == s
            && last.left == *la
            && last.right == *lb
        {
            last.end = e;
            continue;
        }
        out.push(Divergence {
            start: s,
            end: e,
            left: la.clone(),
            right: lb.clone(),
            severity: DifferenceSeverity::Metadata,
        });
    }
    for d in &mut out {
        d.severity = if !d.offset_differs() {
            DifferenceSeverity::Metadata
        } else if d.start <= opts.now && opts.now < d.end {
            DifferenceSeverity::Current
        } else if d.start > opts.now {
            if limited && d.start >= Y2038 - 86_400 {
                DifferenceSeverity::Limit2038
            } else {
                DifferenceSeverity::Future
            }
        } else if d.end > opts.recent_since {
            DifferenceSeverity::Recent
        } else if d.end > Timestamp::UNIX_EPOCH {
            DifferenceSeverity::Past
        } else {
            DifferenceSeverity::Historical
        };
    }
    out
}

pub fn compare_zones(name: &str, a: &Zone, b: &Zone, opts: &Options) -> Option<ZoneDiff> {
    let divs = divergences(a, b, opts);
    let severity = divs.iter().map(|d| d.severity).min()?;
    Some(ZoneDiff { name: name.to_string(), severity, only_in: None, counterpart: None, note: None, divergences: divs })
}

#[derive(Clone, Debug, Serialize)]
pub struct TzdbDiff {
    pub window: Window,
    pub now: Timestamp,
    /// Zones present in both copies.
    pub compared: usize,
    /// Zones present in both copies with identical content.
    pub identical: usize,
    /// Every zone that differs, most severe first.
    pub diffs: Vec<ZoneDiff>,
}

impl TzdbDiff {
    pub fn count(&self, severity: DifferenceSeverity) -> usize {
        self.diffs.iter().filter(|d| d.severity == severity).count()
    }

    pub fn worst(&self) -> Option<DifferenceSeverity> {
        self.diffs.iter().map(|d| d.severity).min()
    }
}

/// Compare every zone of two instances. With `only`, restrict to those zone names.
pub fn compare_tzdbs(a: &TzdbInstance, b: &TzdbInstance, opts: &Options, only: Option<&[String]>) -> TzdbDiff {
    let wanted = |n: &str| only.is_none_or(|o| o.iter().any(|w| w == n));
    let mut diffs = Vec::new();
    let (mut compared, mut identical) = (0, 0);
    for (name, za) in a.zones().iter().filter(|(n, _)| wanted(n)) {
        match b.zones().get(name) {
            Some(zb) => {
                compared += 1;
                match compare_zones(name, za, zb, opts) {
                    Some(d) => diffs.push(d),
                    None => identical += 1,
                }
            }
            None => diffs.push(presence(name, za, Side::Left, b, opts)),
        }
    }
    for (name, zb) in b.zones().iter().filter(|(n, _)| wanted(n)) {
        if !a.zones().contains_key(name) {
            diffs.push(presence(name, zb, Side::Right, a, opts));
        }
    }
    if let Some(only) = only {
        for name in only {
            if !a.zones().contains_key(name) && !b.zones().contains_key(name) {
                diffs.push(ZoneDiff {
                    name: name.clone(),
                    severity: DifferenceSeverity::Missing,
                    only_in: None,
                    counterpart: None,
                    note: Some("in neither copy".into()),
                    divergences: Vec::new(),
                });
            }
        }
    }
    diffs.sort_by(|x, y| (x.severity, &x.name).cmp(&(y.severity, &y.name)));
    TzdbDiff { window: a.window().intersect(b.window()), now: opts.now, compared, identical, diffs }
}

/// A zone present only on `side`; `other` is the instance that lacks it.
fn presence(name: &str, zone: &Zone, side: Side, other: &TzdbInstance, opts: &Options) -> ZoneDiff {
    let mut diff = ZoneDiff {
        name: name.to_string(),
        severity: DifferenceSeverity::Missing,
        only_in: Some(side),
        counterpart: None,
        note: None,
        divergences: Vec::new(),
    };
    if let Some(alias) = known::aliases(name).into_iter().find(|n| other.zones().contains_key(*n)) {
        diff.severity = DifferenceSeverity::Renamed;
        diff.counterpart = Some(alias.to_string());
        let oz = &other.zones()[alias];
        let (l, r) = if side == Side::Left { (zone, oz) } else { (oz, zone) };
        diff.divergences = divergences(l, r, opts);
        // A rename whose contents also disagree in an actionable way ranks by that.
        if let Some(c) = diff.divergences.iter().map(|d| d.severity).filter(|c| *c < DifferenceSeverity::Renamed).min()
        {
            diff.severity = c;
        }
    } else if let Some((release, from)) = known::added(name) {
        diff.note = Some(format!("added in tzdata {release}, split from {from}"));
    }
    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use tzdata_model::civil::parse_time;
    use tzdata_model::{PosixTz, RawZone};

    fn t(s: &str) -> Timestamp {
        parse_time(s).unwrap()
    }

    fn zone(transitions: &[(&str, &str)], footer: &str, limited: bool) -> Zone {
        raw_zone(transitions, footer, limited).expand(Window::years(1960, 2050))
    }

    fn raw_zone(transitions: &[(&str, &str)], footer: &str, limited: bool) -> RawZone {
        let footer = PosixTz::parse(footer).unwrap();
        let mut ts = Vec::new();
        for &(at, tz) in transitions {
            ts.push((t(at), PosixTz::parse(tz).unwrap().std().clone()));
        }
        RawZone { initial: footer.std().clone(), transitions: ts, footer: Some(footer), limited_2038: limited }
    }

    fn opts() -> Options {
        Options::new(t("2026-12-21"), 5)
    }

    #[test]
    fn identical_zones() {
        let a = zone(&[], "EST5EDT,M3.2.0,M11.1.0", false);
        assert!(compare_zones("X", &a, &a.clone(), &opts()).is_none());
    }

    #[test]
    fn future_rule_change() {
        // The right copy knows the zone abolishes DST from 2027.
        let a = zone(&[], "<-03>3<-02>,M3.2.0,M11.1.0", false);
        let mut raw_b = RawZone {
            initial: PosixTz::parse("<-03>3").unwrap().std().clone(),
            transitions: PosixTz::parse("<-03>3<-02>,M3.2.0,M11.1.0")
                .unwrap()
                .transitions(t("1959-01-01"), t("2027-01-01")),
            footer: Some(PosixTz::parse("<-03>3").unwrap()),
            limited_2038: false,
        };
        raw_b.transitions.sort_by_key(|(t, _)| *t);
        let b = raw_b.expand(Window::years(1960, 2050));
        let d = compare_zones("X", &a, &b, &opts()).unwrap();
        assert_eq!(d.severity, DifferenceSeverity::Future);
        assert_eq!(d.divergences[0].start.to_string(), "2027-03-14T05:00:00Z");
        // Both ends are full UTC timestamps; the last interval runs to the window's end.
        assert_eq!(
            d.divergences[0].display(a.window()).to_string(),
            "2027-03-14T05:00:00Z to 2027-11-07T04:00:00Z: UTC-02:00 -02 (DST) vs UTC-03:00 -03"
        );
    }

    #[test]
    fn current_and_recent() {
        let a = zone(&[("2022-10-01", "<+03>-3")], "<+03>-3", false);
        let b = zone(&[("2022-10-01", "<+02>-2")], "<+02>-2", false);
        let d = compare_zones("X", &a, &b, &opts()).unwrap();
        assert_eq!(d.severity, DifferenceSeverity::Current);
        assert_eq!(
            d.divergences[0].display(a.window()).to_string(),
            "1960-01-01T00:00:00Z to end of window (2050-01-01T00:00:00Z): UTC+03:00 +03 vs UTC+02:00 +02"
        );

        let a = zone(&[("2022-10-01", "<+03>-3"), ("2023-10-01", "<+02>-2")], "<+02>-2", false);
        let b = zone(&[("2023-10-01", "<+02>-2")], "<+02>-2", false);
        assert_eq!(compare_zones("X", &a, &b, &opts()).unwrap().severity, DifferenceSeverity::Recent);

        let a = zone(&[("1965-10-01", "<+03>-3"), ("1966-10-01", "<+02>-2")], "<+02>-2", false);
        let b = zone(&[("1966-10-01", "<+02>-2")], "<+02>-2", false);
        assert_eq!(compare_zones("X", &a, &b, &opts()).unwrap().severity, DifferenceSeverity::Historical);
    }

    #[test]
    fn metadata_only() {
        let a = zone(&[], "<+03>-3", false);
        let b = zone(&[], "MSK-3", false);
        assert_eq!(compare_zones("X", &a, &b, &opts()).unwrap().severity, DifferenceSeverity::Metadata);
    }

    #[test]
    fn limit_2038() {
        let full = zone(&[], "EST5EDT,M3.2.0,M11.1.0", false);
        let footer = PosixTz::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let ts = footer.transitions(t("1959-01-01"), crate::Y2038);
        let limited = RawZone { initial: footer.std().clone(), transitions: ts, footer: None, limited_2038: true }
            .expand(Window::years(1960, 2050));
        let d = compare_zones("X", &limited, &full, &opts()).unwrap();
        assert_eq!(d.severity, DifferenceSeverity::Limit2038);
        assert_eq!(d.divergences[0].start.to_string(), "2038-03-14T07:00:00Z");
    }

    #[test]
    fn renames_and_missing() {
        let z = raw_zone(&[], "EET-2EEST,M3.5.0/3,M10.5.0/4", false);
        let mut a = TzdbInstance::new(Window::years(1960, 2050));
        let mut b = a.clone();
        a.insert("Europe/Kiev", &z);
        b.insert("Europe/Kyiv", &z);
        b.insert("America/Ciudad_Juarez", &z);
        let d = compare_tzdbs(&a, &b, &opts(), None);
        let severities: Vec<_> = d.diffs.iter().map(|d| (d.name.as_str(), d.severity)).collect();
        assert_eq!(
            severities,
            vec![
                ("America/Ciudad_Juarez", DifferenceSeverity::Missing),
                ("Europe/Kiev", DifferenceSeverity::Renamed),
                ("Europe/Kyiv", DifferenceSeverity::Renamed)
            ]
        );
        assert_eq!(d.diffs[1].counterpart.as_deref(), Some("Europe/Kyiv"));
        assert!(d.diffs[0].note.as_deref().unwrap().contains("2022g"));
    }

    #[test]
    fn years_before_keeps_date_and_time() {
        assert_eq!(years_before(t("2026-12-21T13:45:00Z"), 5), t("2021-12-21T13:45:00Z"));
        assert_eq!(years_before(t("2024-02-29T06:00:00Z"), 1), t("2023-02-28T06:00:00Z"));
        assert_eq!(years_before(t("2024-02-29"), 4), t("2020-02-29"));
        assert_eq!(years_before(t("1970-01-01"), 1), t("1969-01-01"));
    }
}
