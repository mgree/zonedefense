//! Compare expanded time zone datasets and classify each difference by what it can break.

pub mod known;
pub mod render;

use serde::Serialize;
use tzdata_model::civil::format_utc;
use tzdata_model::{Dataset, LocalTimeType, Window, Y2038, Zone};

/// How a difference between two copies of a zone matters, most severe first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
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

impl Class {
    pub const ALL: [Class; 9] = [
        Class::Current,
        Class::Future,
        Class::Limit2038,
        Class::Missing,
        Class::Renamed,
        Class::Recent,
        Class::Past,
        Class::Historical,
        Class::Metadata,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Class::Current => "current",
            Class::Future => "future",
            Class::Limit2038 => "limit-2038",
            Class::Missing => "missing",
            Class::Renamed => "renamed",
            Class::Recent => "recent",
            Class::Past => "past",
            Class::Historical => "historical",
            Class::Metadata => "metadata",
        }
    }

    /// Differences that can still produce wrong local times, or failed lookups.
    pub fn is_actionable(self) -> bool {
        self <= Class::Renamed
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// The current time; differences are classified relative to it.
    pub now: i64,
    /// How far back a past difference counts as [`Class::Recent`].
    pub recent_secs: i64,
}

impl Options {
    pub fn new(now: i64) -> Options {
        Options { now, recent_secs: 5 * 365 * 86_400 }
    }
}

/// An interval `[start, end)` over which two copies of a zone disagree.
#[derive(Clone, Debug, Serialize)]
pub struct Divergence {
    pub start: i64,
    pub end: i64,
    pub start_utc: String,
    pub end_utc: String,
    pub left: LocalTimeType,
    pub right: LocalTimeType,
    pub class: Class,
}

impl Divergence {
    pub fn offset_differs(&self) -> bool {
        self.left.utoff != self.right.utoff
    }

    pub fn describe(&self, window: Window) -> String {
        let end = if self.end >= window.end {
            format!("end of window ({})", format_utc(window.end))
        } else {
            format_utc(self.end)
        };
        format!("{} to {}: {} vs {}", format_utc(self.start), end, self.left.describe(), self.right.describe())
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
    pub class: Class,
    /// For a zone present in one copy only, which one.
    pub only_in: Option<Side>,
    /// For a renamed zone, the name the other copy uses.
    pub counterpart: Option<String>,
    pub note: Option<String>,
    pub divergences: Vec<Divergence>,
}

/// Intervals where two zones disagree, classified.
pub fn divergences(a: &Zone, b: &Zone, opts: &Options) -> Vec<Divergence> {
    let w = a.window.intersect(b.window);
    let mut times: Vec<i64> =
        a.transitions.iter().chain(&b.transitions).map(|t| t.at).filter(|&t| t > w.start && t < w.end).collect();
    times.sort_unstable();
    times.dedup();
    let mut bounds = Vec::with_capacity(times.len() + 2);
    bounds.push(w.start);
    bounds.extend(times);
    bounds.push(w.end);

    let limited = a.limited_2038 || b.limited_2038;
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
            start_utc: String::new(),
            end_utc: String::new(),
            left: la.clone(),
            right: lb.clone(),
            class: Class::Metadata,
        });
    }
    for d in &mut out {
        d.start_utc = format_utc(d.start);
        d.end_utc = format_utc(d.end);
        d.class = if !d.offset_differs() {
            Class::Metadata
        } else if d.start <= opts.now && opts.now < d.end {
            Class::Current
        } else if d.start > opts.now {
            if limited && d.start >= Y2038 - 86_400 { Class::Limit2038 } else { Class::Future }
        } else if d.end > opts.now - opts.recent_secs {
            Class::Recent
        } else if d.end > 0 {
            Class::Past
        } else {
            Class::Historical
        };
    }
    out
}

pub fn compare_zones(name: &str, a: &Zone, b: &Zone, opts: &Options) -> Option<ZoneDiff> {
    let divs = divergences(a, b, opts);
    let class = divs.iter().map(|d| d.class).min()?;
    Some(ZoneDiff { name: name.to_string(), class, only_in: None, counterpart: None, note: None, divergences: divs })
}

#[derive(Clone, Debug, Serialize)]
pub struct DatasetDiff {
    pub window: Window,
    pub now: i64,
    /// Zones present in both copies.
    pub compared: usize,
    /// Zones present in both copies with identical content.
    pub identical: usize,
    /// Every zone that differs, most severe first.
    pub diffs: Vec<ZoneDiff>,
}

impl DatasetDiff {
    pub fn count(&self, class: Class) -> usize {
        self.diffs.iter().filter(|d| d.class == class).count()
    }

    pub fn worst(&self) -> Option<Class> {
        self.diffs.iter().map(|d| d.class).min()
    }
}

/// Compare every zone of two datasets. With `only`, restrict to those zone names.
pub fn compare_datasets(a: &Dataset, b: &Dataset, opts: &Options, only: Option<&[String]>) -> DatasetDiff {
    let wanted = |n: &str| only.is_none_or(|o| o.iter().any(|w| w == n));
    let mut diffs = Vec::new();
    let (mut compared, mut identical) = (0, 0);
    for (name, za) in a.zones.iter().filter(|(n, _)| wanted(n)) {
        match b.zones.get(name) {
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
    for (name, zb) in b.zones.iter().filter(|(n, _)| wanted(n)) {
        if !a.zones.contains_key(name) {
            diffs.push(presence(name, zb, Side::Right, a, opts));
        }
    }
    if let Some(only) = only {
        for name in only {
            if !a.zones.contains_key(name) && !b.zones.contains_key(name) {
                diffs.push(ZoneDiff {
                    name: name.clone(),
                    class: Class::Missing,
                    only_in: None,
                    counterpart: None,
                    note: Some("in neither copy".into()),
                    divergences: Vec::new(),
                });
            }
        }
    }
    diffs.sort_by(|x, y| (x.class, &x.name).cmp(&(y.class, &y.name)));
    DatasetDiff { window: a.window.intersect(b.window), now: opts.now, compared, identical, diffs }
}

/// A zone present only on `side`; `other` is the dataset that lacks it.
fn presence(name: &str, zone: &Zone, side: Side, other: &Dataset, opts: &Options) -> ZoneDiff {
    let mut diff = ZoneDiff {
        name: name.to_string(),
        class: Class::Missing,
        only_in: Some(side),
        counterpart: None,
        note: None,
        divergences: Vec::new(),
    };
    if let Some(alias) = known::aliases(name).into_iter().find(|n| other.zones.contains_key(*n)) {
        diff.class = Class::Renamed;
        diff.counterpart = Some(alias.to_string());
        let oz = &other.zones[alias];
        let (l, r) = if side == Side::Left { (zone, oz) } else { (oz, zone) };
        diff.divergences = divergences(l, r, opts);
        // A rename whose contents also disagree in an actionable way ranks by that.
        if let Some(c) = diff.divergences.iter().map(|d| d.class).filter(|c| *c < Class::Renamed).min() {
            diff.class = c;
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

    fn t(s: &str) -> i64 {
        parse_time(s).unwrap()
    }

    fn zone(transitions: &[(&str, &str)], footer: &str, limited: bool) -> Zone {
        let footer = PosixTz::parse(footer).unwrap();
        let mut ts = Vec::new();
        for &(at, tz) in transitions {
            ts.push((t(at), PosixTz::parse(tz).unwrap().std));
        }
        RawZone { initial: Some(footer.std.clone()), transitions: ts, footer: Some(footer), limited_2038: limited }
            .expand(Window::years(1960, 2050))
    }

    fn opts() -> Options {
        Options::new(t("2026-12-21"))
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
            initial: Some(PosixTz::parse("<-03>3").unwrap().std),
            transitions: PosixTz::parse("<-03>3<-02>,M3.2.0,M11.1.0")
                .unwrap()
                .transitions(t("1959-01-01"), t("2027-01-01")),
            footer: Some(PosixTz::parse("<-03>3").unwrap()),
            limited_2038: false,
        };
        raw_b.transitions.sort_by_key(|(t, _)| *t);
        let b = raw_b.expand(Window::years(1960, 2050));
        let d = compare_zones("X", &a, &b, &opts()).unwrap();
        assert_eq!(d.class, Class::Future);
        assert_eq!(d.divergences[0].start_utc, "2027-03-14T05:00:00Z");
        // Both ends are full UTC timestamps; the last interval runs to the window's end.
        assert_eq!(
            d.divergences[0].describe(a.window),
            "2027-03-14T05:00:00Z to 2027-11-07T04:00:00Z: UTC-02:00 -02 (DST) vs UTC-03:00 -03"
        );
    }

    #[test]
    fn current_and_recent() {
        let a = zone(&[("2022-10-01", "<+03>-3")], "<+03>-3", false);
        let b = zone(&[("2022-10-01", "<+02>-2")], "<+02>-2", false);
        let d = compare_zones("X", &a, &b, &opts()).unwrap();
        assert_eq!(d.class, Class::Current);
        assert_eq!(
            d.divergences[0].describe(a.window),
            "1960-01-01T00:00:00Z to end of window (2050-01-01T00:00:00Z): UTC+03:00 +03 vs UTC+02:00 +02"
        );

        let a = zone(&[("2022-10-01", "<+03>-3"), ("2023-10-01", "<+02>-2")], "<+02>-2", false);
        let b = zone(&[("2023-10-01", "<+02>-2")], "<+02>-2", false);
        assert_eq!(compare_zones("X", &a, &b, &opts()).unwrap().class, Class::Recent);

        let a = zone(&[("1965-10-01", "<+03>-3"), ("1966-10-01", "<+02>-2")], "<+02>-2", false);
        let b = zone(&[("1966-10-01", "<+02>-2")], "<+02>-2", false);
        assert_eq!(compare_zones("X", &a, &b, &opts()).unwrap().class, Class::Historical);
    }

    #[test]
    fn metadata_only() {
        let a = zone(&[], "<+03>-3", false);
        let b = zone(&[], "MSK-3", false);
        assert_eq!(compare_zones("X", &a, &b, &opts()).unwrap().class, Class::Metadata);
    }

    #[test]
    fn limit_2038() {
        let full = zone(&[], "EST5EDT,M3.2.0,M11.1.0", false);
        let footer = PosixTz::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let ts = footer.transitions(t("1959-01-01"), crate::Y2038);
        let limited = RawZone { initial: Some(footer.std.clone()), transitions: ts, footer: None, limited_2038: true }
            .expand(Window::years(1960, 2050));
        let d = compare_zones("X", &limited, &full, &opts()).unwrap();
        assert_eq!(d.class, Class::Limit2038);
        assert_eq!(d.divergences[0].start_utc, "2038-03-14T07:00:00Z");
    }

    #[test]
    fn renames_and_missing() {
        let z = zone(&[], "EET-2EEST,M3.5.0/3,M10.5.0/4", false);
        let mut a = Dataset::new(z.window);
        let mut b = Dataset::new(z.window);
        a.zones.insert("Europe/Kiev".into(), z.clone());
        b.zones.insert("Europe/Kyiv".into(), z.clone());
        b.zones.insert("America/Ciudad_Juarez".into(), z.clone());
        let d = compare_datasets(&a, &b, &opts(), None);
        let classes: Vec<_> = d.diffs.iter().map(|d| (d.name.as_str(), d.class)).collect();
        assert_eq!(
            classes,
            vec![
                ("America/Ciudad_Juarez", Class::Missing),
                ("Europe/Kiev", Class::Renamed),
                ("Europe/Kyiv", Class::Renamed)
            ]
        );
        assert_eq!(d.diffs[1].counterpart.as_deref(), Some("Europe/Kyiv"));
        assert!(d.diffs[0].note.as_deref().unwrap().contains("2022g"));
    }
}
