//! Compare tz database instances zone by zone and classify each difference by what it can break.

pub mod known;
mod links;
pub mod render;

use std::collections::BTreeSet;
use std::fmt;

use serde::Serialize;
use tzdata_model::civil::{civil_from_days, days_from_civil, days_in_month, year_start};
use tzdata_model::{LocalTimeType, Timestamp, TzdbInstance, Window, Zone};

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
    /// The zone exists in only one copy under this name, and the other has it under a
    /// name the tz database links to it.
    Alias,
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
        DifferenceSeverity::Alias,
        DifferenceSeverity::Recent,
        DifferenceSeverity::Past,
        DifferenceSeverity::Historical,
        DifferenceSeverity::Metadata,
    ];
}

impl DifferenceSeverity {
    /// `current`, `limit-2038` and so on.
    fn name(self) -> &'static str {
        match self {
            DifferenceSeverity::Current => "current",
            DifferenceSeverity::Future => "future",
            DifferenceSeverity::Limit2038 => "limit-2038",
            DifferenceSeverity::Missing => "missing",
            DifferenceSeverity::Alias => "alias",
            DifferenceSeverity::Recent => "recent",
            DifferenceSeverity::Past => "past",
            DifferenceSeverity::Historical => "historical",
            DifferenceSeverity::Metadata => "metadata",
        }
    }

    /// What a difference of this severity means, in a sentence, in a comparison with
    /// `opts`: the times it names are those `opts` classifies against.
    pub fn description(self, opts: &Options) -> Description {
        Description { severity: self, opts: *opts }
    }
}

/// See [`DifferenceSeverity::description`].
pub struct Description {
    severity: DifferenceSeverity,
    opts: Options,
}

impl fmt::Display for Description {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Description { severity, opts: Options { now, recent_since } } = *self;
        let (recent_since, historical_before) = (recent_since.date(), HISTORICAL_BEFORE.date());
        match severity {
            DifferenceSeverity::Current => write!(f, "The copies give different UTC offsets at {now}."),
            DifferenceSeverity::Future => {
                write!(f, "The copies will give different UTC offsets after {now}: a rule change one of them lacks.")
            }
            DifferenceSeverity::Limit2038 => write!(
                f,
                "The copies will give different UTC offsets from {LIMITED_DATA_END_YEAR} on, because one copy is 32-bit data with no rule for later times."
            ),
            DifferenceSeverity::Missing => write!(f, "The zone exists in only one copy."),
            DifferenceSeverity::Alias => write!(
                f,
                "The zone exists in only one copy under this name, and the other has it under a name the tz database links to it."
            ),
            DifferenceSeverity::Recent => write!(
                f,
                "The copies disagreed over a time that ended between {recent_since} and {now}: one lacks a recent correction."
            ),
            DifferenceSeverity::Past => {
                write!(f, "The copies disagreed over a time that ended between {historical_before} and {recent_since}.")
            }
            DifferenceSeverity::Historical => {
                write!(f, "The copies disagree only about times before {historical_before}.")
            }
            DifferenceSeverity::Metadata => {
                write!(f, "The copies give the same UTC offsets throughout; only abbreviations or DST flags differ.")
            }
        }
    }
}

/// `current`, `limit-2038` and so on, in text and JSON alike. Honors width and alignment
/// (`{:<11}`).
impl fmt::Display for DifferenceSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.name())
    }
}

/// No severity has this name.
#[derive(Debug, thiserror::Error)]
#[error("unknown severity {0:?}")]
pub struct UnknownSeverity(pub String);

/// The names [`Display`](fmt::Display) gives.
impl std::str::FromStr for DifferenceSeverity {
    type Err = UnknownSeverity;
    fn from_str(s: &str) -> Result<Self, UnknownSeverity> {
        DifferenceSeverity::ALL.into_iter().find(|v| v.name() == s).ok_or_else(|| UnknownSeverity(s.into()))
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

/// Differences that ended before this are [`DifferenceSeverity::Historical`]: the tz
/// database's data before 1970 is less certain, and other copies vary there.
pub const HISTORICAL_BEFORE: Timestamp = Timestamp::UNIX_EPOCH;

/// The year from which a 32-bit-only copy can lack transitions; see
/// [`DifferenceSeverity::Limit2038`].
pub const LIMITED_DATA_END_YEAR: i64 = 2038;

impl Options {
    /// The years before now whose differences count as recent, unless told otherwise.
    pub const DEFAULT_RECENT_YEARS: u32 = 5;

    /// Differences in the `recent_years` before `now` count as recent.
    pub fn new(now: Timestamp, recent_years: u32) -> Options {
        Options { now, recent_since: years_before(now, recent_years) }
    }
}

/// The same UTC date and time `years` years before `t`; February 29 becomes February 28
/// in a common year.
fn years_before(t: Timestamp, years: u32) -> Timestamp {
    let midnight = Timestamp::from_days(t.days());
    let (y, m, d) = civil_from_days(t.days());
    let y = y - i64::from(years);
    let d = d.min(days_in_month(y, m).expect("civil_from_days gives a month from 1 to 12"));
    Timestamp::from_days(days_from_civil(y, m, d)) + (t - midnight)
}

/// An interval `[start, end)` over which two copies of a zone disagree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Divergence {
    pub start: Timestamp,
    pub end: Timestamp,
    pub reference: LocalTimeType,
    pub copy: LocalTimeType,
    pub severity: DifferenceSeverity,
}

impl Divergence {
    /// `2027-03-14T05:00:00Z to 2027-11-07T04:00:00Z: UTC-02:00 -02 (DST) vs UTC-03:00 -03`,
    /// the reference's offset first; an interval running to `window`'s end says so.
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
        let DivergenceDisplay { divergence: Divergence { start, end, reference, copy, .. }, window } = self;
        write!(f, "{start} to ")?;
        if *end >= window.end {
            let window_end = window.end;
            write!(f, "end of window ({window_end})")?;
        } else {
            write!(f, "{end}")?;
        }
        write!(f, ": {reference} vs {copy}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Side {
    /// The copy others are judged against.
    Reference,
    /// The copy being judged.
    Copy,
}

/// How one zone name differs between two copies.
#[derive(Clone, Debug, Serialize)]
pub struct ZoneDiff {
    pub name: String,
    /// The most severe of the divergences; [`DifferenceSeverity::Missing`] or
    /// [`DifferenceSeverity::Alias`] for a zone one copy lacks.
    pub severity: DifferenceSeverity,
    pub presence: Presence,
}

/// Which copies have a zone, and under what names.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Presence {
    /// Both copies have the zone under this name, and they disagree.
    Both { divergences: Vec<Divergence> },
    /// Only `side` has the zone under this name; the other has it as `counterpart`, a
    /// name the tz database links to it.
    Aliased { side: Side, counterpart: String, divergences: Vec<Divergence> },
    /// Only `side` has the zone, and the other has no known name for it.
    OnlyIn { side: Side, added: Option<Added> },
    /// Neither copy has the zone under this name, though one may have an alias.
    Neither { alias: Option<Alias> },
}

/// A zone the tz database added in `release`: an older copy lacks it, and gave its
/// locations the times of another zone, `split_from` where known.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Added {
    pub release: &'static str,
    pub split_from: Option<&'static str>,
}

/// Another name a copy has a zone under.
#[derive(Clone, Debug, Serialize)]
pub struct Alias {
    pub side: Side,
    pub name: String,
}

impl ZoneDiff {
    /// The intervals where the copies disagree; empty when only one copy has the zone.
    pub fn divergences(&self) -> &[Divergence] {
        match &self.presence {
            Presence::Both { divergences } | Presence::Aliased { divergences, .. } => divergences,
            Presence::OnlyIn { .. } | Presence::Neither { .. } => &[],
        }
    }

    /// The side that alone has the zone, the other having no name for it at all, if one
    /// does.
    pub fn alone_in(&self) -> Option<Side> {
        match self.presence {
            Presence::OnlyIn { side, .. } => Some(side),
            Presence::Both { .. } | Presence::Aliased { .. } | Presence::Neither { .. } => None,
        }
    }

    /// The side that alone has the zone under this name, if one does.
    pub fn only_in(&self) -> Option<Side> {
        match self.presence {
            Presence::Aliased { side, .. } | Presence::OnlyIn { side, .. } => Some(side),
            Presence::Both { .. } | Presence::Neither { .. } => None,
        }
    }

    /// For a zone named `name` that neither the reference nor the copy has, noting the
    /// first known alias the copy has, else the reference.
    pub fn neither(name: &str, reference: &TzdbInstance, copy: &TzdbInstance) -> ZoneDiff {
        let alias = known::aliases(name).into_iter().find_map(|n| {
            [(Side::Copy, copy), (Side::Reference, reference)]
                .into_iter()
                .find(|(_, t)| t.zones().contains_key(n))
                .map(|(side, _)| Alias { side, name: n.to_string() })
        });
        ZoneDiff {
            name: name.to_string(),
            severity: DifferenceSeverity::Missing,
            presence: Presence::Neither { alias },
        }
    }
}

/// The intervals where a copy's zone disagrees with the reference's, in time order, each
/// with its severity.
///
/// Each interval runs between consecutive transitions of either zone. As zones are
/// normalized, every transition changes one side's type, so two intervals that touch
/// never disagree the same way: there is nothing to merge.
///
/// Panics if the zones were expanded over different windows: the differences outside the
/// shared part would go unreported.
pub fn divergences(reference: &Zone, copy: &Zone, opts: &Options) -> Vec<Divergence> {
    assert_eq!(reference.window(), copy.window(), "comparing zones expanded over different windows");
    let w = reference.window();
    let mut times: Vec<Timestamp> = reference.transitions().iter().chain(copy.transitions()).map(|t| t.at).collect();
    times.sort_unstable();
    times.dedup();
    let mut bounds = Vec::with_capacity(times.len() + 2);
    bounds.push(w.start);
    bounds.extend(times);
    bounds.push(w.end);

    let limited = reference.limited_2038() || copy.limited_2038();
    bounds
        .windows(2)
        .filter_map(|iv| {
            let (start, end) = (iv[0], iv[1]);
            let (in_reference, in_copy) = (reference.at(start), copy.at(start));
            if in_reference == in_copy {
                return None;
            }
            let severity = if in_reference.utoff == in_copy.utoff {
                DifferenceSeverity::Metadata
            } else if start <= opts.now && opts.now < end {
                DifferenceSeverity::Current
            } else if start > opts.now {
                if limited && start >= limited_data_end() {
                    DifferenceSeverity::Limit2038
                } else {
                    DifferenceSeverity::Future
                }
            } else if end > opts.recent_since {
                DifferenceSeverity::Recent
            } else if end > HISTORICAL_BEFORE {
                DifferenceSeverity::Past
            } else {
                DifferenceSeverity::Historical
            };
            Some(Divergence { start, end, reference: in_reference.clone(), copy: in_copy.clone(), severity })
        })
        .collect()
}

/// The earliest a 32-bit-only copy can run out of data: 2038-01-01. Version 1 TZif comes
/// from zic before 2005, which generated recurring rules "from 1900 through 2037" (its
/// own comment), so a rule's transitions from January 1, 2038 are missing. Current zic's
/// 32-bit block runs to [`Y2038`](tzdata_model::Y2038). A difference that starts earlier is a real one.
fn limited_data_end() -> Timestamp {
    year_start(LIMITED_DATA_END_YEAR)
}

pub fn compare_zones(name: &str, reference: &Zone, copy: &Zone, opts: &Options) -> Option<ZoneDiff> {
    let divergences = divergences(reference, copy, opts);
    let severity = divergences.iter().map(|d| d.severity).min()?;
    Some(ZoneDiff { name: name.to_string(), severity, presence: Presence::Both { divergences } })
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
    /// Differences in the defaults (`localtime`, `posixrules`), by name. Many copies have
    /// no defaults, so [`count`](Self::count) and [`worst`](Self::worst) leave these out.
    pub defaults: Vec<ZoneDiff>,
}

impl TzdbDiff {
    pub fn count(&self, severity: DifferenceSeverity) -> usize {
        self.diffs.iter().filter(|d| d.severity == severity).count()
    }

    /// Zones only `side` has under their names.
    pub fn only_in(&self, side: Side) -> usize {
        self.diffs.iter().filter(|d| d.only_in() == Some(side)).count()
    }

    pub fn worst(&self) -> Option<DifferenceSeverity> {
        self.diffs.iter().map(|d| d.severity).min()
    }
}

/// Compare every zone of a copy with the reference's. With `only`, restrict to those zone
/// names.
///
/// Panics if the instances were expanded over different windows.
pub fn compare_tzdbs(
    reference: &TzdbInstance,
    copy: &TzdbInstance,
    opts: &Options,
    only: Option<&[String]>,
) -> TzdbDiff {
    assert_eq!(reference.window(), copy.window(), "comparing instances expanded over different windows");
    let only: Option<BTreeSet<&str>> = only.map(|o| o.iter().map(String::as_str).collect());
    let wanted = |n: &str| only.as_ref().is_none_or(|o| o.contains(n));
    let mut diffs = Vec::new();
    let (mut compared, mut identical) = (0, 0);
    for (name, zr) in reference.zones().iter().filter(|(n, _)| wanted(n)) {
        match copy.zones().get(name) {
            Some(zc) => {
                compared += 1;
                match compare_zones(name, zr, zc, opts) {
                    Some(d) => diffs.push(d),
                    None => identical += 1,
                }
            }
            None => diffs.push(presence(name, zr, Side::Reference, copy, opts)),
        }
    }
    for (name, zc) in copy.zones().iter().filter(|(n, _)| wanted(n)) {
        if !reference.zones().contains_key(name) {
            diffs.push(presence(name, zc, Side::Copy, reference, opts));
        }
    }
    for name in only.iter().flatten() {
        if !reference.zones().contains_key(*name) && !copy.zones().contains_key(*name) {
            diffs.push(ZoneDiff::neither(name, reference, copy));
        }
    }
    diffs.sort_by(|x, y| (x.severity, &x.name).cmp(&(y.severity, &y.name)));
    TzdbDiff {
        window: reference.window(),
        now: opts.now,
        compared,
        identical,
        diffs,
        defaults: compare_defaults(reference, copy, opts),
    }
}

/// Differences in the defaults, by name. A default only one copy has is
/// [`Presence::OnlyIn`].
fn compare_defaults(reference: &TzdbInstance, copy: &TzdbInstance, opts: &Options) -> Vec<ZoneDiff> {
    let names: BTreeSet<&String> = reference.defaults().keys().chain(copy.defaults().keys()).collect();
    names
        .into_iter()
        .filter_map(|name| {
            let side = match (reference.defaults().get(name), copy.defaults().get(name)) {
                (Some(zr), Some(zc)) => return compare_zones(name, zr, zc, opts),
                (Some(_), None) => Side::Reference,
                (None, _) => Side::Copy,
            };
            Some(ZoneDiff {
                name: name.clone(),
                severity: DifferenceSeverity::Missing,
                presence: Presence::OnlyIn { side, added: None },
            })
        })
        .collect()
}

/// A zone present only on `side`; `other` is the instance that lacks it.
fn presence(name: &str, zone: &Zone, side: Side, other: &TzdbInstance, opts: &Options) -> ZoneDiff {
    let name_string = name.to_string();
    let Some(alias) = known::aliases(name).into_iter().find(|n| other.zones().contains_key(*n)) else {
        let added = known::added(name).map(|(release, split_from)| Added { release, split_from });
        return ZoneDiff {
            name: name_string,
            severity: DifferenceSeverity::Missing,
            presence: Presence::OnlyIn { side, added },
        };
    };
    let oz = &other.zones()[alias];
    let (reference, copy) = if side == Side::Reference { (zone, oz) } else { (oz, zone) };
    let divergences = divergences(reference, copy, opts);
    // An aliased zone ranks as an alias unless its contents also disagree more severely.
    let severity = divergences.iter().map(|d| d.severity).chain([DifferenceSeverity::Alias]).min().unwrap();
    ZoneDiff {
        name: name_string,
        severity,
        presence: Presence::Aliased { side, counterpart: alias.to_string(), divergences },
    }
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
        // The copy knows the zone abolishes DST from 2027.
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
        assert_eq!(d.divergences()[0].start.to_string(), "2027-03-14T05:00:00Z");
        // Both ends are full UTC timestamps; the last interval runs to the window's end.
        assert_eq!(
            d.divergences()[0].display(a.window()).to_string(),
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
            d.divergences()[0].display(a.window()).to_string(),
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
        let ts = footer.transitions(t("1959-01-01"), tzdata_model::Y2038);
        let limited = RawZone { initial: footer.std().clone(), transitions: ts, footer: None, limited_2038: true }
            .expand(Window::years(1960, 2050));
        let d = compare_zones("X", &limited, &full, &opts()).unwrap();
        assert_eq!(d.severity, DifferenceSeverity::Limit2038);
        assert_eq!(d.divergences()[0].start.to_string(), "2038-03-14T07:00:00Z");
    }

    #[test]
    fn aliases_and_missing() {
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
                ("Europe/Kiev", DifferenceSeverity::Alias),
                ("Europe/Kyiv", DifferenceSeverity::Alias)
            ]
        );
        match &d.diffs[1].presence {
            Presence::Aliased { side: Side::Reference, counterpart, .. } if counterpart == "Europe/Kyiv" => {}
            other => panic!("{other:?}"),
        }
        match &d.diffs[0].presence {
            Presence::OnlyIn { side: Side::Copy, added: Some(Added { release: "2022g", .. }) } => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn severity_names_round_trip() {
        for s in DifferenceSeverity::ALL {
            assert_eq!(s.to_string().parse::<DifferenceSeverity>().unwrap(), s);
        }
        assert!("renamed".parse::<DifferenceSeverity>().is_err());
    }

    #[test]
    fn years_before_keeps_date_and_time() {
        assert_eq!(years_before(t("2026-12-21T13:45:00Z"), 5), t("2021-12-21T13:45:00Z"));
        assert_eq!(years_before(t("2024-02-29T06:00:00Z"), 1), t("2023-02-28T06:00:00Z"));
        assert_eq!(years_before(t("2024-02-29"), 4), t("2020-02-29"));
        assert_eq!(years_before(t("1970-01-01"), 1), t("1969-01-01"));
    }

    /// A 32-bit-only copy can lack transitions from 2038-01-01 on, but not before.
    #[test]
    fn limit_2038_starts_with_2038() {
        let est = || PosixTz::parse("EST5").unwrap().std().clone();
        let edt = || LocalTimeType { utoff: -4 * 3600, is_dst: true, abbr: "EDT".into() };
        let w = Window::years(1960, 2050);
        let limited = RawZone { initial: est(), transitions: vec![], footer: None, limited_2038: true }.expand(w);
        for (at, severity) in [
            ("2037-12-31T23:59:59Z", DifferenceSeverity::Future),
            ("2038-01-01T00:00:00Z", DifferenceSeverity::Limit2038),
        ] {
            let full = RawZone { initial: est(), transitions: vec![(t(at), edt())], footer: None, limited_2038: false }
                .expand(w);
            assert_eq!(compare_zones("X", &limited, &full, &opts()).unwrap().severity, severity, "{at}");
        }
    }

    #[test]
    #[should_panic(expected = "different windows")]
    fn different_windows_panic() {
        let a = raw_zone(&[], "EST5", false).expand(Window::years(1960, 2050));
        let b = raw_zone(&[], "EST5", false).expand(Window::years(1970, 2050));
        divergences(&a, &b, &opts());
    }

    /// Severity at the edges of `now` and of the recent period (2021-12-21 for `opts()`).
    #[test]
    fn severity_edges() {
        let w = Window::years(1960, 2050);
        let est = || PosixTz::parse("EST5").unwrap().std().clone();
        let cst = || PosixTz::parse("CST6").unwrap().std().clone();
        let base = RawZone { initial: est(), transitions: vec![], footer: None, limited_2038: false }.expand(w);
        // The other copy is on CST over [start, end).
        let severity = |start: &str, end: &str| {
            let other = RawZone {
                initial: est(),
                transitions: vec![(t(start), cst()), (t(end), est())],
                footer: None,
                limited_2038: false,
            }
            .expand(w);
            compare_zones("X", &base, &other, &opts()).unwrap().severity
        };
        assert_eq!(severity("2026-01-01", "2026-12-21"), DifferenceSeverity::Recent);
        assert_eq!(severity("2026-01-01", "2026-12-21T00:00:01Z"), DifferenceSeverity::Current);
        assert_eq!(severity("2026-12-21", "2027-01-01"), DifferenceSeverity::Current);
        assert_eq!(severity("2026-12-21T00:00:01Z", "2027-01-01"), DifferenceSeverity::Future);
        assert_eq!(severity("2020-01-01", "2021-12-21T00:00:01Z"), DifferenceSeverity::Recent);
        assert_eq!(severity("2020-01-01", "2021-12-21"), DifferenceSeverity::Past);
        assert_eq!(severity("1965-01-01", "1970-01-01T00:00:01Z"), DifferenceSeverity::Past);
        assert_eq!(severity("1965-01-01", "1970-01-01"), DifferenceSeverity::Historical);
    }

    /// xorshift64*: a deterministic generator, no extra dependency.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
        }
    }

    /// On random pairs of zones, the divergences are exactly the instants where the zones
    /// disagree: sorted, disjoint, inside the window, with the types each zone has there.
    #[test]
    fn divergences_random() {
        let w = Window::years(1990, 2000);
        let span = (w.end - w.start) as u64;
        // Two types share an offset, so some differences are metadata only.
        let types: Vec<LocalTimeType> = ["EST5", "CST6", "<-05>5", "<-06>6"]
            .iter()
            .map(|s| PosixTz::parse(s).unwrap().std().clone())
            .chain([LocalTimeType { utoff: -4 * 3600, is_dst: true, abbr: "EDT".into() }])
            .collect();
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let zone = |rng: &mut Rng| {
            let pick = |rng: &mut Rng| types[rng.below(types.len() as u64) as usize].clone();
            let n = rng.below(8);
            // Few distinct instants, so the zones often share transition times.
            let transitions = (0..n).map(|_| (w.start + (rng.below(16) * span / 16) as i64 + 1, pick(rng))).collect();
            RawZone { initial: pick(rng), transitions, footer: None, limited_2038: false }.expand(w)
        };
        for _ in 0..2000 {
            let (a, b) = (zone(&mut rng), zone(&mut rng));
            let divs = divergences(&a, &b, &opts());
            for d in &divs {
                assert!(w.start <= d.start && d.start < d.end && d.end <= w.end, "{d:?}");
                assert_eq!(d.severity == DifferenceSeverity::Metadata, d.reference.utoff == d.copy.utoff);
            }
            for pair in divs.windows(2) {
                assert!(pair[0].end <= pair[1].start, "{pair:?}");
                if pair[0].end == pair[1].start {
                    assert!((&pair[0].reference, &pair[0].copy) != (&pair[1].reference, &pair[1].copy), "{pair:?}");
                }
            }
            let mut probes: Vec<Timestamp> = a.transitions().iter().chain(b.transitions()).map(|t| t.at).collect();
            probes.extend(probes.clone().into_iter().map(|t| t - 1));
            probes.extend([w.start, w.end - 1]);
            probes.extend((0..20).map(|_| w.start + rng.below(span) as i64));
            for p in probes {
                let (l, r) = (a.at(p), b.at(p));
                match divs.iter().find(|d| d.start <= p && p < d.end) {
                    Some(d) => assert_eq!((&d.reference, &d.copy), (l, r), "at {p}"),
                    None => assert_eq!(l, r, "at {p}"),
                }
            }
        }
    }

    #[test]
    fn zones_in_neither_copy() {
        let z = raw_zone(&[], "EET-2EEST,M3.5.0/3,M10.5.0/4", false);
        let mut a = TzdbInstance::new(Window::years(1960, 2050));
        let b = a.clone();
        a.insert("Europe/Kyiv", &z);
        let only = ["Europe/Kiev".to_string(), "Mars/Olympus_Mons".to_string()];
        let d = compare_tzdbs(&a, &b, &opts(), Some(&only));
        let presences: Vec<_> =
            d.diffs.iter().map(|d| (d.name.as_str(), serde_json::to_string(&d.presence).unwrap())).collect();
        assert_eq!(
            presences,
            [
                ("Europe/Kiev", r#"{"kind":"neither","alias":{"side":"reference","name":"Europe/Kyiv"}}"#.to_string()),
                ("Mars/Olympus_Mons", r#"{"kind":"neither","alias":null}"#.to_string()),
            ]
        );
    }

    #[test]
    fn defaults_compared_apart_from_zones() {
        let mut a = TzdbInstance::new(Window::years(1960, 2050));
        let mut b = a.clone();
        a.insert_default("localtime", &raw_zone(&[], "EST5EDT,M3.2.0,M11.1.0", false));
        b.insert_default("localtime", &raw_zone(&[], "CST6CDT,M3.2.0,M11.1.0", false));
        b.insert_default("posixrules", &raw_zone(&[], "EST5EDT,M3.2.0,M11.1.0", false));
        let d = compare_tzdbs(&a, &b, &opts(), None);
        assert!(d.diffs.is_empty());
        assert_eq!(d.worst(), None);
        let defaults: Vec<_> = d.defaults.iter().map(|d| (d.name.as_str(), d.severity, d.only_in())).collect();
        assert_eq!(
            defaults,
            [
                ("localtime", DifferenceSeverity::Current, None),
                ("posixrules", DifferenceSeverity::Missing, Some(Side::Copy))
            ]
        );
    }
}
