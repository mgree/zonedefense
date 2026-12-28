//! Plain-text rendering shared by tzdiff and tzscan: values to `print!` or `write!`.

use std::fmt::{self, Display};

use itertools::Itertools as _;

use crate::{Added, Alias, DifferenceSeverity, Presence, Side, TzdbDiff, Window, ZoneDiff};

/// `2 future, 3 recent`, most severe first; `no differences` if empty.
pub struct SeverityCounts<'a>(pub &'a TzdbDiff);

impl Display for SeverityCounts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut counts =
            DifferenceSeverity::ALL.iter().map(|&s| (s, self.0.count(s))).filter(|(_, n)| *n > 0).peekable();
        if counts.peek().is_none() {
            return f.write_str("no differences");
        }
        let counts = counts.format_with(", ", |(s, n), f| f(&format_args!("{n} {s}")));
        write!(f, "{counts}")
    }
}

/// `1 zone`, `2 zones`: a count and a noun that takes `s` in the plural.
#[derive(Clone, Copy)]
pub struct Count(pub usize, pub &'static str);

impl Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Count(n, noun) = *self;
        let s = if n == 1 { "" } else { "s" };
        write!(f, "{n} {noun}{s}")
    }
}

/// The names the output gives the two copies.
#[derive(Clone, Copy)]
pub struct Sides<'a> {
    pub reference: &'a str,
    pub copy: &'a str,
}

impl<'a> Sides<'a> {
    /// The name of `side`.
    pub fn name(self, side: Side) -> &'a str {
        match side {
            Side::Reference => self.reference,
            Side::Copy => self.copy,
        }
    }

    fn other(self, side: Side) -> &'a str {
        match side {
            Side::Reference => self.copy,
            Side::Copy => self.reference,
        }
    }
}

/// Zones with the same divergences, which are usually one zone and its aliases: a header
/// line per zone, then the shared divergences at most `detail_through`, the most severe
/// first, up to `max_intervals` of them.
#[derive(Clone, Copy)]
struct ZoneGroup<'a> {
    group: &'a [&'a ZoneDiff],
    window: Window,
    sides: Sides<'a>,
    detail_through: DifferenceSeverity,
    max_intervals: usize,
}

impl Display for ZoneGroup<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ZoneGroup { group, window, sides, detail_through, max_intervals } = *self;
        let Some(first) = group.first() else { return Ok(()) };
        let severity = first.severity;
        for (i, d) in group.iter().enumerate() {
            let header = ZoneHeader { diff: d, sides };
            if i == 0 {
                writeln!(f, "  {severity:<11} {header}")?;
            } else {
                let blank = "";
                writeln!(f, "  {blank:<11} {header}")?;
            }
        }
        let (mut shown, hidden): (Vec<_>, Vec<_>) =
            first.divergences().iter().partition(|v| v.severity <= detail_through);
        shown.sort_by_key(|v| (v.severity, v.start));
        for v in shown.iter().take(max_intervals) {
            let shown = v.display(window);
            writeln!(f, "      {shown}")?;
        }
        // The intervals left out: the rest of those shown, and, counted by severity, those
        // less severe than `detail_through`.
        let more = Count(shown.len().saturating_sub(max_intervals), "more interval");
        let hidden_counts = || {
            DifferenceSeverity::ALL
                .into_iter()
                .map(|s| (s, hidden.iter().filter(|v| v.severity == s).count()))
                .filter(|&(_, n)| n > 0)
                .format_with(", ", |(s, n), f| f(&format_args!("{n} {s}")))
        };
        match (more.0 > 0, !hidden.is_empty()) {
            (true, true) => {
                let hidden = hidden_counts();
                writeln!(f, "      ... {more} (and {hidden}; use --all)")
            }
            (true, false) => writeln!(f, "      ... {more}"),
            (false, true) => {
                let hidden = hidden_counts();
                writeln!(f, "      (intervals not shown: {hidden}; use --all)")
            }
            (false, false) => Ok(()),
        }
    }
}

/// A zone's name, and which copies have it.
struct ZoneHeader<'a> {
    diff: &'a ZoneDiff,
    sides: Sides<'a>,
}

impl Display for ZoneHeader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ZoneHeader { diff: ZoneDiff { name, presence, .. }, sides } = *self;
        write!(f, "{name}")?;
        match presence {
            Presence::Both { .. } => Ok(()),
            Presence::Aliased { side, counterpart, .. } => {
                let (only, other) = (sides.name(*side), sides.other(*side));
                write!(f, ": only in {only}; {other} has it as {counterpart}")
            }
            Presence::OnlyIn { side, added } => {
                let only = sides.name(*side);
                write!(f, ": only in {only}")?;
                match added {
                    Some(Added { release, split_from: Some(from) }) => {
                        write!(f, " (added in tzdata {release}, split from {from})")
                    }
                    Some(Added { release, split_from: None }) => write!(f, " (added in tzdata {release})"),
                    None => Ok(()),
                }
            }
            Presence::Neither { alias } => {
                let Sides { reference, copy } = sides;
                write!(f, ": in neither {copy} nor {reference}")?;
                match alias {
                    Some(Alias { side, name }) => {
                        let has = sides.name(*side);
                        write!(f, " ({has} has it as {name})")
                    }
                    None => Ok(()),
                }
            }
        }
    }
}

/// Group zones with the same divergences, keeping the order of each group's first zone.
/// Zones without divergences each stand alone.
fn group_by_divergences<'d>(diffs: &[&'d ZoneDiff]) -> Vec<Vec<&'d ZoneDiff>> {
    let mut groups: Vec<Vec<&ZoneDiff>> = Vec::new();
    for &d in diffs {
        let same = |g: &&mut Vec<&ZoneDiff>| !d.divergences().is_empty() && g[0].divergences() == d.divergences();
        match groups.iter_mut().find(same) {
            Some(g) => g.push(d),
            None => groups.push(vec![d]),
        }
    }
    groups
}

/// Whether a zone has nothing to say beyond being only in one copy, so that it goes in a
/// compact list: a copy that lacks the backward-compatibility links would otherwise take
/// a line per link.
fn is_compact(d: &ZoneDiff) -> bool {
    match &d.presence {
        Presence::OnlyIn { added, .. } => added.is_none(),
        Presence::Aliased { divergences, .. } => divergences.is_empty(),
        Presence::Both { .. } | Presence::Neither { .. } => false,
    }
}

/// Every zone difference with severity at most `detail_through`, then a line counting the
/// rest. Within each severity, zones with the same divergences are shown together, then
/// the zones with nothing more to say than which copy has them are listed compactly, by
/// side.
#[derive(Clone, Copy)]
pub struct ZoneDiffs<'a> {
    pub diff: &'a TzdbDiff,
    pub sides: Sides<'a>,
    pub detail_through: DifferenceSeverity,
    pub max_intervals: usize,
}

impl Display for ZoneDiffs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ZoneDiffs { diff, sides, detail_through, max_intervals } = *self;
        for severity in DifferenceSeverity::ALL.into_iter().filter(|&s| s <= detail_through) {
            let (compact, full): (Vec<&ZoneDiff>, Vec<&ZoneDiff>) =
                diff.diffs.iter().filter(|d| d.severity == severity).partition(|d| is_compact(d));
            for group in group_by_divergences(&full) {
                let group = ZoneGroup { group: &group, window: diff.window, sides, detail_through, max_intervals };
                write!(f, "{group}")?;
            }
            for side in [Side::Copy, Side::Reference] {
                let names: Vec<&str> =
                    compact.iter().filter(|d| d.only_in() == Some(side)).map(|d| d.name.as_str()).collect();
                let (only, other) = (sides.name(side), sides.other(side));
                match severity {
                    DifferenceSeverity::Alias => write_list(
                        f,
                        severity,
                        format_args!("only in {only}; {other} has them under other names"),
                        &names,
                    )?,
                    _ => write_list(f, severity, format_args!("only in {only}"), &names)?,
                }
            }
        }
        let mut hidden = DifferenceSeverity::ALL
            .into_iter()
            .filter(|&s| s > detail_through)
            .map(|s| (s, diff.count(s)))
            .filter(|&(_, n)| n > 0)
            .peekable();
        if hidden.peek().is_some() {
            let hidden = hidden.format_with(", ", |(s, n), f| f(&format_args!("{n} {s}")));
            writeln!(f, "  (not shown: {hidden}; use --all)")?;
        }
        Ok(())
    }
}

/// A wrapped list of zone names under a heading; nothing if there are none.
fn write_list(
    f: &mut fmt::Formatter<'_>,
    severity: DifferenceSeverity,
    heading: fmt::Arguments<'_>,
    names: &[&str],
) -> fmt::Result {
    if names.is_empty() {
        return Ok(());
    }
    let count = names.len();
    writeln!(f, "  {severity:<11} {heading} ({count}):")?;
    let mut width = 5;
    f.write_str("     ")?;
    for n in names {
        if width + n.len() + 1 > 96 {
            f.write_str("\n     ")?;
            width = 5;
        }
        write!(f, " {n}")?;
        width += n.len() + 1;
    }
    writeln!(f)
}

/// The differences in the defaults (`localtime`, `posixrules`), under a heading; nothing
/// if there are none.
#[derive(Clone, Copy)]
pub struct DefaultDiffs<'a> {
    pub diff: &'a TzdbDiff,
    pub sides: Sides<'a>,
    pub max_intervals: usize,
}

impl Display for DefaultDiffs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.diff.defaults.is_empty() {
            return Ok(());
        }
        writeln!(f, "Defaults:")?;
        let DefaultDiffs { diff, sides, max_intervals } = *self;
        for d in &diff.defaults {
            let detail_through = DifferenceSeverity::Metadata;
            let zone = ZoneGroup { group: &[d], window: diff.window, sides, detail_through, max_intervals };
            write!(f, "{zone}")?;
        }
        Ok(())
    }
}
