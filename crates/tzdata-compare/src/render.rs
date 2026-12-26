//! Plain-text rendering shared by tzdiff and tzscan: values to `print!` or `write!`.

use std::fmt::{self, Display};

use crate::{Added, Alias, DifferenceSeverity, Presence, Side, TzdbDiff, Window, ZoneDiff};

/// `2 future, 3 recent`, most severe first; `no differences` if empty.
pub struct SeverityCounts<'a>(pub &'a TzdbDiff);

impl Display for SeverityCounts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counts = || DifferenceSeverity::ALL.iter().map(|&s| (s, self.0.count(s))).filter(|(_, n)| *n > 0);
        if counts().next().is_none() {
            return f.write_str("no differences");
        }
        for (i, (s, n)) in counts().enumerate() {
            let sep = if i == 0 { "" } else { ", " };
            write!(f, "{sep}{n} {s}")?;
        }
        Ok(())
    }
}

/// The names the output gives the two copies.
#[derive(Clone, Copy)]
pub struct Sides<'a> {
    pub left: &'a str,
    pub right: &'a str,
}

impl<'a> Sides<'a> {
    fn name(self, side: Side) -> &'a str {
        if side == Side::Left { self.left } else { self.right }
    }

    fn other(self, side: Side) -> &'a str {
        if side == Side::Left { self.right } else { self.left }
    }
}

/// One zone's difference: a header line, then up to `max_intervals` divergences, the
/// most severe first.
#[derive(Clone, Copy)]
pub struct ZoneDiffDisplay<'a> {
    pub diff: &'a ZoneDiff,
    pub window: Window,
    pub sides: Sides<'a>,
    pub max_intervals: usize,
}

impl Display for ZoneDiffDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ZoneDiffDisplay { diff: d, window, sides, max_intervals } = *self;
        let ZoneDiff { name, severity, presence } = d;
        write!(f, "  {severity:<11} {name}")?;
        match presence {
            Presence::Both { .. } => {}
            Presence::Aliased { side, counterpart, .. } => {
                let (only, other) = (sides.name(*side), sides.other(*side));
                write!(f, ": only in {only}; {other} has it as {counterpart}")?;
            }
            Presence::OnlyIn { side, added } => {
                let only = sides.name(*side);
                write!(f, ": only in {only}")?;
                match added {
                    Some(Added { release, split_from: Some(from) }) => {
                        write!(f, " (added in tzdata {release}, split from {from})")?;
                    }
                    Some(Added { release, split_from: None }) => write!(f, " (added in tzdata {release})")?,
                    None => {}
                }
            }
            Presence::Neither { alias } => {
                let Sides { left, right } = sides;
                write!(f, ": in neither {left} nor {right}")?;
                if let Some(Alias { side, name }) = alias {
                    let has = sides.name(*side);
                    write!(f, " ({has} has it as {name})")?;
                }
            }
        }
        writeln!(f)?;
        let mut divs: Vec<_> = d.divergences().iter().collect();
        divs.sort_by_key(|v| (v.severity, v.start));
        for v in divs.iter().take(max_intervals) {
            let shown = v.display(window);
            writeln!(f, "      {shown}")?;
        }
        if let Some(more) = divs.len().checked_sub(max_intervals).filter(|&n| n > 0) {
            writeln!(f, "      ... {more} more intervals")?;
        }
        Ok(())
    }
}

/// Every zone difference with severity at most `detail_through`, then a line counting the
/// rest.
///
/// Zones only one copy has, with nothing more to say about them, are listed compactly by
/// side, after the other missing zones: a copy that lacks the backward-compatibility
/// links would otherwise take a line per link.
pub struct ZoneDiffs<'a> {
    pub diff: &'a TzdbDiff,
    pub sides: Sides<'a>,
    pub detail_through: DifferenceSeverity,
    pub max_intervals: usize,
}

impl ZoneDiffs<'_> {
    fn zone<'b>(&'b self, d: &'b ZoneDiff) -> ZoneDiffDisplay<'b> {
        ZoneDiffDisplay { diff: d, window: self.diff.window, sides: self.sides, max_intervals: self.max_intervals }
    }
}

impl Display for ZoneDiffs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let compact = |d: &ZoneDiff| matches!(d.presence, Presence::OnlyIn { added: None, .. });
        let shown = || self.diff.diffs.iter().filter(|d| d.severity <= self.detail_through);
        // Every compact diff is missing, so its list goes between the missing zones shown
        // in full and the less severe differences.
        for d in shown().filter(|d| d.severity <= DifferenceSeverity::Missing && !compact(d)) {
            let zone = self.zone(d);
            write!(f, "{zone}")?;
        }
        if self.detail_through >= DifferenceSeverity::Missing {
            for side in [Side::Left, Side::Right] {
                let names: Vec<&str> = self
                    .diff
                    .diffs
                    .iter()
                    .filter(|d| compact(d) && d.only_in() == Some(side))
                    .map(|d| d.name.as_str())
                    .collect();
                write_list(f, self.sides.name(side), &names)?;
            }
        }
        for d in shown().filter(|d| d.severity > DifferenceSeverity::Missing) {
            let zone = self.zone(d);
            write!(f, "{zone}")?;
        }
        let hidden = DifferenceSeverity::ALL
            .into_iter()
            .filter(|&s| s > self.detail_through)
            .map(|s| (s, self.diff.count(s)))
            .filter(|&(_, n)| n > 0);
        for (i, (s, n)) in hidden.enumerate() {
            let lead = if i == 0 { "  (not shown: " } else { ", " };
            write!(f, "{lead}{n} {s}")?;
        }
        if self.diff.diffs.iter().any(|d| d.severity > self.detail_through) {
            writeln!(f, "; use --all)")?;
        }
        Ok(())
    }
}

/// A wrapped list of the zones only `side_name` has; nothing if there are none.
fn write_list(f: &mut fmt::Formatter<'_>, side_name: &str, names: &[&str]) -> fmt::Result {
    if names.is_empty() {
        return Ok(());
    }
    let (missing, count) = (DifferenceSeverity::Missing, names.len());
    writeln!(f, "  {missing:<11} only in {side_name} ({count}):")?;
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
        for d in &self.diff.defaults {
            let zone = ZoneDiffDisplay {
                diff: d,
                window: self.diff.window,
                sides: self.sides,
                max_intervals: self.max_intervals,
            };
            write!(f, "{zone}")?;
        }
        Ok(())
    }
}
