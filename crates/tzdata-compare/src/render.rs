//! Plain-text rendering shared by tzdiff and tzscan.

use std::fmt::Write;

use crate::{Added, Alias, DifferenceSeverity, Presence, Side, TzdbDiff, ZoneDiff};

/// `2 future, 3 recent`, most severe first; `no differences` if empty.
pub fn severity_counts(diff: &TzdbDiff) -> String {
    let parts: Vec<String> = DifferenceSeverity::ALL
        .iter()
        .filter_map(|&c| match diff.count(c) {
            0 => None,
            n => Some(format!("{n} {c}")),
        })
        .collect();
    if parts.is_empty() { "no differences".into() } else { parts.join(", ") }
}

/// One zone's difference: a header line, then up to `max_intervals` divergences.
/// `left` and `right` name the two copies.
pub fn zone_diff(out: &mut String, d: &ZoneDiff, diff: &TzdbDiff, left: &str, right: &str, max_intervals: usize) {
    let _ = write!(out, "  {:<11} {}", d.severity, d.name);
    let side_name = |s: Side| if s == Side::Left { left } else { right };
    let other_name = |s: Side| if s == Side::Left { right } else { left };
    match &d.presence {
        Presence::Both { .. } => {}
        Presence::Aliased { side, counterpart, .. } => {
            let _ = write!(out, ": only in {}; {} has it as {counterpart}", side_name(*side), other_name(*side));
        }
        Presence::OnlyIn { side, added } => {
            let _ = write!(out, ": only in {}", side_name(*side));
            match added {
                Some(Added { release, split_from: Some(from) }) => {
                    let _ = write!(out, " (added in tzdata {release}, split from {from})");
                }
                Some(Added { release, split_from: None }) => {
                    let _ = write!(out, " (added in tzdata {release})");
                }
                None => {}
            }
        }
        Presence::Neither { alias } => {
            let _ = write!(out, ": in neither {left} nor {right}");
            if let Some(Alias { side, name }) = alias {
                let _ = write!(out, " ({} has it as {name})", side_name(*side));
            }
        }
    }
    out.push('\n');
    // Show the divergences that explain the severity first.
    let mut divs: Vec<_> = d.divergences().iter().collect();
    divs.sort_by_key(|v| (v.severity, v.start));
    for v in divs.iter().take(max_intervals) {
        let _ = writeln!(out, "      {}", v.display(diff.window));
    }
    if divs.len() > max_intervals {
        let _ = writeln!(out, "      ... {} more intervals", divs.len() - max_intervals);
    }
}

/// Every zone difference with severity at most `detail_through`, then a line counting the
/// rest.
///
/// Zones only one copy has, with nothing more to say about them, are listed compactly, by side: a copy that lacks the
/// backward-compatibility links would otherwise take a line per link.
pub fn zone_diffs(
    out: &mut String,
    diff: &TzdbDiff,
    left: &str,
    right: &str,
    detail_through: DifferenceSeverity,
    max_intervals: usize,
) {
    let compact = |d: &ZoneDiff| matches!(d.presence, Presence::OnlyIn { added: None, .. });
    let mut listed = false;
    for d in diff.diffs.iter().filter(|d| d.severity <= detail_through) {
        if !listed && d.severity > DifferenceSeverity::Missing {
            missing_lists(out, diff, left, right, &compact);
            listed = true;
        }
        if !compact(d) {
            zone_diff(out, d, diff, left, right, max_intervals);
        }
    }
    if !listed && detail_through >= DifferenceSeverity::Missing {
        missing_lists(out, diff, left, right, &compact);
    }
    let hidden: Vec<String> = DifferenceSeverity::ALL
        .iter()
        .filter(|&&c| c > detail_through)
        .filter_map(|&c| match diff.count(c) {
            0 => None,
            n => Some(format!("{n} {c}")),
        })
        .collect();
    if !hidden.is_empty() {
        let _ = writeln!(out, "  (not shown: {}; use --all)", hidden.join(", "));
    }
}

/// Wrapped lists of the compactly rendered missing zones.
fn missing_lists(out: &mut String, diff: &TzdbDiff, left: &str, right: &str, compact: &dyn Fn(&ZoneDiff) -> bool) {
    for (side, name) in [(Side::Left, left), (Side::Right, right)] {
        let names: Vec<&str> =
            diff.diffs.iter().filter(|d| compact(d) && d.only_in() == Some(side)).map(|d| d.name.as_str()).collect();
        if names.is_empty() {
            continue;
        }
        let _ = writeln!(out, "  {:<11} only in {name} ({}):", DifferenceSeverity::Missing, names.len());
        let mut line = String::from("     ");
        for n in names {
            if line.len() + n.len() + 1 > 96 {
                let _ = writeln!(out, "{line}");
                line = String::from("     ");
            }
            line.push(' ');
            line.push_str(n);
        }
        let _ = writeln!(out, "{line}");
    }
}

/// The differences in the defaults (`localtime`, `posixrules`), if any.
pub fn default_diffs(out: &mut String, diff: &TzdbDiff, left: &str, right: &str, max_intervals: usize) {
    if diff.defaults.is_empty() {
        return;
    }
    let _ = writeln!(out, "Defaults:");
    for d in &diff.defaults {
        zone_diff(out, d, diff, left, right, max_intervals);
    }
}
