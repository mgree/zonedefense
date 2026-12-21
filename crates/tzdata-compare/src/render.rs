//! Plain-text rendering shared by tzdiff and tzscan.

use std::fmt::Write;

use crate::{Class, DatasetDiff, Side, ZoneDiff};

/// `2 future, 3 recent`, most severe first; `no differences` if empty.
pub fn class_counts(diff: &DatasetDiff) -> String {
    let parts: Vec<String> = Class::ALL
        .iter()
        .filter_map(|&c| match diff.count(c) {
            0 => None,
            n => Some(format!("{n} {}", c.label())),
        })
        .collect();
    if parts.is_empty() { "no differences".into() } else { parts.join(", ") }
}

/// One zone's difference: a header line, then up to `max_intervals` divergences.
/// `left` and `right` name the two copies.
pub fn zone_diff(out: &mut String, d: &ZoneDiff, diff: &DatasetDiff, left: &str, right: &str, max_intervals: usize) {
    let _ = write!(out, "  {:<11} {}", d.class.label(), d.name);
    let side_name = |s: Side| if s == Side::Left { left } else { right };
    match (d.only_in, &d.counterpart) {
        (Some(side), Some(other)) => {
            let other_side = if side == Side::Left { right } else { left };
            let _ = write!(out, ": only in {}; {} has it as {}", side_name(side), other_side, other);
        }
        (Some(side), None) => {
            let _ = write!(out, ": only in {}", side_name(side));
        }
        (None, _) => {}
    }
    if let Some(note) = &d.note {
        let _ = write!(out, " ({note})");
    }
    out.push('\n');
    // Show the divergences that explain the class first.
    let mut divs: Vec<_> = d.divergences.iter().collect();
    divs.sort_by_key(|v| (v.class, v.start));
    for v in divs.iter().take(max_intervals) {
        let _ = writeln!(out, "      {}", v.describe(diff.window));
    }
    if divs.len() > max_intervals {
        let _ = writeln!(out, "      ... {} more intervals", divs.len() - max_intervals);
    }
}

/// Every zone difference with class at most `detail_through`, then a line counting the
/// rest.
///
/// Missing zones without a note are listed compactly, by side: a copy that lacks the
/// backward-compatibility links would otherwise take a line per link.
pub fn zone_diffs(
    out: &mut String,
    diff: &DatasetDiff,
    left: &str,
    right: &str,
    detail_through: Class,
    max_intervals: usize,
) {
    let compact = |d: &ZoneDiff| d.class == Class::Missing && d.note.is_none() && d.only_in.is_some();
    let mut listed = false;
    for d in diff.diffs.iter().filter(|d| d.class <= detail_through) {
        if !listed && d.class > Class::Missing {
            missing_lists(out, diff, left, right, &compact);
            listed = true;
        }
        if !compact(d) {
            zone_diff(out, d, diff, left, right, max_intervals);
        }
    }
    if !listed && detail_through >= Class::Missing {
        missing_lists(out, diff, left, right, &compact);
    }
    let hidden: Vec<String> = Class::ALL
        .iter()
        .filter(|&&c| c > detail_through)
        .filter_map(|&c| match diff.count(c) {
            0 => None,
            n => Some(format!("{n} {}", c.label())),
        })
        .collect();
    if !hidden.is_empty() {
        let _ = writeln!(out, "  (not shown: {}; use --all)", hidden.join(", "));
    }
}

/// Wrapped lists of the compactly rendered missing zones.
fn missing_lists(out: &mut String, diff: &DatasetDiff, left: &str, right: &str, compact: &dyn Fn(&ZoneDiff) -> bool) {
    for (side, name) in [(Side::Left, left), (Side::Right, right)] {
        let names: Vec<&str> =
            diff.diffs.iter().filter(|d| compact(d) && d.only_in == Some(side)).map(|d| d.name.as_str()).collect();
        if names.is_empty() {
            continue;
        }
        let _ = writeln!(out, "  {:<11} only in {name} ({}):", Class::Missing.label(), names.len());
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
