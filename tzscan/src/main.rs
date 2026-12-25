//! tzscan: find every copy of time zone data on a system, fingerprint each, and report
//! where copies disagree, zones in use first.

mod icu;
mod image;
mod inuse;
mod scan;

use std::fmt::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use serde::Serialize;
use thiserror::Error;
use tzdata_compare::{DifferenceSeverity, Options, Side, TzdbDiff, ZoneDiff, compare_tzdbs, known, render};
use tzdata_formats::source::{LoadError, load_path, releases_disagree};
use tzdata_model::civil::{UtcDate, parse_time};
use tzdata_model::{ContentHash, Timestamp, TzdbInstance, Window};

use crate::inuse::InUse;
use crate::scan::{CopyKind, Scan};

/// Find every copy of time zone data on a system and report where copies disagree.
///
/// Scans a directory tree (by default the running system's root), a root filesystem tar,
/// or a container image. Each copy is fingerprinted by content, and each copy whose
/// content differs from the reference is compared zone by zone. Zones the system uses
/// (from /etc/localtime, /etc/timezone, TZ, postgresql.conf and --zone) are reported in
/// detail; other zones are counted unless --all-zones is given.
///
/// The reference is --reference if given (for example a zoneinfo directory built from
/// the latest IANA release), else the scanned system's /usr/share/zoneinfo, else the
/// largest tree found.
///
/// Exit status: 0 if no reported difference reaches --fail-on, 1 if one does, 2 on error.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Directory to scan as a filesystem root.
    #[arg(conflicts_with_all = ["image", "rootfs_tar"])]
    root: Option<PathBuf>,
    /// Container image to pull and scan (uses crane, or skopeo and umoci).
    #[arg(long, value_name = "REF", conflicts_with = "rootfs_tar")]
    image: Option<String>,
    /// Flat root filesystem tar to scan, such as `crane export` output.
    #[arg(long, value_name = "FILE")]
    rootfs_tar: Option<PathBuf>,
    /// Copy of time zone data to compare every copy against, on the host running tzscan.
    #[arg(long, value_name = "PATH")]
    reference: Option<PathBuf>,
    /// Treat this zone as in use; repeatable.
    #[arg(long = "zone", value_name = "NAME")]
    zones: Vec<String>,
    /// Report differences in every zone, not only zones in use.
    #[arg(long)]
    all_zones: bool,
    /// Skip this path (as seen inside the root); repeatable.
    #[arg(long, value_name = "PATH")]
    exclude: Vec<PathBuf>,
    #[arg(long, default_value_t = 1970)]
    from_year: i64,
    #[arg(long, default_value_t = 2100)]
    to_year: i64,
    /// Classify relative to this time instead of the clock.
    #[arg(long)]
    now: Option<String>,
    #[arg(long, default_value_t = 5)]
    recent_years: i64,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Exit 1 if a reported difference is at least this severe.
    #[arg(long, value_enum, default_value_t = FailOn::Actionable)]
    fail_on: FailOn,
    /// Show non-actionable differences too.
    #[arg(long)]
    all: bool,
    /// Count zones in use that a partial copy lacks against --fail-on.
    #[arg(long)]
    strict_partial: bool,
    /// Divergent intervals to show per zone in text output.
    #[arg(long, default_value_t = 2)]
    max_intervals: usize,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Never,
    Current,
    Future,
    Actionable,
    Recent,
    Past,
    Any,
}

impl FailOn {
    fn threshold(self) -> Option<DifferenceSeverity> {
        match self {
            FailOn::Never => None,
            FailOn::Current => Some(DifferenceSeverity::Current),
            FailOn::Future => Some(DifferenceSeverity::Limit2038),
            FailOn::Actionable => Some(DifferenceSeverity::Renamed),
            FailOn::Recent => Some(DifferenceSeverity::Recent),
            FailOn::Past => Some(DifferenceSeverity::Past),
            FailOn::Any => Some(DifferenceSeverity::Metadata),
        }
    }
}

#[derive(Serialize)]
struct CopyReport<'a> {
    location: &'a str,
    kind: CopyKind,
    /// The most trusted release label, and where it was found.
    version: Option<&'a str>,
    version_source: Option<String>,
    /// Every release label found: label and where.
    releases: Vec<(&'a str, String)>,
    /// Whether the labels name different releases, as after a partial upgrade.
    releases_disagree: bool,
    zones: usize,
    fingerprint: Option<ContentHash>,
    note: Option<&'a str>,
    is_reference: bool,
    /// Same content as the reference.
    matches_reference: Option<bool>,
    /// The copy's release label differs from the reference's, for copies whose content
    /// is not compared yet.
    label_differs: bool,
    /// Under half the reference's zones; see [`Coverage`].
    partial: bool,
    problems: usize,
}

/// What a partial copy covers. A copy with under half the reference's zones is a partial
/// bundle: test data, or an application's own few zones. The zones it lacks are not
/// differences, but the zones in use that it lacks are listed, because an application
/// that loads zones from it would fail to find them.
#[derive(Serialize)]
struct Coverage {
    zones: usize,
    reference_zones: usize,
    /// The copy's zone names, when there are at most [`COVERAGE_NAMES`].
    names: Option<Vec<String>>,
    /// Zones in use that the copy lacks. These count against --fail-on only with
    /// --strict-partial: tzscan cannot tell whether anything loads zones from the copy.
    lacks_in_use: Vec<String>,
}

const COVERAGE_NAMES: usize = 12;

#[derive(Serialize)]
struct Finding<'a> {
    copy: &'a str,
    is_reference: bool,
    partial: Option<Coverage>,
    counts: Vec<(DifferenceSeverity, usize)>,
    /// Differences in zones in use (every zone with --all-zones).
    reported: Vec<ZoneDiff>,
    #[serde(skip)]
    diff: TzdbDiff,
}

#[derive(Serialize)]
struct Report<'a> {
    scanned: String,
    files_seen: u64,
    unreadable: u64,
    window_start: UtcDate,
    window_end: UtcDate,
    now: Timestamp,
    reference: Option<String>,
    reference_version: Option<&'a str>,
    in_use: &'a [InUse],
    notes: &'a [String],
    copies: Vec<CopyReport<'a>>,
    findings: Vec<Finding<'a>>,
}

#[derive(Debug, Error)]
enum Error {
    #[error("--from-year {from} must be before --to-year {to}")]
    BadWindow { from: i64, to: i64 },
    #[error("cannot parse --now {0:?}: expected YYYY-MM-DD, YYYY-MM-DDTHH:MM:SSZ or Unix seconds")]
    BadNow(String),
    #[error("the system clock is set before 1970; pass --now")]
    ClockBeforeEpoch,
    #[error("cannot open the scan root {path}: {source}")]
    Root {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot create a temporary directory: {0}")]
    TempDir(#[source] std::io::Error),
    #[error("cannot load the reference: {0}")]
    Reference(#[source] LoadError),
    #[error(transparent)]
    Image(#[from] image::ImageError),
    #[error("cannot write the JSON report: {0}")]
    Json(#[from] serde_json::Error),
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("tzscan: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Error> {
    if cli.from_year >= cli.to_year {
        return Err(Error::BadWindow { from: cli.from_year, to: cli.to_year });
    }
    let window = Window::years(cli.from_year, cli.to_year);
    let now = match &cli.now {
        Some(s) => parse_time(s).ok_or_else(|| Error::BadNow(s.clone()))?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::ClockBeforeEpoch)
            .map(|d| Timestamp::from_unix_secs(d.as_secs() as i64))?,
    };
    let opts = Options::new(now, cli.recent_years);

    // Keep the extraction directory alive until the scan is done.
    let mut _tmp = None;
    let (root, scanned, live) = if let Some(image) = &cli.image {
        let tmp = tempfile::tempdir().map_err(Error::TempDir)?;
        let rootfs = tmp.path().join("rootfs");
        std::fs::create_dir(&rootfs).map_err(Error::TempDir)?;
        image::export_image(image, &rootfs)?;
        _tmp = Some(tmp);
        (rootfs, format!("image {image}"), false)
    } else if let Some(tar) = &cli.rootfs_tar {
        let tmp = tempfile::tempdir().map_err(Error::TempDir)?;
        image::extract_rootfs_file(tar, tmp.path())?;
        let root = tmp.path().to_path_buf();
        _tmp = Some(tmp);
        (root, format!("root filesystem tar {}", tar.display()), false)
    } else {
        let root = cli.root.clone().unwrap_or_else(|| PathBuf::from("/"));
        let root = root.canonicalize().map_err(|source| Error::Root { path: root.clone(), source })?;
        let live = root == *"/";
        let shown = root.display().to_string();
        (root, shown, live)
    };

    let mut excludes: Vec<PathBuf> = cli.exclude.iter().map(|x| root.join(x.strip_prefix("/").unwrap_or(x))).collect();
    if live {
        excludes.extend(scan::LIVE_EXCLUDES.iter().map(PathBuf::from));
    }
    let scan = scan::scan(&root, &excludes, window);

    let external_reference = match &cli.reference {
        Some(p) => Some(load_path(p, window).map_err(Error::Reference)?),
        None => None,
    };
    let reference_idx = if external_reference.is_some() { None } else { pick_reference(&scan) };
    let reference: Option<&TzdbInstance> = match &external_reference {
        Some(loaded) => Some(&loaded.tzdb),
        None => reference_idx.and_then(|i| scan.copies[i].tzdb.as_ref()),
    };
    let reference_release: Option<&str> = match &external_reference {
        Some(loaded) => loaded.releases.first(),
        None => reference_idx.and_then(|i| scan.copies[i].releases.first()),
    }
    .map(|r| r.label.as_str());
    let reference_name = match (&cli.reference, reference_idx) {
        (Some(p), _) => Some(p.display().to_string()),
        (None, Some(i)) => Some(scan.copies[i].location.clone()),
        _ => None,
    };

    let (in_use, notes) = inuse::detect(&root, live, reference, &scan.configured, &cli.zones);
    let in_use_names: Vec<String> = in_use.iter().map(|u| u.zone.clone()).collect();
    let reference_fp = reference.map(|r| r.fingerprint());

    let mut copies = Vec::new();
    let mut findings = Vec::new();
    let mut failed = false;
    let threshold = cli.fail_on.threshold();
    for (i, copy) in scan.copies.iter().enumerate() {
        let fp = copy.tzdb.as_ref().map(|d| d.fingerprint());
        let is_reference = reference_idx == Some(i);
        let label = copy.releases.first().map(|r| r.label.as_str());
        let label_differs =
            copy.tzdb.is_none() && label.is_some() && reference_release.is_some_and(|rv| label != Some(rv));
        copies.push(CopyReport {
            location: &copy.location,
            kind: copy.kind,
            version: label,
            version_source: copy.releases.first().map(|r| r.source.to_string()),
            releases: copy.releases.iter().map(|r| (r.label.as_str(), r.source.to_string())).collect(),
            releases_disagree: releases_disagree(&copy.releases),
            zones: copy.zone_count,
            fingerprint: fp,
            note: copy.note.as_deref(),
            is_reference,
            matches_reference: fp.zip(reference_fp).map(|(a, b)| a == b),
            label_differs,
            partial: false,
            problems: copy.problems.len(),
        });
        let (Some(ds), Some(r)) = (&copy.tzdb, reference) else { continue };
        let partial = ds.zones().len() * 2 < r.zones().len();
        copies.last_mut().unwrap().partial = partial;
        let mut diff = if is_reference || fp == reference_fp {
            TzdbDiff { window, now, compared: ds.zones().len(), identical: ds.zones().len(), diffs: Vec::new() }
        } else {
            compare_tzdbs(ds, r, &opts, None)
        };
        if partial {
            diff.diffs.retain(|d| !(d.severity == DifferenceSeverity::Missing && d.only_in == Some(Side::Right)));
        }
        let mut reported: Vec<ZoneDiff> =
            diff.diffs.iter().filter(|d| cli.all_zones || is_in_use(d, &in_use_names)).cloned().collect();
        // A zone in use that a full copy lacks fails to load, whatever the reference has.
        if !partial {
            for zone in in_use_names.iter().filter(|z| !ds.zones().contains_key(*z)) {
                if reported.iter().any(|d| d.name == *zone) {
                    continue;
                }
                let alias = known::aliases(zone).into_iter().find(|a| ds.zones().contains_key(*a));
                let missing = ZoneDiff {
                    name: zone.clone(),
                    severity: DifferenceSeverity::Missing,
                    only_in: None,
                    counterpart: None,
                    note: Some(match alias {
                        Some(a) => format!("in use, but not in this copy, which has it as {a}"),
                        None => "in use, but not in this copy".into(),
                    }),
                    divergences: Vec::new(),
                };
                diff.diffs.push(missing.clone());
                reported.push(missing);
            }
        }
        let coverage = partial.then(|| Coverage {
            zones: ds.zones().len(),
            reference_zones: r.zones().len(),
            names: (ds.zones().len() <= COVERAGE_NAMES).then(|| ds.zones().keys().cloned().collect()),
            lacks_in_use: in_use_names.iter().filter(|z| !ds.zones().contains_key(*z)).cloned().collect(),
        });
        if diff.diffs.is_empty() && coverage.is_none() {
            continue;
        }
        if cli.strict_partial && coverage.as_ref().is_some_and(|c| !c.lacks_in_use.is_empty()) {
            failed = true;
        }
        diff.diffs.sort_by(|x, y| (x.severity, &x.name).cmp(&(y.severity, &y.name)));
        reported.sort_by(|x, y| (x.severity, &x.name).cmp(&(y.severity, &y.name)));
        let counts = DifferenceSeverity::ALL.iter().map(|&c| (c, diff.count(c))).filter(|(_, n)| *n > 0).collect();
        if threshold.is_some_and(|t| reported.iter().any(|d| d.severity <= t)) {
            failed = true;
        }
        findings.push(Finding { copy: &copy.location, is_reference, partial: coverage, counts, reported, diff });
    }

    let report = Report {
        scanned,
        files_seen: scan.files_seen,
        unreadable: scan.unreadable,
        window_start: window.start.date(),
        window_end: window.end.date(),
        now,
        reference: reference_name,
        reference_version: reference_release,
        in_use: &in_use,
        notes: &notes,
        copies,
        findings,
    };
    match cli.format {
        Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        Format::Text => print!("{}", text(&report, &cli, &in_use_names, reference)),
    }
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

/// A zone counts as in use under its own name or a name it was renamed from or to.
fn is_in_use(d: &ZoneDiff, in_use: &[String]) -> bool {
    in_use.iter().any(|u| *u == d.name || d.counterpart.as_deref() == Some(u))
}

/// The scanned system's /usr/share/zoneinfo, else the tree with the most zones (ties
/// broken by the latest release label).
fn pick_reference(scan: &Scan) -> Option<usize> {
    let readable = || scan.copies.iter().enumerate().filter(|(_, c)| c.tzdb.is_some());
    readable()
        .find(|(_, c)| c.location == "/usr/share/zoneinfo")
        .or_else(|| readable().max_by_key(|(_, c)| (c.zone_count, c.releases.first().map(|r| r.label.clone()))))
        .map(|(i, _)| i)
}

fn text(r: &Report, cli: &Cli, in_use: &[String], reference: Option<&TzdbInstance>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "tzscan: {} ({} files, {} unreadable)", r.scanned, r.files_seen, r.unreadable);
    let _ = writeln!(out, "window {} to {}, now {}", r.window_start, r.window_end, r.now);
    match (&r.reference, r.reference_version) {
        (Some(name), Some(v)) => {
            let _ = writeln!(out, "reference: {name} (tzdata {v})");
        }
        (Some(name), None) => {
            let _ = writeln!(out, "reference: {name} (no release label)");
        }
        (None, _) => {
            let _ = writeln!(out, "reference: none (no readable tz data found)");
        }
    }

    out.push_str("\nZones in use:\n");
    if r.in_use.is_empty() {
        out.push_str("  none found (use --zone to name some)\n");
    }
    for u in r.in_use {
        let missing = reference.is_some_and(|d| !d.zones().contains_key(&u.zone));
        let _ = writeln!(
            out,
            "  {}{}  ({})",
            u.zone,
            if missing { " [not in reference]" } else { "" },
            u.sources.join("; ")
        );
    }
    for n in r.notes {
        let _ = writeln!(out, "  note: {n}");
    }

    let distinct =
        r.copies.iter().filter_map(|c| c.fingerprint.as_ref()).collect::<std::collections::BTreeSet<_>>().len();
    let _ = writeln!(out, "\nCopies found: {} ({} distinct readable contents)", r.copies.len(), distinct);
    let loc_w = r.copies.iter().map(|c| c.location.len()).max().unwrap_or(0).min(70);
    for c in &r.copies {
        let status = if c.is_reference {
            "reference".to_string()
        } else {
            match c.matches_reference {
                Some(true) => "same as reference".into(),
                Some(false) if c.partial => "partial; see findings".into(),
                Some(false) => "differs".into(),
                None if c.label_differs => format!("{}; release differs from reference", c.note.unwrap_or("")),
                None => c.note.unwrap_or("").to_string(),
            }
        };
        let status = if c.releases_disagree {
            let labels: Vec<String> = c.releases.iter().map(|(l, src)| format!("{l} ({src})")).collect();
            format!("{status}; release labels disagree: {}", labels.join(", "))
        } else {
            status
        };
        let short = c.fingerprint.map(|f| f.short());
        let content: &dyn std::fmt::Display = match &short {
            Some(s) => s,
            None => &"-",
        };
        let _ = writeln!(
            out,
            "  {:<loc_w$}  {:<8} {:<8} {:>4} zones  {:<12}  {}",
            c.location,
            c.kind.label(),
            c.version.unwrap_or("?"),
            c.zones,
            content,
            status,
        );
    }

    if r.findings.is_empty() {
        out.push_str("\nNo readable copy differs from the reference, and every zone in use is present.\n");
        return out;
    }
    out.push_str("\nFindings:\n");
    let through = if cli.all { DifferenceSeverity::Metadata } else { DifferenceSeverity::Recent };
    for f in &r.findings {
        if f.is_reference {
            let _ = writeln!(out, "\n{} (the reference): {}", f.copy, render::severity_counts(&f.diff));
        } else {
            let _ = writeln!(out, "\n{} vs reference: {}", f.copy, render::severity_counts(&f.diff));
        }
        if let Some(c) = &f.partial {
            let _ = write!(out, "  partial copy: {} of the reference's {} zones", c.zones, c.reference_zones);
            match &c.names {
                Some(names) => {
                    let _ = writeln!(out, " ({})", names.join(", "));
                }
                None => out.push('\n'),
            }
            if !c.lacks_in_use.is_empty() {
                let _ = writeln!(
                    out,
                    "  lacks zones in use: {}{}",
                    c.lacks_in_use.join(", "),
                    if cli.strict_partial { "" } else { " (not failing; see --strict-partial)" }
                );
            }
        }
        let mut shown = f.diff.clone();
        shown.diffs = f.reported.clone();
        if shown.diffs.is_empty() {
            let _ = writeln!(out, "  zones in use: no differences");
        } else {
            if !cli.all_zones {
                let _ = writeln!(out, "  zones in use:");
            }
            render::zone_diffs(&mut out, &shown, "this copy", "reference", through, cli.max_intervals);
        }
        if !cli.all_zones {
            let others: Vec<&ZoneDiff> = f.diff.diffs.iter().filter(|d| !is_in_use(d, in_use)).collect();
            let mut parts: Vec<String> = [
                DifferenceSeverity::Current,
                DifferenceSeverity::Future,
                DifferenceSeverity::Limit2038,
                DifferenceSeverity::Renamed,
            ]
            .iter()
            .filter_map(|&c| match others.iter().filter(|d| d.severity == c).count() {
                0 => None,
                n => Some(format!("{n} {c}")),
            })
            .collect();
            for (side, label) in [(Side::Left, "only in this copy"), (Side::Right, "only in reference")] {
                let n = others
                    .iter()
                    .filter(|d| d.severity == DifferenceSeverity::Missing && d.only_in == Some(side))
                    .count();
                if n > 0 {
                    parts.push(format!("{n} {label}"));
                }
            }
            if !parts.is_empty() {
                let _ = writeln!(out, "  other zones: {} (use --all-zones)", parts.join(", "));
            }
        }
    }
    out
}
