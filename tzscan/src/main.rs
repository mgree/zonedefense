//! tzscan: find every copy of time zone data on a system, fingerprint each, and report
//! where copies disagree, zones in use first.

mod icu;
mod inuse;
mod queue;
mod sarif;
mod scan;
mod stream;
mod tree;
mod walk;

use std::collections::HashSet;
use std::fmt::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{ArgGroup, Parser, ValueEnum};
use itertools::Itertools as _;
use serde::Serialize;
use thiserror::Error;
use tzdata_cli::{ArgsError, CompareArgs};
use tzdata_compare::{DifferenceSeverity, Presence, Side, TzdbDiff, ZoneDiff, compare_tzdbs, render};
use tzdata_formats::path::{Escaped, RawPath};
use tzdata_formats::source::{EntryError, LoadError, Loaded, Release, ReleaseSource, load_path, releases_disagree};
use tzdata_model::civil::UtcDate;
use tzdata_model::{ContentHash, Timestamp, TzdbInstance};

use crate::inuse::InUse;
use crate::scan::{CopyKind, CopyNote, Scan, TzdataCopy};
use crate::stream::{StreamError, Tool};
use crate::tree::{TreePath, Unreadable};
use crate::walk::SkippedMount;

/// Find every copy of time zone data on a system and report where copies disagree.
///
/// Scans a directory tree (by default the running system's root), a tar, or a container
/// image from a registry, the Docker daemon or podman. Tars and images are streamed, not
/// unpacked to disk. Each copy is fingerprinted by content, and each copy whose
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
#[command(version, group(ArgGroup::new("source").args(["root", "tar", "registry", "docker", "podman"])))]
struct Cli {
    /// Directory to scan as a filesystem root (default /).
    root: Option<PathBuf>,
    /// Tar to scan, or - for standard input: a root filesystem (such as `crane export`
    /// output) or an image archive of layers (`docker save`, `podman save`), gzipped or
    /// not.
    #[arg(long, value_name = "FILE")]
    tar: Option<PathBuf>,
    /// Image in a registry to scan, streamed with `crane export`.
    #[arg(long, value_name = "REF")]
    registry: Option<String>,
    /// Image in the local Docker daemon to scan, streamed with `docker save`.
    #[arg(long, value_name = "REF")]
    docker: Option<String>,
    /// Image in local podman storage to scan, streamed with `podman save`.
    #[arg(long, value_name = "REF")]
    podman: Option<String>,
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
    /// Walk mounts of this filesystem type, which a directory scan skips by default
    /// (tmpfs, network filesystems, and the kernel's proc, sysfs and the like);
    /// repeatable.
    #[arg(long, value_name = "TYPE")]
    include_fs: Vec<String>,
    /// Threads reading a directory scan [default: twice the cores, from 4 to 32].
    #[arg(long, value_name = "N")]
    jobs: Option<std::num::NonZeroUsize>,
    /// Fail if a partial copy lacks a zone in use.
    #[arg(long)]
    strict_partial: bool,
    /// Specify the output format: text, or SARIF 2.1.0 (JSON), which holds everything
    /// the scan found.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Print how long each phase took to standard error, for finding bottlenecks.
    #[arg(long, hide = true)]
    timings: bool,
    #[command(flatten)]
    args: CompareArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Sarif,
}

/// How long each phase of a run took, printed to standard error with `--timings`.
struct Timings {
    enabled: bool,
    last: Instant,
}

impl Timings {
    fn new(enabled: bool) -> Self {
        Timings { enabled, last: Instant::now() }
    }

    /// Print how long the phase that just ended took.
    fn done(&mut self, phase: &str) {
        let now = Instant::now();
        if self.enabled {
            let took = now - self.last;
            eprintln!("tzscan: {phase}: {took:.3?}");
        }
        self.last = now;
    }
}

/// What was scanned.
enum Scanned {
    Dir(PathBuf),
    Tar(PathBuf),
    Image(Tool, String),
}

impl fmt::Display for Scanned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Scanned::Dir(dir) => {
                let dir = Escaped::path(dir);
                write!(f, "{dir}")
            }
            Scanned::Tar(tar) if tar == Path::new("-") => f.write_str("tar from standard input"),
            Scanned::Tar(tar) => {
                let tar = Escaped::path(tar);
                write!(f, "tar {tar}")
            }
            Scanned::Image(tool, image) => write!(f, "image {image} ({tool})"),
        }
    }
}

/// A copy of time zone data: SARIF artifact properties.
#[derive(Serialize)]
struct CopyReport<'a> {
    location: &'a RawPath,
    kind: CopyKind,
    /// The most trusted release label.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    /// Every release label found, most trusted first.
    releases: Vec<ReleaseReport<'a>>,
    /// Whether the labels name different releases, as after a partial upgrade.
    releases_disagree: bool,
    zones: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<ContentHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<CopyNote>,
    is_reference: bool,
    /// Same content as the reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    matches_reference: Option<bool>,
    /// The copy's release label differs from the reference's, for copies whose content
    /// is not compared yet.
    label_differs: bool,
    /// Under half the reference's zones; see [`Coverage`].
    partial: bool,
    /// Entries that looked like zones but couldn't be read: SARIF results of their own.
    #[serde(skip)]
    problems: Vec<ProblemReport<'a>>,
}

/// A release label and where it was found.
#[derive(Serialize)]
struct ReleaseReport<'a> {
    label: &'a str,
    #[serde(serialize_with = "tzdata_cli::sarif::display")]
    source: &'a ReleaseSource,
}

impl<'a> ReleaseReport<'a> {
    fn new(Release { label, source }: &'a Release) -> Self {
        ReleaseReport { label, source }
    }
}

struct ProblemReport<'a> {
    name: &'a str,
    error: &'a EntryError,
}

/// A file or directory that couldn't be read, so the scan may have missed what it holds.
struct UnreadableReport<'a> {
    path: &'a TreePath,
    error: &'a Unreadable,
}

/// How many directories of unreadable paths text output lists.
const UNREADABLE_SHOWN: usize = 10;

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

struct Finding<'a> {
    copy: &'a RawPath,
    /// The copy's index among the copies.
    index: usize,
    is_reference: bool,
    partial: Option<Coverage>,
    counts: Vec<(DifferenceSeverity, usize)>,
    /// Differences in zones in use (every zone with --all-zones).
    reported: Vec<ZoneDiff>,
    diff: TzdbDiff,
}

struct Report<'a> {
    scanned: Scanned,
    files_seen: u64,
    unreadable: Vec<UnreadableReport<'a>>,
    /// Mounts below the root that a directory scan didn't walk.
    skipped_mounts: &'a [SkippedMount],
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
    #[error(transparent)]
    Args(#[from] ArgsError),
    #[error("cannot open the scan root {path}: {source}")]
    Root {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot load the reference: {0}")]
    Reference(#[source] LoadError),
    #[error(transparent)]
    Stream(#[from] StreamError),
    #[error("cannot write the report: {0}")]
    Write(#[source] std::io::Error),
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(Error::Write(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => {
            ExitCode::from(tzdata_cli::BROKEN_PIPE_STATUS)
        }
        Err(e) => {
            eprintln!("tzscan: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Error> {
    let mut timings = Timings::new(cli.timings);
    let window = cli.args.window()?;
    let opts = cli.args.options()?;
    let now = opts.now;

    // Excluded paths as the tree sees them: absolute within the root.
    let excludes: Vec<TreePath> = cli.exclude.iter().map(|x| TreePath::new(x.as_os_str().as_bytes())).collect();
    let mut notes = Vec::new();
    if let Err(e) = walk::raise_open_file_limit() {
        notes.push(e.to_string());
    }
    let mut skipped_mounts = Vec::new();
    let image =
        |tool, reference: &String| (stream::from_tool(tool, reference), Scanned::Image(tool, reference.clone()));
    let (tree, scanned, live) = if let Some(tar) = &cli.tar {
        (stream::from_path(tar)?, Scanned::Tar(tar.clone()), false)
    } else if let Some(reference) = &cli.registry {
        let (tree, scanned) = image(Tool::CraneExport, reference);
        (tree?, scanned, false)
    } else if let Some(reference) = &cli.docker {
        let (tree, scanned) = image(Tool::DockerSave, reference);
        (tree?, scanned, false)
    } else if let Some(reference) = &cli.podman {
        let (tree, scanned) = image(Tool::PodmanSave, reference);
        (tree?, scanned, false)
    } else {
        let root = cli.root.clone().unwrap_or_else(|| PathBuf::from("/"));
        let root = root.canonicalize().map_err(|source| Error::Root { path: root.clone(), source })?;
        match walk::skipped_mounts(&root, &cli.include_fs) {
            Ok(mounts) => skipped_mounts = mounts,
            Err(e) => notes.push(format!("cannot read the mount table, so no mounts were skipped: {e}")),
        }
        let mut skip: HashSet<TreePath> = excludes.iter().cloned().collect();
        skip.extend(skipped_mounts.iter().map(|m| m.tree_path.clone()));
        let tree = walk::walk(&root, &skip, cli.jobs.unwrap_or_else(walk::default_jobs));
        let live = root == *"/";
        (tree, Scanned::Dir(root), live)
    };
    timings.done("read");
    let mut tree = tree;
    tree.exclude(&excludes);
    let scan = scan::scan(&tree, window);
    timings.done("scan");

    let external_reference = match &cli.reference {
        Some(p) => Some(load_path(p, window).map_err(Error::Reference)?),
        None => None,
    };
    if let (Some(p), Some(Loaded { broken: Some(e), .. })) = (&cli.reference, &external_reference) {
        let p = Escaped::path(p);
        notes.push(format!(
            "the reference {p} is a tar archive that breaks off ({e}); only its zones before that were compared"
        ));
    }
    timings.done("load the reference");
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
        (Some(p), _) => Some(Escaped::path(p).to_string()),
        (None, Some(i)) => Some(scan.copies[i].location.to_string()),
        _ => None,
    };

    // The reference's copy first, when it is one: the name a file is found by is the first
    // copy's.
    let (first, others): (Vec<_>, Vec<_>) =
        scan.copies.iter().enumerate().partition(|(i, _)| Some(*i) == reference_idx);
    let copies: Vec<&TzdataCopy> = first.into_iter().chain(others).map(|(_, c)| c).collect();
    let identify = inuse::Identify { copies: &copies, reference };
    let (in_use, in_use_notes) = inuse::detect(&tree, live, identify, &scan.configured, &cli.zones);
    notes.extend(in_use_notes.iter().map(ToString::to_string));
    let in_use_names: Vec<String> = in_use.iter().map(|u| u.zone.clone()).collect();
    // The zones in use and those of the same content as one found by content: any could
    // be the one, so a difference in any is reported.
    let in_use_or_alias: Vec<String> =
        in_use.iter().flat_map(|u| [&u.zone].into_iter().chain(&u.aliases)).cloned().collect();
    let reference_fp = reference.map(|r| r.fingerprint());

    let mut copies = Vec::new();
    let mut findings = Vec::new();
    let mut failed = false;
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
            releases: copy.releases.iter().map(ReleaseReport::new).collect(),
            releases_disagree: releases_disagree(&copy.releases),
            zones: copy.zone_count,
            fingerprint: fp,
            note: copy.note,
            is_reference,
            matches_reference: fp.zip(reference_fp).map(|(a, b)| a == b),
            label_differs,
            partial: false,
            problems: copy.problems.iter().map(|p| ProblemReport { name: &p.name, error: &p.error }).collect(),
        });
        let (Some(ds), Some(r)) = (&copy.tzdb, reference) else { continue };
        let partial = ds.zones().len() * 2 < r.zones().len();
        copies.last_mut().unwrap().partial = partial;
        let mut diff = if is_reference || fp == reference_fp {
            TzdbDiff {
                window,
                now,
                compared: ds.zones().len(),
                identical: ds.zones().len(),
                diffs: Vec::new(),
                defaults: Vec::new(),
            }
        } else {
            compare_tzdbs(r, ds, &opts, None)
        };
        if partial {
            diff.diffs.retain(|d| d.alone_in() != Some(Side::Reference));
        }
        let mut reported: Vec<ZoneDiff> =
            diff.diffs.iter().filter(|d| cli.all_zones || is_in_use(d, &in_use_or_alias)).cloned().collect();
        // A zone in use that a full copy lacks fails to load, whatever the reference has.
        if !partial {
            for zone in in_use_names.iter().filter(|z| !ds.zones().contains_key(*z)) {
                if reported.iter().any(|d| d.name == *zone) {
                    continue;
                }
                let missing = ZoneDiff::neither(zone, r, ds);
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
        if reported.iter().any(|d| cli.args.fails(d.severity)) {
            failed = true;
        }
        findings.push(Finding {
            copy: &copy.location,
            index: i,
            is_reference,
            partial: coverage,
            counts,
            reported,
            diff,
        });
    }

    timings.done("compare");
    let report = Report {
        scanned,
        files_seen: tree.files_seen,
        unreadable: tree.unreadable.iter().map(|(path, error)| UnreadableReport { path, error }).collect(),
        skipped_mounts: &skipped_mounts,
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
        Format::Sarif => tzdata_cli::print_json(&sarif::log(&report, &cli)),
        Format::Text => tzdata_cli::print(text(&report, &cli, &in_use_or_alias, reference)),
    }
    .map_err(Error::Write)?;
    timings.done("report");
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

/// A zone counts as in use under its own name or an alias the other copy has.
fn is_in_use(d: &ZoneDiff, in_use: &[String]) -> bool {
    let counterpart = match &d.presence {
        Presence::Aliased { counterpart, .. } => Some(counterpart),
        _ => None,
    };
    in_use.iter().any(|u| *u == d.name || counterpart == Some(u))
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
    let _ = writeln!(out, "tzscan: {} ({} files, {} unreadable)", r.scanned, r.files_seen, r.unreadable.len());
    if !r.unreadable.is_empty() {
        // By directory, most first: which parts of the system the scan couldn't see.
        let by_dir = r.unreadable.iter().counts_by(|u| u.path.parent());
        let by_dir: Vec<(TreePath, usize)> =
            by_dir.into_iter().sorted_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0))).collect();
        let shown =
            by_dir.iter().take(UNREADABLE_SHOWN).format_with(", ", |(dir, n), f| f(&format_args!("{dir} ({n})")));
        let _ = write!(out, "unreadable, by directory: {shown}");
        if by_dir.len() > UNREADABLE_SHOWN {
            let more = by_dir.len() - UNREADABLE_SHOWN;
            let _ = write!(out, ", and {more} more directories");
        }
        let _ = writeln!(out, " (see --format sarif)");
    }
    if !r.skipped_mounts.is_empty() {
        let mounts = r
            .skipped_mounts
            .iter()
            .format_with(", ", |SkippedMount { path, fs_type, .. }, f| f(&format_args!("{path} ({fs_type})")));
        let _ = writeln!(out, "skipped mounts: {mounts} (see --include-fs)");
    }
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
    for InUse { zone, aliases, sources } in r.in_use {
        let missing = reference.is_some_and(|d| !d.zones().contains_key(zone));
        let missing = if missing { " [not in reference]" } else { "" };
        let aliases = if aliases.is_empty() { String::new() } else { format!(" [or {}]", aliases.join(", ")) };
        let sources = sources.iter().join("; ");
        let _ = writeln!(out, "  {zone}{missing}{aliases}  ({sources})");
    }
    for n in r.notes {
        let _ = writeln!(out, "  note: {n}");
    }

    let distinct =
        r.copies.iter().filter_map(|c| c.fingerprint.as_ref()).collect::<std::collections::BTreeSet<_>>().len();
    let _ = writeln!(out, "\nCopies found: {} ({} distinct readable contents)", r.copies.len(), distinct);
    let loc_w = r.copies.iter().map(|c| c.location.to_string().chars().count()).max().unwrap_or(0).min(70);
    for c in &r.copies {
        let status = if c.is_reference {
            "reference".to_string()
        } else {
            match c.matches_reference {
                Some(true) => "same as reference".into(),
                Some(false) if c.partial => "partial; see findings".into(),
                Some(false) => "differs".into(),
                None => match (c.note, c.label_differs) {
                    (Some(note), true) => format!("{note}; release differs from reference"),
                    (None, true) => "release differs from reference".into(),
                    (Some(note), false) => note.to_string(),
                    (None, false) => String::new(),
                },
            }
        };
        let status = if c.releases_disagree {
            let labels: Vec<String> = c.releases.iter().map(|r| format!("{} ({})", r.label, r.source)).collect();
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
            c.kind,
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
    let through = cli.args.detail_through();
    for f in &r.findings {
        if f.is_reference {
            let _ = writeln!(out, "\n{} (the reference): {}", f.copy, render::SeverityCounts(&f.diff));
        } else {
            let _ = writeln!(out, "\n{} vs reference: {}", f.copy, render::SeverityCounts(&f.diff));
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
            let sides = render::Sides { reference: "reference", copy: "this copy" };
            let zones = render::ZoneDiffs {
                diff: &shown,
                sides,
                detail_through: through,
                max_intervals: cli.args.max_intervals,
            };
            let _ = write!(out, "{zones}");
        }
        if !cli.all_zones {
            let others: Vec<&ZoneDiff> = f.diff.diffs.iter().filter(|d| !is_in_use(d, in_use)).collect();
            let mut parts: Vec<String> = [
                DifferenceSeverity::Current,
                DifferenceSeverity::Future,
                DifferenceSeverity::Limit2038,
                DifferenceSeverity::Alias,
            ]
            .iter()
            .filter_map(|&c| match others.iter().filter(|d| d.severity == c).count() {
                0 => None,
                n => Some(format!("{n} {c}")),
            })
            .collect();
            for (side, label) in [(Side::Copy, "only in this copy"), (Side::Reference, "only in reference")] {
                let n = others.iter().filter(|d| d.alone_in() == Some(side)).count();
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
