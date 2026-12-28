//! tzdiff: compare two copies of time zone data and classify the differences.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use itertools::Itertools as _;
use serde::Serialize;
use thiserror::Error;
use tzdata_cli::{ArgsError, CompareArgs};
use tzdata_compare::{DifferenceSeverity, Side, TzdbDiff, compare_tzdbs, render};
use tzdata_formats::source::{
    EntryError, LoadError, Loaded, Origin, ReleaseSource, TarError, TreeRoot, load_path, releases_disagree,
};
use tzdata_model::ContentHash;

/// Compare two copies of time zone data in canonical form and classify the differences.
///
/// Each source may be a zoneinfo directory, a zip or tar(.gz) archive of TZif files
/// (such as Go's zoneinfo.zip or dateutil's tarball), or a single TZif file. Zones are
/// expanded over a common window, so fat and slim TZif files, and leap-second "right"
/// files, compare equal when they describe the same times.
///
/// Exit status: 0 if no difference reaches --fail-on, 1 if one does, 2 on error.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// The first copy (called "left" in the report).
    left: PathBuf,
    /// The second copy (called "right" in the report).
    right: PathBuf,
    /// Compare only this zone; repeatable to specify multiple zones of interest.
    #[arg(long = "zone", value_name = "NAME")]
    zones: Vec<String>,
    /// Specify the output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    #[command(flatten)]
    args: CompareArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Serialize)]
struct SourceSummary<'a> {
    /// The path as given, lossily converted to UTF-8.
    #[serde(serialize_with = "lossy_path")]
    path: &'a Path,
    #[serde(serialize_with = "display")]
    description: &'a Origin,
    /// Every release label found, most trusted first.
    releases: Vec<ReleaseLabel<'a>>,
    /// Whether the labels name different releases, as after a partial upgrade.
    releases_disagree: bool,
    zones: usize,
    fingerprint: ContentHash,
    /// Entries that could not be read.
    problems: Vec<Unreadable<'a>>,
    /// Why a tar archive could not be read to its end: only the zones before the break
    /// were compared.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "display_some")]
    broken: Option<&'a TarError>,
    /// An archive's other zoneinfo trees, by root, which weren't compared; `""` is its
    /// top level.
    other_trees: &'a [TreeRoot],
}

#[derive(Serialize)]
struct ReleaseLabel<'a> {
    label: &'a str,
    /// Where it was found, such as `tzdata.zi`.
    #[serde(serialize_with = "display")]
    source: &'a ReleaseSource,
}

#[derive(Serialize)]
struct Unreadable<'a> {
    name: &'a str,
    #[serde(serialize_with = "display")]
    reason: &'a EntryError,
}

/// Serialize a value as the string its `Display` gives.
fn display<T: fmt::Display, S: serde::Serializer>(value: &T, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(value)
}

fn display_some<T: fmt::Display, S: serde::Serializer>(value: &Option<T>, s: S) -> Result<S::Ok, S::Error> {
    let value = value.as_ref().expect("skipped when None");
    s.collect_str(value)
}

fn lossy_path<S: serde::Serializer>(path: &&Path, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&path.display())
}

impl<'a> SourceSummary<'a> {
    fn new(path: &'a Path, l: &'a Loaded) -> Self {
        SourceSummary {
            path,
            description: &l.origin,
            releases: l.releases.iter().map(|r| ReleaseLabel { label: &r.label, source: &r.source }).collect(),
            releases_disagree: releases_disagree(&l.releases),
            zones: l.tzdb.zones().len(),
            fingerprint: l.tzdb.fingerprint(),
            problems: l.problems.iter().map(|p| Unreadable { name: &p.name, reason: &p.error }).collect(),
            broken: l.broken.as_ref(),
            other_trees: l.origin.other_trees(),
        }
    }
}

/// One line: what was read, its release label, its zone count and its content hash.
impl fmt::Display for SourceSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let SourceSummary { description, releases, zones, fingerprint, .. } = self;
        let content = fingerprint.short();
        write!(f, "{description}; ")?;
        match releases.first() {
            Some(ReleaseLabel { label, source }) => write!(f, "tzdata {label} (from {source})")?,
            None => write!(f, "no release label")?,
        }
        let zones = render::Count(*zones, "zone");
        write!(f, "; {zones}; content {content}")
    }
}

#[derive(Serialize)]
struct Report<'a> {
    left: SourceSummary<'a>,
    right: SourceSummary<'a>,
    /// Zone differences by severity, most severe first.
    counts: BTreeMap<DifferenceSeverity, usize>,
    /// The comparison, with its window and the time it classified against.
    result: &'a TzdbDiff,
}

#[derive(Debug, Error)]
enum Error {
    #[error(transparent)]
    Args(#[from] ArgsError),
    #[error("cannot load the {} copy: {source}", SIDES.name(*side))]
    Load {
        side: Side,
        #[source]
        source: LoadError,
    },
    #[error("cannot write the JSON report: {0}")]
    Json(#[from] serde_json::Error),
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("tzdiff: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Error> {
    let window = cli.args.window()?;
    let opts = cli.args.options()?;
    let left = load_path(&cli.left, window).map_err(|source| Error::Load { side: Side::Left, source })?;
    let right = load_path(&cli.right, window).map_err(|source| Error::Load { side: Side::Right, source })?;
    let only = (!cli.zones.is_empty()).then_some(cli.zones.as_slice());
    let diff = compare_tzdbs(&left.tzdb, &right.tzdb, &opts, only);

    let report = Report {
        left: SourceSummary::new(&cli.left, &left),
        right: SourceSummary::new(&cli.right, &right),
        counts: DifferenceSeverity::ALL.iter().map(|&c| (c, diff.count(c))).filter(|(_, n)| *n > 0).collect(),
        result: &diff,
    };
    match cli.format {
        Format::Json => {
            let json = serde_json::to_string_pretty(&report)?;
            println!("{json}");
        }
        Format::Text => {
            let text = Text { report: &report, cli: &cli };
            print!("{text}");
        }
    }

    let failed = diff.diffs.iter().any(|d| cli.args.fails(d.severity));
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

const SIDES: render::Sides<'static> = render::Sides { left: "left", right: "right" };

/// The text report.
struct Text<'a> {
    report: &'a Report<'a>,
    cli: &'a Cli,
}

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Report { left, right, result: d, .. } = self.report;
        let TzdbDiff { window, now, compared, identical, .. } = d;
        let (start, end) = (window.start.date(), window.end.date());
        writeln!(f, "left:  {left}")?;
        writeln!(f, "right: {right}")?;
        writeln!(f, "window {start} to {end}, now {now}")?;
        for (side, s) in [(Side::Left, left), (Side::Right, right)] {
            let side = SIDES.name(side);
            if s.releases_disagree {
                let labels = s
                    .releases
                    .iter()
                    .format_with(", ", |ReleaseLabel { label, source }, f| f(&format_args!("{label} ({source})")));
                writeln!(f, "warning: {side} release labels disagree: {labels}")?;
            }
            for Unreadable { name, reason } in &s.problems {
                writeln!(f, "warning: {side} {name}: {reason}")?;
            }
            if let Some(e) = s.broken {
                writeln!(f, "warning: {side} tar archive: {e}; only the zones before that were compared")?;
            }
            if !s.other_trees.is_empty() {
                let trees = s.other_trees.iter().format(", ");
                writeln!(f, "warning: {side} trees not compared: {trees}")?;
            }
        }
        let counts = render::SeverityCounts(d);
        let compared = render::Count(*compared, "zone");
        write!(f, "\n{compared} in both, {identical} identical")?;
        for side in [Side::Left, Side::Right] {
            let (only, name) = (d.only_in(side), SIDES.name(side));
            if only > 0 {
                write!(f, ", {only} only in {name}")?;
            }
        }
        writeln!(f, "; {counts}")?;
        let CompareArgs { max_intervals, .. } = self.cli.args;
        if !d.diffs.is_empty() {
            let through = self.cli.args.detail_through();
            let zones = render::ZoneDiffs { diff: d, sides: SIDES, detail_through: through, max_intervals };
            write!(f, "\n{zones}")?;
        }
        if !d.defaults.is_empty() {
            let defaults = render::DefaultDiffs { diff: d, sides: SIDES, max_intervals };
            write!(f, "\n{defaults}")?;
        }
        Ok(())
    }
}
