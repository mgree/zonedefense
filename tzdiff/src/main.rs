//! tzdiff: compare two copies of time zone data and classify the differences.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use itertools::Itertools as _;
use serde::Serialize;
use thiserror::Error;
use tzdata_compare::{DifferenceSeverity, Options, Side, TzdbDiff, UnknownSeverity, compare_tzdbs, render};
use tzdata_formats::source::{
    EntryError, LoadError, Loaded, Origin, ReleaseSource, TreeRoot, load_path, releases_disagree,
};
use tzdata_model::civil::parse_time;
use tzdata_model::{ContentHash, Timestamp, Window};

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
    /// First year of the comparison window, from -9999 to 9999.
    #[arg(long, default_value_t = 1970, allow_negative_numbers = true, value_parser = years())]
    from_year: i64,
    /// Year at which the comparison window ends (exclusive), from -9999 to 9999.
    #[arg(long, default_value_t = 2100, allow_negative_numbers = true, value_parser = years())]
    to_year: i64,
    /// Classify relative to this time instead of the clock: YYYY-MM-DD, an RFC 3339 UTC
    /// time, or Unix seconds.
    #[arg(long, allow_hyphen_values = true)]
    now: Option<String>,
    /// Past differences ending within this many years count as "recent".
    #[arg(long, default_value_t = 5, allow_negative_numbers = true)]
    recent_years: u32,
    /// Compare only this zone; repeatable to specify multiple zones of interest.
    #[arg(long = "zone", value_name = "NAME")]
    zones: Vec<String>,
    /// Specify the output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Exit 1 if any difference has one of these severities: current, future, limit-2038,
    /// missing, alias, recent, past, historical or metadata; or actionable (current
    /// through alias), any, or never. Repeatable, or separate with commas.
    #[arg(long, value_name = "SEVERITY", value_delimiter = ',', default_value = "actionable", value_parser = parse_fail_on)]
    fail_on: Vec<FailOn>,
    /// Show every severity, including past, historical and metadata.
    #[arg(long)]
    all: bool,
    /// Divergent intervals to show per zone in text output.
    #[arg(long, default_value_t = 3)]
    max_intervals: usize,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

/// The years the civil-date code is tested over.
fn years() -> clap::builder::RangedI64ValueParser {
    clap::value_parser!(i64).range(-9999..=9999)
}

/// One `--fail-on` item: a severity, or a named group of them.
#[derive(Clone, Copy)]
enum FailOn {
    Severity(DifferenceSeverity),
    Actionable,
    Any,
    Never,
}

fn parse_fail_on(s: &str) -> Result<FailOn, UnknownFailOn> {
    match s {
        "actionable" => Ok(FailOn::Actionable),
        "any" => Ok(FailOn::Any),
        "never" => Ok(FailOn::Never),
        _ => s.parse().map(FailOn::Severity).map_err(UnknownFailOn),
    }
}

/// A `--fail-on` value that is neither a severity nor a group.
#[derive(Debug, Error)]
struct UnknownFailOn(UnknownSeverity);

impl fmt::Display for UnknownFailOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let UnknownFailOn(unknown) = self;
        let severities = DifferenceSeverity::ALL.iter().format(", ");
        write!(f, "{unknown}; expected {severities}, actionable, any or never")
    }
}

impl FailOn {
    fn includes(self, severity: DifferenceSeverity) -> bool {
        match self {
            FailOn::Severity(s) => s == severity,
            FailOn::Actionable => severity <= DifferenceSeverity::Alias,
            FailOn::Any => true,
            FailOn::Never => false,
        }
    }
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
    #[error("--from-year {from} must be before --to-year {to}")]
    BadWindow { from: i64, to: i64 },
    #[error("cannot parse --now {0:?}: expected YYYY-MM-DD, YYYY-MM-DDTHH:MM:SSZ or Unix seconds")]
    BadNow(String),
    #[error("the system clock is set before 1970; pass --now")]
    ClockBeforeEpoch,
    #[error("cannot load the {side} copy: {source}")]
    Load {
        side: &'static str,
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
    let left = load_path(&cli.left, window).map_err(|source| Error::Load { side: "left", source })?;
    let right = load_path(&cli.right, window).map_err(|source| Error::Load { side: "right", source })?;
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

    let failed = diff.diffs.iter().any(|d| cli.fail_on.iter().any(|f| f.includes(d.severity)));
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
        for (side, s) in [("left", left), ("right", right)] {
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
            if !s.other_trees.is_empty() {
                let trees = s.other_trees.iter().format(", ");
                writeln!(f, "warning: {side} trees not compared: {trees}")?;
            }
        }
        let counts = render::SeverityCounts(d);
        let compared = render::Count(*compared, "zone");
        write!(f, "\n{compared} in both, {identical} identical")?;
        for (name, side) in [("left", Side::Left), ("right", Side::Right)] {
            let only = d.only_in(side);
            if only > 0 {
                write!(f, ", {only} only in {name}")?;
            }
        }
        writeln!(f, "; {counts}")?;
        let Cli { all, max_intervals, .. } = *self.cli;
        if !d.diffs.is_empty() {
            let through = if all { DifferenceSeverity::Metadata } else { DifferenceSeverity::Recent };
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
