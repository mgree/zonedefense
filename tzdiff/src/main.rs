//! tzdiff: compare two copies of time zone data and classify the differences.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use serde::Serialize;
use thiserror::Error;
use tzdata_compare::{DifferenceSeverity, Options, TzdbDiff, UnknownSeverity, compare_tzdbs, render};
use tzdata_formats::source::{LoadError, Loaded, load_path, releases_disagree};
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

fn parse_fail_on(s: &str) -> Result<FailOn, String> {
    match s {
        "actionable" => Ok(FailOn::Actionable),
        "any" => Ok(FailOn::Any),
        "never" => Ok(FailOn::Never),
        _ => s.parse().map(FailOn::Severity).map_err(|e: UnknownSeverity| {
            let names: Vec<String> = DifferenceSeverity::ALL.iter().map(|s| s.to_string()).collect();
            format!("{e}; expected {}, actionable, any or never", names.join(", "))
        }),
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
    path: String,
    description: &'a str,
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
    other_trees: &'a [String],
}

#[derive(Serialize)]
struct ReleaseLabel<'a> {
    label: &'a str,
    /// Where it was found, such as `tzdata.zi`.
    source: String,
}

#[derive(Serialize)]
struct Unreadable<'a> {
    name: &'a str,
    reason: String,
}

impl<'a> SourceSummary<'a> {
    fn new(path: &Path, l: &'a Loaded) -> Self {
        SourceSummary {
            path: path.to_string_lossy().into_owned(),
            description: &l.description,
            releases: l
                .releases
                .iter()
                .map(|r| ReleaseLabel { label: &r.label, source: r.source.to_string() })
                .collect(),
            releases_disagree: releases_disagree(&l.releases),
            zones: l.tzdb.zones().len(),
            fingerprint: l.tzdb.fingerprint(),
            problems: l.problems.iter().map(|p| Unreadable { name: &p.name, reason: p.error.to_string() }).collect(),
            other_trees: &l.other_trees,
        }
    }

    fn line(&self) -> String {
        let version = match self.releases.first() {
            Some(r) => format!("tzdata {} (from {})", r.label, r.source),
            None => "no release label".into(),
        };
        format!("{}; {version}; {} zones; content {}", self.description, self.zones, self.fingerprint.short())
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
        Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        Format::Text => print!("{}", text(&report, &cli)),
    }

    let failed = diff.diffs.iter().any(|d| cli.fail_on.iter().any(|f| f.includes(d.severity)));
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

const SIDES: render::Sides<'static> = render::Sides { left: "left", right: "right" };

fn text(r: &Report, cli: &Cli) -> String {
    let d = r.result;
    let mut out = String::new();
    let _ = writeln!(out, "left:  {}", r.left.line());
    let _ = writeln!(out, "right: {}", r.right.line());
    let _ = writeln!(out, "window {} to {}, now {}", d.window.start.date(), d.window.end.date(), d.now);
    for (side, s) in [("left", &r.left), ("right", &r.right)] {
        if s.releases_disagree {
            let labels: Vec<String> = s.releases.iter().map(|r| format!("{} ({})", r.label, r.source)).collect();
            let _ = writeln!(out, "warning: {side} release labels disagree: {}", labels.join(", "));
        }
        for p in &s.problems {
            let _ = writeln!(out, "warning: {side} {}: {}", p.name, p.reason);
        }
        if !s.other_trees.is_empty() {
            let roots: Vec<String> = s
                .other_trees
                .iter()
                .map(|r| if r.is_empty() { "the top level".into() } else { format!("{r}/") })
                .collect();
            let _ = writeln!(out, "warning: {side} trees not compared: {}", roots.join(", "));
        }
    }
    let _ = writeln!(out, "\n{} zones in both, {} identical; {}", d.compared, d.identical, render::SeverityCounts(d));
    if !d.diffs.is_empty() {
        let through = if cli.all { DifferenceSeverity::Metadata } else { DifferenceSeverity::Recent };
        let zones =
            render::ZoneDiffs { diff: d, sides: SIDES, detail_through: through, max_intervals: cli.max_intervals };
        let _ = write!(out, "\n{zones}");
    }
    if !d.defaults.is_empty() {
        let _ = write!(out, "\n{}", render::DefaultDiffs { diff: d, sides: SIDES, max_intervals: cli.max_intervals });
    }
    out
}
