//! tzdiff: compare a copy of time zone data with a reference and classify the
//! differences.

use std::collections::BTreeMap;
use std::fmt;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use itertools::Itertools as _;
use serde::Serialize;
use thiserror::Error;
use tzdata_cli::sarif::{
    self, Artifact, ArtifactLocation, Invocation, Level, Location, LogicalLocation, Notification, Results, Rules, Run,
};
use tzdata_cli::{ArgsError, CompareArgs};
use tzdata_compare::{DifferenceSeverity, Options, Side, TzdbDiff, ZoneDiff, compare_tzdbs, render};
use tzdata_formats::path::RawPath;
use tzdata_formats::source::{EntryError, LoadError, Loaded, Origin, Release, TreeRoot, load_path, releases_disagree};
use tzdata_model::civil::UtcDate;
use tzdata_model::{ContentHash, Timestamp};

/// Compare a copy of time zone data with a reference, in canonical form, and classify
/// the differences.
///
/// Each may be a zoneinfo directory, a zip or tar(.gz) archive of TZif files (such as
/// Go's zoneinfo.zip or dateutil's tarball), or a single TZif file. Zones are expanded
/// over a common window, so fat and slim TZif files, and leap-second "right" files,
/// compare equal when they describe the same times.
///
/// Exit status: 0 if no difference reaches --fail-on, 1 if one does, 2 on error.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// The copy to judge the other by.
    #[arg(value_parser = tzdata_cli::raw_path())]
    reference: RawPath,
    /// The copy to judge.
    #[arg(value_parser = tzdata_cli::raw_path())]
    copy: RawPath,
    /// Compare only this zone; repeatable to specify multiple zones of interest.
    #[arg(long = "zone", value_name = "NAME")]
    zones: Vec<String>,
    /// Specify the output format: text, or SARIF 2.1.0, with each difference a result
    /// located at the copy.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    #[command(flatten)]
    args: CompareArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Sarif,
}

#[derive(Debug, Error)]
enum Error {
    #[error(transparent)]
    Args(#[from] ArgsError),
    #[error("cannot load the {}: {source}", SIDES.name(*side))]
    Load {
        side: Side,
        #[source]
        source: LoadError,
    },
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
            eprintln!("tzdiff: {e}");
            ExitCode::from(2)
        }
    }
}

const SIDES: render::Sides<'static> = render::Sides { reference: "reference", copy: "copy" };

/// What was loaded on one side.
struct Source<'a> {
    side: Side,
    path: &'a RawPath,
    loaded: Loaded,
}

impl Source<'_> {
    fn releases_disagree(&self) -> bool {
        releases_disagree(&self.loaded.releases)
    }
}

fn run(cli: Cli) -> Result<ExitCode, Error> {
    let window = cli.args.window()?;
    let opts = cli.args.options()?;
    let load = |side, path: &RawPath| load_path(path.as_path(), window).map_err(|source| Error::Load { side, source });
    let reference =
        Source { side: Side::Reference, path: &cli.reference, loaded: load(Side::Reference, &cli.reference)? };
    let copy = Source { side: Side::Copy, path: &cli.copy, loaded: load(Side::Copy, &cli.copy)? };
    let only = (!cli.zones.is_empty()).then_some(cli.zones.as_slice());
    let diff = compare_tzdbs(&reference.loaded.tzdb, &copy.loaded.tzdb, &opts, only);

    let sources = [&reference, &copy];
    match cli.format {
        Format::Sarif => tzdata_cli::print_json(&log(&sources, &diff, &cli)),
        Format::Text => tzdata_cli::print(Text { sources: &sources, diff: &diff, cli: &cli }),
    }
    .map_err(Error::Write)?;

    let failed = diff.diffs.iter().any(|d| cli.args.fails(d.severity));
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

/// One line about a source: what was read, its release label, its zone count and its
/// content hash.
struct Summary<'a>(&'a Loaded);

impl fmt::Display for Summary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Summary(Loaded { origin, releases, tzdb, .. }) = self;
        write!(f, "{origin}; ")?;
        match releases.first() {
            Some(Release { label, source }) => write!(f, "tzdata {label} (from {source})")?,
            None => write!(f, "no release label")?,
        }
        let zones = render::Count(tzdb.zones().len(), "zone");
        let content = tzdb.fingerprint().short();
        write!(f, "; {zones}; content {content}")
    }
}

/// A source's release labels, with where each was found: `2024a (+VERSION), 2026f
/// (tzdata.zi)`.
struct Labels<'a>(&'a [Release]);

impl fmt::Display for Labels<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Labels(releases) = self;
        let labels =
            releases.iter().format_with(", ", |Release { label, source }, f| f(&format_args!("{label} ({source})")));
        write!(f, "{labels}")
    }
}

/// The text report.
struct Text<'a> {
    sources: &'a [&'a Source<'a>; 2],
    diff: &'a TzdbDiff,
    cli: &'a Cli,
}

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Text { sources, diff: d, cli } = *self;
        let TzdbDiff { window, now, compared, identical, .. } = d;
        let (start, end) = (window.start.date(), window.end.date());
        for s in sources {
            let (side, summary) = (SIDES.name(s.side), Summary(&s.loaded));
            // `reference: ` and `copy:      `, aligned.
            let pad = "reference".len() - side.len();
            writeln!(f, "{side}:{blank:pad$} {summary}", blank = "")?;
        }
        writeln!(f, "window {start} to {end}, now {now}")?;
        for s in sources {
            let side = SIDES.name(s.side);
            let Loaded { releases, problems, broken, origin, .. } = &s.loaded;
            if s.releases_disagree() {
                let labels = Labels(releases);
                writeln!(f, "warning: the {side}'s release labels disagree: {labels}")?;
            }
            for p in problems {
                let (name, error) = (&p.name, &p.error);
                writeln!(f, "warning: the {side}'s {name}: {error}")?;
            }
            if let Some(e) = broken {
                writeln!(f, "warning: the {side}'s tar archive: {e}; only the zones before that were compared")?;
            }
            let other_trees = origin.other_trees();
            if !other_trees.is_empty() {
                let trees = other_trees.iter().format(", ");
                writeln!(f, "warning: the {side}'s trees not compared: {trees}")?;
            }
        }
        let counts = render::SeverityCounts(d);
        let compared = render::Count(*compared, "zone");
        write!(f, "\n{compared} in both, {identical} identical")?;
        for side in [Side::Copy, Side::Reference] {
            let (only, name) = (d.only_in(side), SIDES.name(side));
            if only > 0 {
                write!(f, ", {only} only in the {name}")?;
            }
        }
        writeln!(f, "; {counts}")?;
        let max_intervals = cli.args.max_intervals;
        if !d.diffs.is_empty() {
            let through = cli.args.detail_through();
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

/// What the SARIF log says about each source, as its artifact's properties.
#[derive(Serialize)]
struct SourceProperties<'a> {
    side: Side,
    /// What was read, such as `zoneinfo directory /usr/share/zoneinfo`.
    #[serde(serialize_with = "sarif::display")]
    description: &'a Origin,
    /// Every release label found, most trusted first.
    releases: Vec<ReleaseLabel<'a>>,
    /// Whether the labels name different releases, as after a partial upgrade.
    releases_disagree: bool,
    zones: usize,
    fingerprint: ContentHash,
    /// An archive's other zoneinfo trees, by root, which weren't compared; `""` is its
    /// top level.
    other_trees: &'a [TreeRoot],
}

#[derive(Serialize)]
struct ReleaseLabel<'a> {
    label: &'a str,
    /// Where it was found, such as `tzdata.zi`.
    #[serde(serialize_with = "sarif::display")]
    source: &'a tzdata_formats::source::ReleaseSource,
}

/// The details of a result, by kind.
#[derive(Serialize)]
#[serde(untagged)]
enum ResultProperties<'a> {
    Difference {
        difference: &'a ZoneDiff,
    },
    Releases {
        releases: Vec<ReleaseLabel<'a>>,
    },
    Problem {
        name: &'a str,
        #[serde(serialize_with = "sarif::display")]
        error: &'a EntryError,
    },
}

/// The time the differences were classified against, and the window compared.
#[derive(Serialize)]
struct InvocationProperties<'a> {
    window_start: UtcDate,
    window_end: UtcDate,
    now: Timestamp,
    /// The zones compared, if `--zone` named them; otherwise every zone.
    zones: &'a [String],
}

/// The comparison's totals.
#[derive(Serialize)]
struct RunProperties {
    /// Zones in both sources.
    compared: usize,
    /// Zones in both sources, the same in each.
    identical: usize,
    /// Zone differences by severity, most severe first.
    counts: BTreeMap<DifferenceSeverity, usize>,
}

type Log<'a> = sarif::Log<SourceProperties<'a>, ResultProperties<'a>, InvocationProperties<'a>, RunProperties>;

const LABELS_DISAGREE: &str = "release-labels-disagree";
const UNREADABLE_ZONE: &str = "unreadable-zone";

fn releases(loaded: &Loaded) -> Vec<ReleaseLabel<'_>> {
    loaded.releases.iter().map(|r| ReleaseLabel { label: &r.label, source: &r.source }).collect()
}

/// Where a source is: its path, made absolute, as a `file:` URI.
fn source_location(s: &Source<'_>) -> ArtifactLocation {
    // As given, should there be no working directory to make it absolute by.
    let path = std::path::absolute(s.path).map_or_else(|_| s.path.clone(), RawPath::from);
    let index = match s.side {
        Side::Reference => 0,
        Side::Copy => 1,
    };
    ArtifactLocation {
        uri: Some(sarif::file_uri(&path, path.as_path().is_dir())),
        index: Some(index),
        ..ArtifactLocation::default()
    }
}

fn log<'a>(sources: &'a [&'a Source<'a>; 2], diff: &'a TzdbDiff, cli: &'a Cli) -> Log<'a> {
    let opts = Options::new(diff.now, cli.args.recent_years);
    let (rules, [labels_disagree, unreadable_zone]) = Rules::new(
        &opts,
        [
            (
                LABELS_DISAGREE,
                "A source's release labels name different releases, as after a partial upgrade.",
                Level::Warning,
            ),
            (UNREADABLE_ZONE, "An entry of a source looks like a zone but can't be read.", Level::Warning),
        ],
    );
    let mut results = Results::new("tzdiff");
    let [_, copy] = sources;
    let copy_name = copy.path.to_string();

    // Differences, at the copy; differences in the defaults never fail the run.
    let zones = diff.diffs.iter().map(|d| (d, LogicalLocation::zone(&d.name), cli.args.fails(d.severity)));
    let defaults = diff.defaults.iter().map(|d| (d, LogicalLocation::default_zone(&d.name), false));
    for (d, logical, fails) in zones.chain(defaults) {
        let level = sarif::difference_level(d.severity, fails);
        let message = sarif::difference_message(&copy_name, d, diff, SIDES, cli.args.max_intervals);
        let location = Location::new(source_location(copy), Some(logical));
        let properties = ResultProperties::Difference { difference: d };
        results.push(&Rules::difference(d.severity), level, message, location, &d.name, properties);
    }
    let mut notifications = Vec::new();
    for s in sources {
        let side = SIDES.name(s.side);
        if s.releases_disagree() {
            let labels = Labels(&s.loaded.releases);
            let message = format!("the {side}'s release labels disagree: {labels}");
            let location = Location::new(source_location(s), None);
            let properties = ResultProperties::Releases { releases: releases(&s.loaded) };
            results.push(&labels_disagree, Level::Warning, message, location, "", properties);
        }
        for p in &s.loaded.problems {
            let (name, error) = (p.name.as_str(), &p.error);
            let message = format!("the {side}'s {name}: {error}");
            let location = Location::new(source_location(s), Some(LogicalLocation::zone(name)));
            results.push(
                &unreadable_zone,
                Level::Warning,
                message,
                location,
                name,
                ResultProperties::Problem { name, error },
            );
        }
        if let Some(e) = &s.loaded.broken {
            let message =
                format!("the {side} is a tar archive that breaks off ({e}); only its zones before that were compared");
            let location = Location::new(source_location(s), None);
            notifications.push(Notification::new("broken-archive", Level::Warning, message, vec![location]));
        }
    }
    let results = results.into_vec();

    let artifacts = sources
        .iter()
        .map(|s| Artifact {
            location: ArtifactLocation { index: None, ..source_location(s) },
            properties: SourceProperties {
                side: s.side,
                description: &s.loaded.origin,
                releases: releases(&s.loaded),
                releases_disagree: s.releases_disagree(),
                zones: s.loaded.tzdb.zones().len(),
                fingerprint: s.loaded.tzdb.fingerprint(),
                other_trees: s.loaded.origin.other_trees(),
            },
        })
        .collect();
    sarif::Log::new(Run {
        tool: rules.into_tool("tzdiff", env!("CARGO_PKG_VERSION"), env!("CARGO_PKG_REPOSITORY")),
        original_uri_base_ids: BTreeMap::new(),
        invocations: [Invocation {
            execution_successful: true,
            tool_execution_notifications: notifications,
            properties: InvocationProperties {
                window_start: diff.window.start.date(),
                window_end: diff.window.end.date(),
                now: diff.now,
                zones: &cli.zones,
            },
        }],
        artifacts,
        results,
        properties: RunProperties {
            compared: diff.compared,
            identical: diff.identical,
            counts: DifferenceSeverity::ALL.iter().map(|&c| (c, diff.count(c))).filter(|(_, n)| *n > 0).collect(),
        },
    })
}
