//! The report as SARIF 2.1.0, the OASIS standard for the results of analysis tools: what
//! code-scanning services and container scanners read.
//!
//! - Each copy of time zone data is an artifact. Its details (kind, release labels,
//!   zones, fingerprint, how it compares to the reference) are the artifact's
//!   properties.
//! - Each finding is a result, located at its copy:
//!   - a difference in a zone, one rule per severity
//!   - a partial copy lacking a zone in use
//!   - release labels that disagree
//!   - a release label that differs from the reference's, for a copy whose contents
//!     aren't compared yet
//!   - an entry that looks like a zone but can't be read
//!
//!   A result's level is `error` if it fails the run (`--fail-on`, `--strict-partial`),
//!   otherwise `warning` or `note`.
//! - Paths that couldn't be read, and notes about the settings that name zones, are
//!   notifications of the run's invocation.
//!
//! Paths are URIs relative to `SCANROOT`: the scanned directory, or for a tar or image, a
//! base with a description but no URI.

use std::collections::BTreeMap;

use itertools::Itertools as _;
use serde::Serialize;
use tzdata_cli::sarif::{
    self, Artifact, ArtifactLocation, Invocation, Level, Location, LogicalLocation, Message, Notification, Results,
    RuleId, Rules, Run,
};
use tzdata_compare::{DifferenceSeverity, Options, ZoneDiff, render};
use tzdata_formats::source::EntryError;
use tzdata_model::Timestamp;
use tzdata_model::civil::UtcDate;

use crate::inuse::InUse;
use crate::walk::SkippedMount;
use crate::{Cli, CopyReport, Coverage, Finding, ProblemReport, ReleaseReport, Report, Scanned, UnreadableReport};
use tzdata_formats::path::RawPath;

const SCANROOT: &str = "SCANROOT";

pub type Log<'a> = sarif::Log<&'a CopyReport<'a>, ResultProperties<'a>, InvocationProperties<'a>, RunProperties<'a>>;

/// What was scanned and how: the parts of the report about the run itself.
#[derive(Serialize)]
pub struct InvocationProperties<'a> {
    #[serde(serialize_with = "sarif::display")]
    scanned: &'a Scanned,
    files_seen: u64,
    /// Mounts below the root that a directory scan didn't walk.
    skipped_mounts: &'a [SkippedMount],
    window_start: UtcDate,
    window_end: UtcDate,
    now: Timestamp,
}

/// The details of a result, by kind.
#[derive(Serialize)]
#[serde(untagged)]
pub enum ResultProperties<'a> {
    Difference {
        difference: &'a ZoneDiff,
    },
    Partial {
        coverage: &'a Coverage,
    },
    Releases {
        releases: &'a [ReleaseReport<'a>],
    },
    Problem {
        name: &'a str,
        #[serde(serialize_with = "sarif::display")]
        error: &'a EntryError,
    },
}

/// The reference and the zones in use: what every result is judged against.
#[derive(Serialize)]
pub struct RunProperties<'a> {
    reference: Option<&'a RawPath>,
    reference_version: Option<&'a str>,
    in_use: &'a [InUse],
    /// The differences each compared copy has, by severity, reported or not.
    counts: BTreeMap<&'a RawPath, BTreeMap<DifferenceSeverity, usize>>,
}

/// The rules besides the difference rules.
const PARTIAL: &str = "partial-copy-lacks-zone-in-use";
const LABELS_DISAGREE: &str = "release-labels-disagree";
const RELEASE_DIFFERS: &str = "release-differs-from-reference";
const UNREADABLE_ZONE: &str = "unreadable-zone";

/// The rules, and the ids of the partial-copy, labels-disagree, release-differs and
/// unreadable-zone rules.
fn rules(opts: &Options) -> (Rules, [RuleId; 4]) {
    Rules::new(
        opts,
        [
            (
                PARTIAL,
                "A copy with under half the reference's zones lacks a zone in use; whatever loads zones from it can't find that one.",
                Level::Warning,
            ),
            (
                LABELS_DISAGREE,
                "A copy's release labels name different releases, as after a partial upgrade.",
                Level::Warning,
            ),
            (
                RELEASE_DIFFERS,
                "A copy whose contents tzscan doesn't compare yet is labeled with a release other than the reference's.",
                Level::Warning,
            ),
            (UNREADABLE_ZONE, "An entry of a copy looks like a zone but can't be read.", Level::Warning),
        ],
    )
}

/// A path within the scanned root as a URI relative to it: percent-encoded, without the
/// leading `/`.
fn relative_uri(path: &[u8]) -> String {
    sarif::encode(path.strip_prefix(b"/").unwrap_or(path))
}

/// The scanned root as a URI base: a `file:` URI for a directory; for a tar or image,
/// only a description.
fn scan_root(scanned: &Scanned) -> ArtifactLocation {
    let uri = match scanned {
        Scanned::Dir(dir) => Some(sarif::file_uri(dir, true)),
        Scanned::Tar(_) | Scanned::Image(..) => None,
    };
    ArtifactLocation { uri, description: Some(Message::new(scanned.to_string())), ..ArtifactLocation::default() }
}

/// Where a copy is: the file it is, or is in.
fn copy_location(artifact: &[u8], index: usize) -> ArtifactLocation {
    ArtifactLocation {
        uri: Some(relative_uri(artifact)),
        uri_base_id: Some(SCANROOT),
        index: Some(index),
        description: None,
    }
}

fn at_copy(artifact: &[u8], index: usize, zone: Option<&str>) -> Location {
    Location::new(copy_location(artifact, index), zone.map(LogicalLocation::zone))
}

fn at_path(path: &[u8]) -> Location {
    let artifact =
        ArtifactLocation { uri: Some(relative_uri(path)), uri_base_id: Some(SCANROOT), ..ArtifactLocation::default() };
    Location::new(artifact, None)
}

const SIDES: render::Sides<'static> = render::Sides { reference: "reference", copy: "this copy" };

pub fn log<'a>(report: &'a Report<'a>, cli: &Cli) -> Log<'a> {
    let (rules, [partial, labels_disagree, release_differs, unreadable_zone]) =
        rules(&Options::new(report.now, cli.args.recent_years));
    let mut results = Results::new("tzscan");

    for f in &report.findings {
        let Finding { copy, artifact, index: i, .. } = f;
        let i = *i;
        for d in &f.reported {
            let level = sarif::difference_level(d.severity, cli.args.fails(d.severity));
            let message = sarif::difference_message(copy, d, &f.diff, SIDES, cli.args.max_intervals);
            let properties = ResultProperties::Difference { difference: d };
            results.push(
                &Rules::difference(d.severity),
                level,
                message,
                at_copy(artifact, i, Some(&d.name)),
                &d.name,
                properties,
            );
        }
        if let Some(coverage) = &f.partial {
            for zone in &coverage.lacks_in_use {
                let level = if cli.strict_partial { Level::Error } else { Level::Warning };
                let (zones, reference_zones) = (coverage.zones, coverage.reference_zones);
                let message = format!(
                    "{copy} is a partial copy ({zones} of the reference's {reference_zones} zones) and lacks {zone}, a zone in use"
                );
                let properties = ResultProperties::Partial { coverage };
                results.push(&partial, level, message, at_copy(artifact, i, Some(zone)), zone, properties);
            }
        }
    }
    for (i, c) in report.copies.iter().enumerate() {
        let CopyReport { location: copy, artifact, .. } = c;
        if c.releases_disagree {
            let labels = c
                .releases
                .iter()
                .format_with(", ", |ReleaseReport { label, source }, f| f(&format_args!("{label} ({source})")));
            let message = format!("{copy}: release labels disagree: {labels}");
            let properties = ResultProperties::Releases { releases: &c.releases };
            results.push(&labels_disagree, Level::Warning, message, at_copy(artifact, i, None), "", properties);
        }
        if c.label_differs {
            let version = c.version.unwrap_or("?");
            let reference = report.reference.and_then(|r| r.release).unwrap_or("?");
            let message = format!(
                "{copy} is labeled tzdata {version}, the reference {reference}; its contents aren't compared yet"
            );
            let properties = ResultProperties::Releases { releases: &c.releases };
            results.push(&release_differs, Level::Warning, message, at_copy(artifact, i, None), "", properties);
        }
        for &ProblemReport { name, error } in &c.problems {
            let message = format!("{copy}: {name}: {error}");
            let properties = ResultProperties::Problem { name, error };
            let location = at_copy(artifact, i, Some(name));
            results.push(&unreadable_zone, Level::Warning, message, location, name, properties);
        }
    }
    let results = results.into_vec();

    let mut notifications: Vec<Notification> = report
        .unreadable
        .iter()
        .map(|&UnreadableReport { path, error }| {
            let message = format!("cannot read {path}: {error}");
            Notification::new("unreadable", Level::Warning, message, vec![at_path(path)])
        })
        .collect();
    notifications
        .extend(report.notes.iter().map(|n| Notification::new("note", Level::Note, n.to_string(), Vec::new())));

    let artifacts = report
        .copies
        .iter()
        .enumerate()
        .map(|(i, c)| Artifact {
            location: ArtifactLocation { index: None, ..copy_location(c.artifact, i) },
            properties: c,
        })
        .collect();
    let counts = report.findings.iter().map(|f| (f.copy, f.counts.iter().copied().collect())).collect();

    sarif::Log::new(Run {
        tool: rules.into_tool("tzscan", env!("CARGO_PKG_VERSION"), env!("CARGO_PKG_REPOSITORY")),
        original_uri_base_ids: BTreeMap::from([(SCANROOT, scan_root(&report.scanned))]),
        invocations: [Invocation {
            execution_successful: true,
            tool_execution_notifications: notifications,
            properties: InvocationProperties {
                scanned: &report.scanned,
                files_seen: report.files_seen,
                skipped_mounts: report.skipped_mounts,
                window_start: report.window_start,
                window_end: report.window_end,
                now: report.now,
            },
        }],
        artifacts,
        results,
        properties: RunProperties {
            reference: report.reference.map(|r| r.name),
            reference_version: report.reference.and_then(|r| r.release),
            in_use: report.in_use,
            counts,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_paths_relative_to_the_root() {
        assert_eq!(
            relative_uri(b"/usr/share/zoneinfo/America/Port-au-Prince"),
            "usr/share/zoneinfo/America/Port-au-Prince"
        );
        assert_eq!(relative_uri(b"/srv/a:b"), "srv/a%3Ab");
        assert_eq!(relative_uri(b"/srv/bad\xff"), "srv/bad%FF");
    }
}
