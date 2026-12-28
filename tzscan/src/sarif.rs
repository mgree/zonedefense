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
use std::path::Path;

use serde::Serialize;
use tzdata_compare::{DifferenceSeverity, TzdbDiff, ZoneDiff, render};
use tzdata_formats::source::EntryError;
use tzdata_model::Timestamp;
use tzdata_model::civil::UtcDate;

use crate::inuse::InUse;
use crate::walk::SkippedMount;
use crate::{Cli, CopyReport, Coverage, ProblemReport, ReleaseReport, Report, Scanned};

const SCHEMA: &str = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
const SCANROOT: &str = "SCANROOT";

#[derive(Serialize)]
pub struct Log<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Run<'a> {
    tool: Tool,
    original_uri_base_ids: BTreeMap<&'static str, ArtifactLocation>,
    invocations: [Invocation<'a>; 1],
    artifacts: Vec<Artifact<'a>>,
    results: Vec<SarifResult<'a>>,
    properties: RunProperties<'a>,
}

#[derive(Serialize)]
struct Tool {
    driver: Driver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Driver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<Rule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    id: String,
    short_description: Message,
    default_configuration: Configuration,
}

#[derive(Serialize)]
struct Configuration {
    level: Level,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Error,
    Warning,
    Note,
}

#[derive(Serialize)]
struct Message {
    text: String,
}

impl Message {
    fn new(text: impl Into<String>) -> Self {
        Message { text: text.into() }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Invocation<'a> {
    execution_successful: bool,
    tool_execution_notifications: Vec<Notification>,
    properties: InvocationProperties<'a>,
}

/// What was scanned and how: the parts of the report about the run itself.
#[derive(Serialize)]
struct InvocationProperties<'a> {
    scanned: String,
    files_seen: u64,
    /// Mounts below the root that a directory scan didn't walk.
    skipped_mounts: &'a [SkippedMount],
    window_start: UtcDate,
    window_end: UtcDate,
    now: Timestamp,
}

#[derive(Serialize)]
struct Notification {
    level: Level,
    message: Message,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<Location>,
    descriptor: Descriptor,
}

#[derive(Serialize)]
struct Descriptor {
    id: &'static str,
}

#[derive(Serialize)]
struct Artifact<'a> {
    location: ArtifactLocation,
    properties: &'a CopyReport<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactLocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri_base_id: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<Message>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    physical_location: PhysicalLocation,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    logical_locations: Vec<LogicalLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhysicalLocation {
    artifact_location: ArtifactLocation,
}

#[derive(Serialize)]
struct LogicalLocation {
    name: String,
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: String,
    rule_index: usize,
    level: Level,
    message: Message,
    locations: [Location; 1],
    /// Identifies the same finding across runs, for services that track them.
    partial_fingerprints: BTreeMap<&'static str, String>,
    properties: ResultProperties<'a>,
}

/// The details of a result, by kind.
#[derive(Serialize)]
#[serde(untagged)]
enum ResultProperties<'a> {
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
        #[serde(serialize_with = "crate::display")]
        error: &'a EntryError,
    },
}

/// The reference and the zones in use: what every result is judged against.
#[derive(Serialize)]
struct RunProperties<'a> {
    reference: Option<&'a str>,
    reference_version: Option<&'a str>,
    in_use: &'a [InUse],
    /// The differences each compared copy has, by severity, reported or not.
    counts: BTreeMap<&'a str, BTreeMap<DifferenceSeverity, usize>>,
}

/// The rules, in order: one per severity of difference, then the others.
const PARTIAL: &str = "partial-copy-lacks-zone-in-use";
const LABELS_DISAGREE: &str = "release-labels-disagree";
const RELEASE_DIFFERS: &str = "release-differs-from-reference";
const UNREADABLE_ZONE: &str = "unreadable-zone";

fn difference_rule(severity: DifferenceSeverity) -> String {
    format!("difference-{severity}")
}

fn rules() -> Vec<Rule> {
    let rule = |id: String, text: &str, level| Rule {
        id,
        short_description: Message::new(text),
        default_configuration: Configuration { level },
    };
    let mut rules: Vec<Rule> =
        DifferenceSeverity::ALL.iter().map(|&s| rule(difference_rule(s), s.description(), severity_level(s))).collect();
    rules.extend([
        rule(
            PARTIAL.into(),
            "A copy with under half the reference's zones lacks a zone in use; whatever loads zones from it can't find that one.",
            Level::Warning,
        ),
        rule(
            LABELS_DISAGREE.into(),
            "A copy's release labels name different releases, as after a partial upgrade.",
            Level::Warning,
        ),
        rule(
            RELEASE_DIFFERS.into(),
            "A copy whose contents tzscan doesn't compare yet is labeled with a release other than the reference's.",
            Level::Warning,
        ),
        rule(UNREADABLE_ZONE.into(), "An entry of a copy looks like a zone but can't be read.", Level::Warning),
    ]);
    rules
}

fn rule_index(id: &str) -> usize {
    let others = [PARTIAL, LABELS_DISAGREE, RELEASE_DIFFERS, UNREADABLE_ZONE];
    match DifferenceSeverity::ALL.iter().position(|&s| difference_rule(s) == id) {
        Some(i) => i,
        None => DifferenceSeverity::ALL.len() + others.iter().position(|&o| o == id).expect("a known rule"),
    }
}

/// The level of a difference that doesn't fail the run.
fn severity_level(severity: DifferenceSeverity) -> Level {
    if severity <= DifferenceSeverity::Alias { Level::Warning } else { Level::Note }
}

/// A path within the scanned root as a URI relative to it: percent-encoded, without the
/// leading `/`.
fn relative_uri(path: &str) -> String {
    encode(path.trim_start_matches('/'))
}

/// Percent-encode everything but the characters a URI path may hold as they are
/// (RFC 3986). `:` is encoded too, so that no relative path reads as a scheme.
fn encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=@/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The scanned root as a URI base: a `file:` URI for a directory; for a tar or image,
/// only a description.
fn scan_root(scanned: &Scanned) -> ArtifactLocation {
    let uri = match scanned {
        Scanned::Dir(dir) => Some(dir_uri(dir)),
        Scanned::Tar(_) | Scanned::Image(..) => None,
    };
    ArtifactLocation { uri, uri_base_id: None, index: None, description: Some(Message::new(scanned.to_string())) }
}

fn dir_uri(dir: &Path) -> String {
    let path = encode(&dir.to_string_lossy());
    if path.ends_with('/') { format!("file://{path}") } else { format!("file://{path}/") }
}

/// Where a copy is: its archive, for a tree inside one (`archive!/tree`).
fn copy_location(location: &str, index: usize) -> ArtifactLocation {
    let file = location.split_once("!/").map_or(location, |(archive, _)| archive);
    ArtifactLocation {
        uri: Some(relative_uri(file)),
        uri_base_id: Some(SCANROOT),
        index: Some(index),
        description: None,
    }
}

fn at_copy(location: &str, index: usize, zone: Option<&str>) -> Location {
    Location {
        physical_location: PhysicalLocation { artifact_location: copy_location(location, index) },
        logical_locations: zone.map(|z| LogicalLocation { name: z.to_string(), kind: "zone" }).into_iter().collect(),
    }
}

fn at_path(path: &str) -> Location {
    let artifact_location =
        ArtifactLocation { uri: Some(relative_uri(path)), uri_base_id: Some(SCANROOT), index: None, description: None };
    Location { physical_location: PhysicalLocation { artifact_location }, logical_locations: Vec::new() }
}

fn fingerprint(rule: &str, location: &str, detail: &str) -> BTreeMap<&'static str, String> {
    BTreeMap::from([("tzscan/v1", format!("{rule}:{location}:{detail}"))])
}

/// One zone's difference in a copy: a sentence, then the intervals as text output shows
/// them.
fn difference_text(copy: &str, d: &ZoneDiff, diff: &TzdbDiff, cli: &Cli) -> String {
    let TzdbDiff { window, now, compared, identical, .. } = *diff;
    let one = TzdbDiff { window, now, compared, identical, diffs: vec![d.clone()], defaults: Vec::new() };
    let zones = render::ZoneDiffs {
        diff: &one,
        sides: render::Sides { left: "this copy", right: "reference" },
        // Every severity: SARIF has no --all to ask for more.
        detail_through: DifferenceSeverity::Metadata,
        max_intervals: cli.args.max_intervals,
    };
    let (zone, severity) = (&d.name, d.severity);
    let mut text = format!("{zone} in {copy} differs from the reference ({severity}).");
    for line in zones.to_string().lines() {
        // Each group's first line starts with the severity, said already.
        let line = line.trim_start();
        let line = line.strip_prefix(&severity.to_string()).map_or(line, str::trim_start);
        text.push('\n');
        text.push_str(line);
    }
    text
}

pub fn log<'a>(report: &'a Report<'a>, cli: &Cli) -> Log<'a> {
    let mut results = Vec::new();
    let mut result = |rule_id: String, level, message: String, location, detail: &str, properties| {
        let rule_index = rule_index(&rule_id);
        let Location { physical_location, .. } = &location;
        let uri = physical_location.artifact_location.uri.clone().unwrap_or_default();
        results.push(SarifResult {
            partial_fingerprints: fingerprint(&rule_id, &uri, detail),
            rule_id,
            rule_index,
            level,
            message: Message::new(message),
            locations: [location],
            properties,
        });
    };

    let index_of = |copy: &str| report.copies.iter().position(|c| c.location == copy).expect("a finding's copy");
    for f in &report.findings {
        let i = index_of(f.copy);
        for d in &f.reported {
            let level = if cli.args.fails(d.severity) { Level::Error } else { severity_level(d.severity) };
            let message = difference_text(f.copy, d, &f.diff, cli);
            let properties = ResultProperties::Difference { difference: d };
            result(difference_rule(d.severity), level, message, at_copy(f.copy, i, Some(&d.name)), &d.name, properties);
        }
        if let Some(coverage) = &f.partial {
            for zone in &coverage.lacks_in_use {
                let level = if cli.strict_partial { Level::Error } else { Level::Warning };
                let (zones, reference_zones) = (coverage.zones, coverage.reference_zones);
                let message = format!(
                    "{copy} is a partial copy ({zones} of the reference's {reference_zones} zones) and lacks {zone}, a zone in use",
                    copy = f.copy
                );
                let properties = ResultProperties::Partial { coverage };
                result(PARTIAL.into(), level, message, at_copy(f.copy, i, Some(zone)), zone, properties);
            }
        }
    }
    for (i, c) in report.copies.iter().enumerate() {
        if c.releases_disagree {
            let labels =
                c.releases.iter().map(|r| format!("{} ({})", r.label, r.source)).collect::<Vec<_>>().join(", ");
            let message = format!("{copy}: release labels disagree: {labels}", copy = c.location);
            let properties = ResultProperties::Releases { releases: &c.releases };
            result(LABELS_DISAGREE.into(), Level::Warning, message, at_copy(c.location, i, None), "", properties);
        }
        if c.label_differs {
            let version = c.version.unwrap_or("?");
            let reference = report.reference_version.unwrap_or("?");
            let message = format!(
                "{copy} is labeled tzdata {version}, the reference {reference}; its contents aren't compared yet",
                copy = c.location
            );
            let properties = ResultProperties::Releases { releases: &c.releases };
            result(RELEASE_DIFFERS.into(), Level::Warning, message, at_copy(c.location, i, None), "", properties);
        }
        for &ProblemReport { name, error } in &c.problems {
            let message = format!("{copy}: {name}: {error}", copy = c.location);
            let properties = ResultProperties::Problem { name, error };
            result(
                UNREADABLE_ZONE.into(),
                Level::Warning,
                message,
                at_copy(c.location, i, Some(name)),
                name,
                properties,
            );
        }
    }

    let mut notifications: Vec<Notification> = report
        .unreadable
        .iter()
        .map(|u| Notification {
            level: Level::Warning,
            message: Message::new(format!("cannot read {path}: {error}", path = u.path, error = u.error)),
            locations: vec![at_path(u.path)],
            descriptor: Descriptor { id: "unreadable" },
        })
        .collect();
    notifications.extend(report.notes.iter().map(|n| Notification {
        level: Level::Note,
        message: Message::new(n.clone()),
        locations: Vec::new(),
        descriptor: Descriptor { id: "note" },
    }));

    let artifacts = report
        .copies
        .iter()
        .enumerate()
        .map(|(i, c)| Artifact {
            location: ArtifactLocation { index: None, ..copy_location(c.location, i) },
            properties: c,
        })
        .collect();
    let counts = report.findings.iter().map(|f| (f.copy, f.counts.iter().copied().collect())).collect();

    Log {
        schema: SCHEMA,
        version: "2.1.0",
        runs: [Run {
            tool: Tool {
                driver: Driver {
                    name: "tzscan",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: env!("CARGO_PKG_REPOSITORY"),
                    rules: rules(),
                },
            },
            original_uri_base_ids: BTreeMap::from([(SCANROOT, scan_root(&report.scanned))]),
            invocations: [Invocation {
                execution_successful: true,
                tool_execution_notifications: notifications,
                properties: InvocationProperties {
                    scanned: report.scanned.to_string(),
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
                reference: report.reference.as_deref(),
                reference_version: report.reference_version,
                in_use: report.in_use,
                counts,
            },
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_paths_as_uris() {
        assert_eq!(
            relative_uri("/usr/share/zoneinfo/America/Port-au-Prince"),
            "usr/share/zoneinfo/America/Port-au-Prince"
        );
        assert_eq!(relative_uri("/srv/my app/caf\u{e9}/a:b#c?d%e"), "srv/my%20app/caf%C3%A9/a%3Ab%23c%3Fd%25e");
        assert_eq!(dir_uri(Path::new("/")), "file:///");
        assert_eq!(dir_uri(Path::new("/mnt/root fs")), "file:///mnt/root%20fs/");
    }

    #[test]
    fn rules_are_indexed_in_order() {
        let rules = rules();
        for (i, r) in rules.iter().enumerate() {
            assert_eq!(rule_index(&r.id), i, "{}", r.id);
        }
        assert_eq!(rules[0].id, "difference-current");
        assert_eq!(rules.last().map(|r| r.id.as_str()), Some(UNREADABLE_ZONE));
    }
}
