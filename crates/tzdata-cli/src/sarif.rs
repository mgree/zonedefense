//! Reports as SARIF 2.1.0, the OASIS standard for the results of analysis tools: what
//! code-scanning services and container scanners read. This module has the parts of the
//! format both tools write, and how both report a difference in a zone: one rule per
//! severity, a result per zone, located at the copy that differs from the reference.
//!
//! Each tool says what its artifacts, results, invocation and run carry as properties,
//! so the types here take those as parameters.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::Serialize;
use tzdata_compare::{DifferenceSeverity, Options, TzdbDiff, ZoneDiff, render};

const SCHEMA: &str = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// A SARIF log of one run. `A`, `R`, `I` and `P` are the properties of its artifacts,
/// results, invocation and run.
#[derive(Serialize)]
pub struct Log<A, R, I, P> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run<A, R, I, P>; 1],
}

impl<A, R, I, P> Log<A, R, I, P> {
    pub fn new(run: Run<A, R, I, P>) -> Self {
        Log { schema: SCHEMA, version: "2.1.0", runs: [run] }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Run<A, R, I, P> {
    pub tool: Tool,
    /// Bases that artifact URIs are relative to, by id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub original_uri_base_ids: BTreeMap<&'static str, ArtifactLocation>,
    pub invocations: [Invocation<I>; 1],
    pub artifacts: Vec<Artifact<A>>,
    pub results: Vec<SarifResult<R>>,
    pub properties: P,
}

#[derive(Serialize)]
pub struct Tool {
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
pub enum Level {
    Error,
    Warning,
    Note,
}

#[derive(Clone, Serialize)]
pub struct Message {
    text: String,
}

impl Message {
    pub fn new(text: impl Into<String>) -> Self {
        Message { text: text.into() }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Invocation<I> {
    pub execution_successful: bool,
    pub tool_execution_notifications: Vec<Notification>,
    pub properties: I,
}

/// Something about the run rather than a finding, such as a path that couldn't be read.
#[derive(Serialize)]
pub struct Notification {
    level: Level,
    message: Message,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<Location>,
    descriptor: Descriptor,
}

impl Notification {
    /// A notification with the descriptor `id`, such as `unreadable` or `note`.
    pub fn new(id: &'static str, level: Level, message: impl Into<String>, locations: Vec<Location>) -> Self {
        Notification { level, message: Message::new(message), locations, descriptor: Descriptor { id } }
    }
}

#[derive(Serialize)]
struct Descriptor {
    id: &'static str,
}

#[derive(Serialize)]
pub struct Artifact<A> {
    pub location: ArtifactLocation,
    pub properties: A,
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactLocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri_base_id: Option<&'static str>,
    /// The artifact's index in the run's artifacts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<Message>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    physical_location: PhysicalLocation,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    logical_locations: Vec<LogicalLocation>,
}

impl Location {
    /// At `artifact`, and within it, at `logical`, such as a zone.
    pub fn new(artifact: ArtifactLocation, logical: Option<LogicalLocation>) -> Self {
        Location {
            physical_location: PhysicalLocation { artifact_location: artifact },
            logical_locations: logical.into_iter().collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhysicalLocation {
    artifact_location: ArtifactLocation,
}

#[derive(Serialize)]
pub struct LogicalLocation {
    name: String,
    kind: &'static str,
}

impl LogicalLocation {
    pub fn zone(name: &str) -> Self {
        LogicalLocation { name: name.to_string(), kind: "zone" }
    }

    /// A default, such as `localtime` or `posixrules`.
    pub fn default_zone(name: &str) -> Self {
        LogicalLocation { name: name.to_string(), kind: "default" }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult<R> {
    rule_id: String,
    rule_index: usize,
    level: Level,
    message: Message,
    locations: [Location; 1],
    /// Identifies the same finding across runs, for services that track them.
    partial_fingerprints: BTreeMap<String, String>,
    properties: R,
}

/// A tool's rules: one per severity of difference, then its own.
pub struct Rules {
    rules: Vec<Rule>,
}

/// A rule, as a result names it: its id, and its index among the tool's rules. Only
/// [`Rules`] makes one, so a result can only name a rule there is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleId {
    id: String,
    index: usize,
}

impl Rules {
    /// The difference rules, described for a comparison with `opts`, then `others`: each
    /// an id, a description and a level. Returns the rules, and the ids of `others`.
    pub fn new<const N: usize>(opts: &Options, others: [(&str, &str, Level); N]) -> (Self, [RuleId; N]) {
        let rule = |id: String, text: String, level| Rule {
            id,
            short_description: Message::new(text),
            default_configuration: Configuration { level },
        };
        let differences = DifferenceSeverity::ALL
            .iter()
            .map(|&s| rule(difference_rule(s), DifferenceHelp(s, *opts).to_string(), quiet(s)));
        let mut rules: Vec<Rule> = differences.collect();
        let others = others.map(|(id, text, level)| {
            let index = rules.len();
            rules.push(rule(id.to_string(), text.to_string(), level));
            RuleId { id: id.to_string(), index }
        });
        (Rules { rules }, others)
    }

    /// The rule for differences of `severity`: the difference rules come first, in the
    /// order of [`DifferenceSeverity::ALL`], which is the order the severities are
    /// declared in.
    pub fn difference(severity: DifferenceSeverity) -> RuleId {
        RuleId { id: difference_rule(severity), index: severity as usize }
    }

    /// The tool's description in the log: its name, version and home, and these rules.
    pub fn into_tool(self, name: &'static str, version: &'static str, information_uri: &'static str) -> Tool {
        Tool { driver: Driver { name, version, information_uri, rules: self.rules } }
    }
}

/// The results of a run, as they are found.
pub struct Results<R> {
    tool: &'static str,
    results: Vec<SarifResult<R>>,
}

impl<R> Results<R> {
    /// Results of `tool`.
    pub fn new(tool: &'static str) -> Self {
        Results { tool, results: Vec::new() }
    }

    /// A finding of `rule`. `detail`, such as a zone, tells it apart from the rule's
    /// other findings at the same artifact, across runs.
    pub fn push(
        &mut self,
        rule: &RuleId,
        level: Level,
        message: impl Into<String>,
        location: Location,
        detail: &str,
        properties: R,
    ) {
        let Results { tool, results } = self;
        let RuleId { id, index } = rule;
        let uri = location.physical_location.artifact_location.uri.as_deref().unwrap_or_default();
        let fingerprint = BTreeMap::from([(format!("{tool}/v1"), format!("{id}:{uri}:{detail}"))]);
        results.push(SarifResult {
            rule_id: id.clone(),
            rule_index: *index,
            level,
            message: Message::new(message),
            locations: [location],
            partial_fingerprints: fingerprint,
            properties,
        });
    }

    pub fn into_vec(self) -> Vec<SarifResult<R>> {
        self.results
    }
}

/// What a difference rule's severity means, and the options that set the times it names.
struct DifferenceHelp(DifferenceSeverity, Options);

impl fmt::Display for DifferenceHelp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let DifferenceHelp(severity, opts) = self;
        let description = severity.description(opts);
        write!(f, "{description}")?;
        match severity {
            DifferenceSeverity::Current | DifferenceSeverity::Future => f.write_str(" (--now sets the time.)"),
            DifferenceSeverity::Recent | DifferenceSeverity::Past => {
                f.write_str(" (--now and --recent-years set these times.)")
            }
            DifferenceSeverity::Limit2038
            | DifferenceSeverity::Missing
            | DifferenceSeverity::Alias
            | DifferenceSeverity::Historical
            | DifferenceSeverity::Metadata => Ok(()),
        }
    }
}

/// The rule for differences of `severity`: `difference-current` and so on.
pub fn difference_rule(severity: DifferenceSeverity) -> String {
    format!("difference-{severity}")
}

/// The level of a difference: `error` if it fails the run, else as [`quiet`].
pub fn difference_level(severity: DifferenceSeverity, fails: bool) -> Level {
    if fails { Level::Error } else { quiet(severity) }
}

/// The level of a difference that doesn't fail the run: `warning` for the actionable
/// severities, `note` for the rest.
fn quiet(severity: DifferenceSeverity) -> Level {
    if severity <= DifferenceSeverity::Alias { Level::Warning } else { Level::Note }
}

/// One zone's difference in `copy`: a sentence, then its intervals as text output shows
/// them, with every severity, since SARIF has no `--all` to ask for more.
pub fn difference_message(
    copy: impl fmt::Display,
    d: &ZoneDiff,
    diff: &TzdbDiff,
    sides: render::Sides<'_>,
    max_intervals: usize,
) -> String {
    let TzdbDiff { window, now, compared, identical, .. } = *diff;
    let one = TzdbDiff { window, now, compared, identical, diffs: vec![d.clone()], defaults: Vec::new() };
    let zones = render::ZoneDiffs { diff: &one, sides, detail_through: DifferenceSeverity::Metadata, max_intervals };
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

/// Percent-encode everything but the bytes a URI path may hold as they are (RFC 3986).
/// `:` is encoded too, so that no relative path reads as a scheme.
pub fn encode(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=@/".contains(&b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").expect("writing to a String succeeds");
        }
    }
    out
}

/// A `file:` URI for an absolute path; a directory's ends in `/`, as a base must.
pub fn file_uri(path: &[u8], is_dir: bool) -> String {
    let path = encode(path);
    if is_dir && !path.ends_with('/') { format!("file://{path}/") } else { format!("file://{path}") }
}

/// Serialize a value as the text its `Display` gives.
pub fn display<T: fmt::Display, S: serde::Serializer>(value: &T, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_paths_as_uris() {
        assert_eq!(encode(b"usr/share/zoneinfo/America/Port-au-Prince"), "usr/share/zoneinfo/America/Port-au-Prince");
        assert_eq!(encode("srv/my app/caf\u{e9}/a:b#c?d%e".as_bytes()), "srv/my%20app/caf%C3%A9/a%3Ab%23c%3Fd%25e");
        assert_eq!(encode(b"zone\xffinfo"), "zone%FFinfo");
        assert_eq!(file_uri(b"/", true), "file:///");
        assert_eq!(file_uri(b"/mnt/root fs", true), "file:///mnt/root%20fs/");
        assert_eq!(file_uri(b"/x/zoneinfo.zip", false), "file:///x/zoneinfo.zip");
    }

    #[test]
    fn rule_ids_name_their_rules() {
        let opts = Options::new(tzdata_model::Timestamp::UNIX_EPOCH, 5);
        let (rules, [one, two]) = Rules::new(&opts, [("one", "One.", Level::Warning), ("two", "Two.", Level::Note)]);
        let ids: Vec<RuleId> =
            DifferenceSeverity::ALL.iter().map(|&s| Rules::difference(s)).chain([one, two]).collect();
        let named: Vec<(&str, usize)> = ids.iter().map(|RuleId { id, index }| (id.as_str(), *index)).collect();
        let listed: Vec<(&str, usize)> = rules.rules.iter().enumerate().map(|(i, r)| (r.id.as_str(), i)).collect();
        assert_eq!(named, listed);
        assert_eq!(listed.first(), Some(&("difference-current", 0)));
        assert_eq!(listed.last(), Some(&("two", DifferenceSeverity::ALL.len() + 1)));
    }
}
