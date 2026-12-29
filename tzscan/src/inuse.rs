//! Which zones the scanned system uses.

use std::collections::BTreeMap;
use std::fmt;

use itertools::Itertools as _;

use serde::{Serialize, Serializer};
use tzdata_formats::path::{RawPath, zone_name};
use tzdata_formats::tzif::{self, TzifError};
use tzdata_model::{PosixTz, RawZone, TzdbInstance};

use crate::scan::{Configured, ConfiguredZone, TzdataCopy};
use crate::tree::{self, File, Tree, TreePath};

#[derive(Clone, Debug, Serialize)]
pub struct InUse {
    pub zone: String,
    /// Zones with the same content, for a zone found by content: any could be the one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Every place that names the zone.
    pub sources: Vec<Source>,
}

/// A zone found in use, before those found more than once are merged.
#[derive(Debug)]
struct Found {
    zone: String,
    aliases: Vec<String>,
    source: Source,
}

impl Found {
    fn new(zone: impl Into<String>, source: Source) -> Found {
        Found { zone: zone.into(), aliases: Vec::new(), source }
    }
}

/// The zones of `tzdb` with `raw`'s content but `itself`, the most familiar name first,
/// and the others.
fn matching(tzdb: &TzdbInstance, raw: &RawZone, itself: impl Fn(&str) -> bool) -> Option<(String, Vec<String>)> {
    let hash = raw.expand(tzdb.window()).content_hash();
    let mut names = tzdb.zones_matching(hash).into_iter().filter(|name| !itself(name)).map(str::to_string);
    Some((names.next()?, names.collect()))
}

/// Where a zone in use is named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A link on the way from `/etc/localtime`, or the file `TZ` names, names the zone.
    Link(Chain),
    /// The file the chain ends at has the zone's contents.
    Content {
        chain: Chain,
        matched: Matched,
    },
    /// The chain ends at a file that isn't TZif: programs use UTC.
    NotTzif(Chain),
    /// The chain names no zone and ends at no TZif file: programs use UTC.
    NoTzif(Chain),
    EtcTimezone,
    SysconfigClock,
    Tz,
    /// `TZ` is set and empty: programs use UTC.
    EmptyTz,
    Configured(Configured),
    CommandLine,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Link(chain) => write!(f, "{chain}"),
            Source::Content { chain, matched } => write!(f, "{chain} (same content in {matched})"),
            Source::NotTzif(chain) => write!(f, "{chain} is not a TZif file, so programs use UTC"),
            Source::NoTzif(chain) => write!(f, "{chain} names no zone and ends at no TZif file, so programs use UTC"),
            Source::EtcTimezone => f.write_str("/etc/timezone"),
            Source::SysconfigClock => f.write_str("/etc/sysconfig/clock ZONE"),
            Source::Tz => f.write_str("TZ"),
            Source::EmptyTz => f.write_str("TZ is empty, so programs use UTC"),
            Source::Configured(configured) => write!(f, "{configured}"),
            Source::CommandLine => f.write_str("--zone"),
        }
    }
}

impl Serialize for Source {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// Where a file was found to have a zone's contents: in copies scanned, or else in the
/// reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Matched {
    Copies { first: RawPath, others: Vec<RawPath> },
    Reference,
}

impl fmt::Display for Matched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Matched::Copies { first, others } => match others.len() {
                0 => write!(f, "{first}"),
                1 => write!(f, "{first} and 1 other copy"),
                n => write!(f, "{first} and {n} other copies"),
            },
            Matched::Reference => f.write_str("the reference"),
        }
    }
}

/// A file that sets the zone: `/etc/localtime`, or one `TZ` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Start {
    Localtime,
    /// `TZ`'s path, as written.
    Tz(RawPath),
}

impl Start {
    fn path(&self) -> &[u8] {
        match self {
            Start::Localtime => b"/etc/localtime",
            Start::Tz(path) => path,
        }
    }
}

impl fmt::Display for Start {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Start::Localtime => f.write_str("/etc/localtime"),
            Start::Tz(path) => write!(f, "TZ={path}"),
        }
    }
}

/// A file that sets the zone, and the links followed from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub start: Start,
    pub links: Vec<TreePath>,
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Chain { start, links } = self;
        write!(f, "{start}")?;
        links.iter().try_for_each(|link| write!(f, " -> {link}"))
    }
}

/// A setting that names no zone tzscan can tell.
#[derive(Clone, Debug)]
pub enum Note {
    TooManyLinks(Start),
    NoMatch(Chain),
    NoReference(Chain),
    BadTzif(Chain, TzifError),
    Unreadable(Chain),
    /// `TZ` is a POSIX rule.
    PosixRule(RawPath),
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::TooManyLinks(start) => write!(f, "{start}: more than {} links", tree::MAX_SYMLINKS),
            Note::NoMatch(chain) => write!(f, "{chain} matches no zone in the copies found or the reference"),
            Note::NoReference(chain) => {
                write!(f, "{chain} matches no zone in the copies found, and there is no reference to identify it")
            }
            Note::BadTzif(chain, e) => write!(f, "{chain}: {e}"),
            Note::Unreadable(chain) => write!(f, "{chain} could not be read, so the zone it sets is unknown"),
            Note::PosixRule(tz) => write!(f, "TZ={tz} is a POSIX rule, not a zone name"),
        }
    }
}

/// The zone name in a path such as `/usr/share/zoneinfo/posix/Europe/Kyiv`: what follows
/// the last `zoneinfo/`.
pub fn zone_from_path(p: &[u8]) -> Option<String> {
    const ZONEINFO: &[u8] = b"zoneinfo/";
    let mut last = None;
    let mut suffix = p;
    while let [_, tail @ ..] = suffix {
        if let Some(rest) = suffix.strip_prefix(ZONEINFO) {
            last = Some(rest);
        }
        suffix = tail;
    }
    let rest = last?;
    let rest = rest.strip_prefix(b"posix/").or_else(|| rest.strip_prefix(b"right/")).unwrap_or(rest);
    (!rest.is_empty()).then(|| zone_name(rest))
}

/// What identifies a file that sets the zone by its content: the copies scanned, then the
/// reference.
#[derive(Clone, Copy)]
pub struct Identify<'a> {
    /// The reference's copy first, when it is one: a file found by content is said to be
    /// like the first copy that has its content.
    pub copies: &'a [&'a TzdataCopy],
    pub reference: Option<&'a TzdbInstance>,
}

/// Collect zones named by `/etc/localtime`, `/etc/timezone`, `/etc/sysconfig/clock`,
/// `TZ` (for a live system), application configuration, and the command line. Returns
/// the zones and notes about settings that name no zone.
pub fn detect(
    tree: &Tree,
    live: bool,
    identify: Identify<'_>,
    configured: &[ConfiguredZone],
    extra: &[String],
) -> (Vec<InUse>, Vec<Note>) {
    let mut found: Vec<Found> = Vec::new();
    let mut notes = Vec::new();

    file_zone(tree, identify, Start::Localtime, &mut found, &mut notes);
    if let Some(text) = tree.text(b"/etc/timezone")
        && let Some(z) = text.lines().next().map(str::trim).filter(|z| !z.is_empty())
    {
        found.push(Found::new(z, Source::EtcTimezone));
    }
    if let Some(text) = tree.text(b"/etc/sysconfig/clock") {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("ZONE=") {
                found.push(Found::new(v.trim_matches(['"', '\'']), Source::SysconfigClock));
            }
        }
    }
    if live && let Some(tz) = std::env::var_os("TZ") {
        use std::os::unix::ffi::OsStrExt;
        tz_zone(tree, identify, tz.as_bytes(), &mut found, &mut notes);
    }
    for c in configured {
        found.push(Found::new(c.zone.clone(), Source::Configured(c.source.clone())));
    }
    for z in extra {
        found.push(Found::new(z.clone(), Source::CommandLine));
    }

    let mut by_zone: BTreeMap<String, (Vec<String>, Vec<Source>)> = BTreeMap::new();
    for Found { zone, aliases, source } in found {
        let (known, sources) = by_zone.entry(zone).or_default();
        for alias in aliases {
            if !known.contains(&alias) {
                known.push(alias);
            }
        }
        if !sources.contains(&source) {
            sources.push(source);
        }
    }
    let in_use = by_zone.into_iter().map(|(zone, (aliases, sources))| InUse { zone, aliases, sources }).collect();
    (in_use, notes)
}

/// The zone `TZ` names, as glibc reads it: empty is UTC; a leading `:` is dropped, and
/// nothing left means `/etc/localtime`; an absolute path is a file; otherwise a zone
/// name, or a POSIX rule.
fn tz_zone(tree: &Tree, identify: Identify<'_>, tz: &[u8], found: &mut Vec<Found>, notes: &mut Vec<Note>) {
    if tz.is_empty() {
        found.push(Found::new("UTC", Source::EmptyTz));
        return;
    }
    let name = tz.strip_prefix(b":").unwrap_or(tz);
    if name.is_empty() {
        return;
    }
    if let Some(z) = zone_from_path(name) {
        found.push(Found::new(z, Source::Tz));
    } else if name.starts_with(b"/") {
        file_zone(tree, identify, Start::Tz(name.into()), found, notes);
    } else if !std::str::from_utf8(name).is_ok_and(|rule| PosixTz::parse(rule).is_ok())
        || identify.reference.is_some_and(|r| r.zones().contains_key(&zone_name(name)))
    {
        found.push(Found::new(zone_name(name), Source::Tz));
    } else {
        notes.push(Note::PosixRule(tz.into()));
    }
}

/// The zone a file sets, `/etc/localtime` or one `TZ` names. It is usually a symlink,
/// perhaps by way of others, into a zoneinfo tree: the first link whose target names a
/// zone is the setting. Otherwise the file it ends at is identified by content: by the
/// zones of the same content in each copy scanned, which knows its own zones even when
/// they are out of date, or failing those, in the reference. When there is no TZif file
/// there, programs (glibc's and musl's) use UTC. A missing `/etc/localtime` sets nothing
/// here: other settings may.
fn file_zone(tree: &Tree, identify: Identify<'_>, start: Start, found: &mut Vec<Found>, notes: &mut Vec<Note>) {
    // Where the file is, should a directory on the way be a link itself.
    let Some(mut at) = tree.resolve_parent(start.path()) else {
        notes.push(Note::TooManyLinks(start));
        return;
    };
    let mut chain = Chain { start, links: Vec::new() };
    while let Some(target) = tree.symlinks.get(&at) {
        if chain.links.len() >= tree::MAX_SYMLINKS {
            notes.push(Note::TooManyLinks(chain.start));
            return;
        }
        let dir = at.parent();
        // As written, `..` taken by name; and resolved, every link followed before `..`.
        let written = dir.join(target);
        let raw = if target.starts_with(b"/") { target.to_vec() } else { [dir.as_bytes(), b"/", target].concat() };
        let Some(resolved) = tree.resolve_parent(&raw) else {
            notes.push(Note::TooManyLinks(chain.start));
            return;
        };
        if let Some(zone) = zone_from_path(&written).or_else(|| zone_from_path(&resolved)) {
            chain.links.push(written);
            found.push(Found::new(zone, Source::Link(chain)));
            return;
        }
        chain.links.push(resolved.clone());
        at = resolved;
    }
    match tree.files.get(&at).map(|f| &**f) {
        Some(File::Tzif(bytes)) => match tzif::parse_raw(bytes) {
            Ok(raw) => {
                let content = |matched| Source::Content { chain: chain.clone(), matched };
                // A file in a copy has its own name there, which names nothing.
                let in_copies: Vec<(&TzdataCopy, String, Vec<String>)> = identify
                    .copies
                    .iter()
                    .filter_map(|&c| {
                        let dir = TreePath::new(&c.location);
                        let (zone, aliases) = matching(c.tzdb.as_ref()?, &raw, |name| dir.join(name.as_bytes()) == at)?;
                        Some((c, zone, aliases))
                    })
                    .collect();
                let in_reference = identify.reference.and_then(|r| matching(r, &raw, |_| false));
                let [(first_copy, first, _), rest @ ..] = &in_copies[..] else {
                    match (identify.reference, in_reference) {
                        (None, _) => notes.push(Note::NoReference(chain)),
                        (Some(_), None) => notes.push(Note::NoMatch(chain)),
                        (Some(_), Some((zone, aliases))) => {
                            found.push(Found { zone, aliases, source: content(Matched::Reference) })
                        }
                    }
                    return;
                };
                // One name across the copies, which may be of different releases: the
                // reference's, when it has one of theirs.
                let names: Vec<&String> = in_copies
                    .iter()
                    .flat_map(|(_, zone, aliases)| std::iter::once(zone).chain(aliases))
                    .unique()
                    .collect();
                let zone = in_reference
                    .as_ref()
                    .and_then(|(zone, aliases)| std::iter::once(zone).chain(aliases).find(|n| names.contains(n)))
                    .unwrap_or(first)
                    .clone();
                let aliases: Vec<String> = names.into_iter().filter(|n| **n != zone).cloned().collect();
                let others = rest.iter().map(|(c, ..)| c.location.clone()).collect();
                let source = content(Matched::Copies { first: first_copy.location.clone(), others });
                found.push(Found { zone, aliases, source });
            }
            Err(e) => notes.push(Note::BadTzif(chain, e)),
        },
        Some(File::NotTzif) => found.push(Found::new("UTC", Source::NotTzif(chain))),
        // Whatever it is, it couldn't be read: unknown.
        _ if tree.unreadable.iter().any(|(p, _)| *p == at) => notes.push(Note::Unreadable(chain)),
        // Missing, a directory, or a file read as something else.
        _ if !chain.links.is_empty() || chain.start != Start::Localtime => {
            found.push(Found::new("UTC", Source::NoTzif(chain)))
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(zone_from_path(b"../usr/share/zoneinfo/America/New_York").as_deref(), Some("America/New_York"));
        assert_eq!(zone_from_path(b"/usr/share/zoneinfo/posix/UTC").as_deref(), Some("UTC"));
        assert_eq!(zone_from_path(b"/etc/foo"), None);
        assert_eq!(zone_from_path(b"/etc/zoneinfo/"), None);
        assert_eq!(zone_from_path(b"/a/zoneinfo/b/zoneinfo/Etc/bad\xff").as_deref(), Some(r"Etc/bad\xff"));
    }

    fn tree(links: &[(&str, &str)], files: &[(&str, File)]) -> Tree {
        let mut t = Tree::default();
        for (from, to) in links {
            t.symlinks.insert(TreePath::new(from.as_bytes()), (*to).into());
        }
        for (path, file) in files {
            let file = match file {
                File::Tzif(b) => File::Tzif(b.clone()),
                File::NotTzif => File::NotTzif,
                _ => unreachable!(),
            };
            t.files.insert(TreePath::new(path.as_bytes()), std::sync::Arc::new(file));
        }
        t
    }

    const NONE: Identify<'static> = Identify { copies: &[], reference: None };

    /// The one zone found, and where from; or the notes.
    fn one(found: Vec<Found>, notes: Vec<Note>) -> Result<(String, String), Vec<String>> {
        match (&found[..], &notes[..]) {
            ([Found { zone, aliases, source }], []) if aliases.is_empty() => Ok((zone.clone(), source.to_string())),
            ([], notes) => Err(notes.iter().map(Note::to_string).collect()),
            _ => panic!("{found:?} {notes:?}"),
        }
    }

    /// The zone `/etc/localtime` names, and where from; or the notes about it.
    fn localtime_of(t: &Tree) -> Result<(String, String), Vec<String>> {
        let (mut found, mut notes) = (Vec::new(), Vec::new());
        file_zone(t, NONE, Start::Localtime, &mut found, &mut notes);
        one(found, notes)
    }

    /// The zone `TZ` names, and where from; or the notes about it.
    fn tz_of(t: &Tree, tz: &str) -> Result<(String, String), Vec<String>> {
        let (mut found, mut notes) = (Vec::new(), Vec::new());
        tz_zone(t, NONE, tz.as_bytes(), &mut found, &mut notes);
        one(found, notes)
    }

    /// A TZif file of a fixed offset, its bytes and as read.
    fn fixed(utoff: i32, abbr: &str) -> (Vec<u8>, RawZone) {
        use tzdata_formats::tzif::{Tzif, Version};
        let ltt = tzdata_model::LocalTimeType { utoff, is_dst: false, abbr: abbr.into() };
        let footer = Some(PosixTz::parse(&format!("<{abbr}>{}", -utoff / 3600)).unwrap());
        let bytes = Tzif::new(Version::V2, vec![], vec![ltt], vec![], footer).unwrap().to_bytes();
        let raw = tzif::parse_raw(&bytes).unwrap();
        (bytes, raw)
    }

    fn copy(location: &str, zones: &[(&str, &RawZone)]) -> TzdataCopy {
        let mut tzdb = TzdbInstance::new(tzdata_model::Window::default());
        for (name, raw) in zones {
            tzdb.insert(*name, raw);
        }
        TzdataCopy {
            location: location.into(),
            archive: None,
            kind: crate::scan::CopyKind::Zoneinfo,
            releases: vec![],
            zone_count: zones.len(),
            tzdb: Some(tzdb),
            problems: vec![],
            note: None,
        }
    }

    #[test]
    fn identifies_localtime_by_content() {
        let (utc_bytes, utc) = fixed(0, "UTC");
        let (_, tokyo) = fixed(9 * 3600, "JST");
        let t = tree(&[], &[("/etc/localtime", File::Tzif(utc_bytes))]);
        let in_use = |copies: &[&TzdataCopy], reference: Option<&TzdbInstance>| {
            let (in_use, notes) = detect(&t, false, Identify { copies, reference }, &[], &[]);
            let in_use: Vec<String> = in_use
                .iter()
                .map(|u| format!("{} also {:?}: {}", u.zone, u.aliases, u.sources.iter().join("; ")))
                .collect();
            (in_use, notes.iter().map(Note::to_string).collect::<Vec<_>>())
        };
        // By each copy's own zones, every name with the content, the familiar first.
        let system =
            copy("/usr/share/zoneinfo", &[("UTC", &utc), ("Zulu", &utc), ("Etc/UTC", &utc), ("Asia/Tokyo", &tokyo)]);
        let app = copy("/opt/app/zoneinfo", &[("Etc/UTC", &utc), ("Etc/Universal", &utc)]);
        let reference = copy("/ref", &[("Etc/UTC", &utc)]).tzdb;
        assert_eq!(
            in_use(&[&system, &app], reference.as_ref()),
            (
                vec![r#"Etc/UTC also ["UTC", "Zulu", "Etc/Universal"]: /etc/localtime (same content in /usr/share/zoneinfo and 1 other copy)"#.to_string()],
                vec![]
            )
        );
        // The reference only when no copy has it.
        let other = copy("/usr/share/zoneinfo", &[("Asia/Tokyo", &tokyo)]);
        assert_eq!(
            in_use(&[&other], reference.as_ref()),
            (vec![r#"Etc/UTC also []: /etc/localtime (same content in the reference)"#.to_string()], vec![])
        );
        // A file that is in a copy itself doesn't name itself.
        let t = tree(&[("/etc/localtime", "/opt/tz")], &[("/opt/tz", File::Tzif(fixed(0, "UTC").0))]);
        let (got, _) = detect(
            &t,
            false,
            Identify { copies: &[&copy("/opt", &[("tz", &utc)])], reference: reference.as_ref() },
            &[],
            &[],
        );
        match &got[..] {
            [InUse { zone, aliases, sources }] if zone == "Etc/UTC" && aliases.is_empty() => {
                assert_eq!(sources.iter().join("; "), "/etc/localtime -> /opt/tz (same content in the reference)")
            }
            other => panic!("{other:?}"),
        }
        // Copies of different releases name the zone as the reference does.
        let (_, kolkata) = fixed(19800, "IST");
        let old = copy("/old", &[("Asia/Calcutta", &kolkata)]);
        let new = copy("/new", &[("Asia/Calcutta", &kolkata), ("Asia/Kolkata", &kolkata)]);
        let reference = copy("/ref", &[("Asia/Kolkata", &kolkata)]).tzdb;
        let t = tree(&[], &[("/etc/localtime", File::Tzif(fixed(19800, "IST").0))]);
        let (got, _) = detect(&t, false, Identify { copies: &[&old, &new], reference: reference.as_ref() }, &[], &[]);
        match &got[..] {
            [InUse { zone, aliases, sources }] if zone == "Asia/Kolkata" && *aliases == ["Asia/Calcutta"] => {
                assert_eq!(sources.iter().join("; "), "/etc/localtime (same content in /old and 1 other copy)")
            }
            other => panic!("{other:?}"),
        }
        let tokyo_only = copy("/ref", &[("Asia/Tokyo", &tokyo)]).tzdb;
        assert_eq!(
            in_use(&[&other], tokyo_only.as_ref()),
            (vec![], vec!["/etc/localtime matches no zone in the copies found or the reference".to_string()])
        );
    }

    #[test]
    fn reads_tz_as_glibc_does() {
        let pair = |a: &str, b: &str| Ok((a.to_string(), b.to_string()));
        let empty = tree(&[], &[]);
        assert_eq!(tz_of(&empty, ""), pair("UTC", "TZ is empty, so programs use UTC"));
        // `/etc/localtime`, found there.
        assert_eq!(tz_of(&empty, ":"), Err(vec![]));
        assert_eq!(tz_of(&empty, "Europe/Kyiv"), pair("Europe/Kyiv", "TZ"));
        assert_eq!(tz_of(&empty, ":Europe/Kyiv"), pair("Europe/Kyiv", "TZ"));
        assert_eq!(tz_of(&empty, ":/usr/share/zoneinfo/Asia/Tokyo"), pair("Asia/Tokyo", "TZ"));
        assert_eq!(
            tz_of(&empty, "EST5EDT,M3.2.0,M11.1.0"),
            Err(vec!["TZ=EST5EDT,M3.2.0,M11.1.0 is a POSIX rule, not a zone name".into()])
        );
        // A file elsewhere, followed as /etc/localtime is.
        let t = tree(&[("/etc/mytz", "/usr/share/zoneinfo/Asia/Tokyo")], &[]);
        assert_eq!(tz_of(&t, "/etc/mytz"), pair("Asia/Tokyo", "TZ=/etc/mytz -> /usr/share/zoneinfo/Asia/Tokyo"));
        assert_eq!(
            tz_of(&empty, "/etc/mytz"),
            pair("UTC", "TZ=/etc/mytz names no zone and ends at no TZif file, so programs use UTC")
        );
    }

    #[test]
    fn follows_localtime_links() {
        let pair = |a: &str, b: &str| Ok((a.to_string(), b.to_string()));
        // The usual link, relative.
        let t = tree(&[("/etc/localtime", "../usr/share/zoneinfo/US/Eastern")], &[]);
        assert_eq!(localtime_of(&t), pair("US/Eastern", "/etc/localtime -> /usr/share/zoneinfo/US/Eastern"));
        // The first link that names a zone is the setting, not the file it ends at.
        let t = tree(
            &[
                ("/etc/localtime", "/etc/tz/current"),
                ("/etc/tz/current", "/usr/share/zoneinfo/US/Eastern"),
                ("/usr/share/zoneinfo/US/Eastern", "../America/New_York"),
            ],
            &[],
        );
        assert_eq!(
            localtime_of(&t),
            pair("US/Eastern", "/etc/localtime -> /etc/tz/current -> /usr/share/zoneinfo/US/Eastern")
        );
        // A zone named once the directories on the way are resolved.
        let t = tree(&[("/etc/localtime", "/zi/Europe/Paris"), ("/zi", "usr/share/zoneinfo")], &[]);
        assert_eq!(localtime_of(&t), pair("Europe/Paris", "/etc/localtime -> /zi/Europe/Paris"));
    }

    #[test]
    fn notes_what_localtime_is_otherwise() {
        let tzif = || {
            use tzdata_formats::tzif::{Tzif, Version};
            let utc = tzdata_model::LocalTimeType { utoff: 0, is_dst: false, abbr: "UTC".into() };
            let footer = Some(PosixTz::parse("UTC0").unwrap());
            File::Tzif(Tzif::new(Version::V2, vec![], vec![utc], vec![], footer).unwrap().to_bytes())
        };
        let notes = |t: &Tree| localtime_of(t).unwrap_err();
        let utc = |why: &str| Ok(("UTC".to_string(), why.to_string()));
        assert_eq!(notes(&tree(&[], &[])), Vec::<String>::new());
        assert_eq!(notes(&tree(&[("/etc/localtime", "/etc/localtime")], &[])), ["/etc/localtime: more than 40 links"]);
        assert_eq!(
            localtime_of(&tree(&[], &[("/etc/localtime", File::NotTzif)])),
            utc("/etc/localtime is not a TZif file, so programs use UTC")
        );
        assert_eq!(
            notes(&tree(&[("/etc/localtime", "/opt/tz")], &[("/opt/tz", tzif())])),
            ["/etc/localtime -> /opt/tz matches no zone in the copies found, and there is no reference to identify it"]
        );
        assert_eq!(
            localtime_of(&tree(&[("/etc/localtime", "/nowhere")], &[])),
            utc("/etc/localtime -> /nowhere names no zone and ends at no TZif file, so programs use UTC")
        );
        let mut t = tree(&[("/etc/localtime", "/opt/tz")], &[]);
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        t.unreadable.push((TreePath::new(b"/opt/tz"), tree::Unreadable::from(denied)));
        assert_eq!(notes(&t), ["/etc/localtime -> /opt/tz could not be read, so the zone it sets is unknown"]);
    }
}
