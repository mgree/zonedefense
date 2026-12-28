//! Which zones the scanned system uses.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Serialize, Serializer};
use tzdata_formats::path::{RawPath, zone_name};
use tzdata_formats::tzif::{self, TzifError};
use tzdata_model::{PosixTz, TzdbInstance};

use crate::scan::{Configured, ConfiguredZone};
use crate::tree::{self, File, Tree, TreePath};

#[derive(Clone, Debug, Serialize)]
pub struct InUse {
    pub zone: String,
    /// Every place that names the zone.
    pub sources: Vec<Source>,
}

/// Where a zone in use is named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A link on the way from `/etc/localtime`, or the file `TZ` names, names the zone.
    Link(Chain),
    /// The file the chain ends at has the zone's contents in the reference.
    Content(Chain),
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
            Source::Content(chain) => write!(f, "{chain} (content match)"),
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
            Note::NoMatch(chain) => write!(f, "{chain} matches no zone in the reference copy"),
            Note::NoReference(chain) => write!(f, "{chain} is a copy of a zone; no reference to identify it"),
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

/// Collect zones named by `/etc/localtime`, `/etc/timezone`, `/etc/sysconfig/clock`,
/// `TZ` (for a live system), application configuration, and the command line. Returns
/// the zones and notes about settings that name no zone.
pub fn detect(
    tree: &Tree,
    live: bool,
    reference: Option<&TzdbInstance>,
    configured: &[ConfiguredZone],
    extra: &[String],
) -> (Vec<InUse>, Vec<Note>) {
    let mut found: Vec<(String, Source)> = Vec::new();
    let mut notes = Vec::new();

    file_zone(tree, reference, Start::Localtime, &mut found, &mut notes);
    if let Some(text) = tree.text(b"/etc/timezone")
        && let Some(z) = text.lines().next().map(str::trim).filter(|z| !z.is_empty())
    {
        found.push((z.to_string(), Source::EtcTimezone));
    }
    if let Some(text) = tree.text(b"/etc/sysconfig/clock") {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("ZONE=") {
                found.push((v.trim_matches(['"', '\'']).to_string(), Source::SysconfigClock));
            }
        }
    }
    if live && let Some(tz) = std::env::var_os("TZ") {
        use std::os::unix::ffi::OsStrExt;
        tz_zone(tree, reference, tz.as_bytes(), &mut found, &mut notes);
    }
    for c in configured {
        found.push((c.zone.clone(), Source::Configured(c.source.clone())));
    }
    for z in extra {
        found.push((z.clone(), Source::CommandLine));
    }

    let mut by_zone: BTreeMap<String, Vec<Source>> = BTreeMap::new();
    for (zone, source) in found {
        let sources = by_zone.entry(zone).or_default();
        if !sources.contains(&source) {
            sources.push(source);
        }
    }
    (by_zone.into_iter().map(|(zone, sources)| InUse { zone, sources }).collect(), notes)
}

/// The zone `TZ` names, as glibc reads it: empty is UTC; a leading `:` is dropped, and
/// nothing left means `/etc/localtime`; an absolute path is a file; otherwise a zone
/// name, or a POSIX rule.
fn tz_zone(
    tree: &Tree,
    reference: Option<&TzdbInstance>,
    tz: &[u8],
    found: &mut Vec<(String, Source)>,
    notes: &mut Vec<Note>,
) {
    if tz.is_empty() {
        found.push(("UTC".into(), Source::EmptyTz));
        return;
    }
    let name = tz.strip_prefix(b":").unwrap_or(tz);
    if name.is_empty() {
        return;
    }
    if let Some(z) = zone_from_path(name) {
        found.push((z, Source::Tz));
    } else if name.starts_with(b"/") {
        file_zone(tree, reference, Start::Tz(name.into()), found, notes);
    } else if !std::str::from_utf8(name).is_ok_and(|rule| PosixTz::parse(rule).is_ok())
        || reference.is_some_and(|r| r.zones().contains_key(&zone_name(name)))
    {
        found.push((zone_name(name), Source::Tz));
    } else {
        notes.push(Note::PosixRule(tz.into()));
    }
}

/// The zone a file sets, `/etc/localtime` or one `TZ` names. It is usually a symlink,
/// perhaps by way of others, into a zoneinfo tree: the first link whose target names a
/// zone is the setting. Otherwise the file it ends at is identified by content against
/// the reference; when there is no TZif file there, programs (glibc's and musl's) use
/// UTC. A missing `/etc/localtime` sets nothing here: other settings may.
fn file_zone(
    tree: &Tree,
    reference: Option<&TzdbInstance>,
    start: Start,
    found: &mut Vec<(String, Source)>,
    notes: &mut Vec<Note>,
) {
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
            found.push((zone, Source::Link(chain)));
            return;
        }
        chain.links.push(resolved.clone());
        at = resolved;
    }
    match tree.files.get(&at).map(|f| &**f) {
        Some(File::Tzif(bytes)) => match (reference, tzif::parse_raw(bytes)) {
            (Some(r), Ok(raw)) => {
                let hash = raw.expand(r.window()).content_hash();
                match r.zones_matching(hash).first() {
                    Some(z) => found.push((z.to_string(), Source::Content(chain))),
                    None => notes.push(Note::NoMatch(chain)),
                }
            }
            (None, Ok(_)) => notes.push(Note::NoReference(chain)),
            (_, Err(e)) => notes.push(Note::BadTzif(chain, e)),
        },
        Some(File::NotTzif) => found.push(("UTC".into(), Source::NotTzif(chain))),
        // Whatever it is, it couldn't be read: unknown.
        _ if tree.unreadable.iter().any(|(p, _)| *p == at) => notes.push(Note::Unreadable(chain)),
        // Missing, a directory, or a file read as something else.
        _ if !chain.links.is_empty() || chain.start != Start::Localtime => {
            found.push(("UTC".into(), Source::NoTzif(chain)))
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

    /// The one zone found, and where from; or the notes.
    fn one(found: Vec<(String, Source)>, notes: Vec<Note>) -> Result<(String, String), Vec<String>> {
        match (&found[..], &notes[..]) {
            ([(zone, source)], []) => Ok((zone.clone(), source.to_string())),
            ([], notes) => Err(notes.iter().map(Note::to_string).collect()),
            _ => panic!("{found:?} {notes:?}"),
        }
    }

    /// The zone `/etc/localtime` names, and where from; or the notes about it.
    fn localtime_of(t: &Tree) -> Result<(String, String), Vec<String>> {
        let (mut found, mut notes) = (Vec::new(), Vec::new());
        file_zone(t, None, Start::Localtime, &mut found, &mut notes);
        one(found, notes)
    }

    /// The zone `TZ` names, and where from; or the notes about it.
    fn tz_of(t: &Tree, tz: &str) -> Result<(String, String), Vec<String>> {
        let (mut found, mut notes) = (Vec::new(), Vec::new());
        tz_zone(t, None, tz.as_bytes(), &mut found, &mut notes);
        one(found, notes)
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
            ["/etc/localtime -> /opt/tz is a copy of a zone; no reference to identify it"]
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
