//! Which zones the scanned system uses.

use std::collections::BTreeMap;

use itertools::Itertools as _;
use serde::Serialize;
use tzdata_formats::path::{RawPath, zone_name};
use tzdata_formats::tzif;
use tzdata_model::{PosixTz, TzdbInstance};

use crate::scan::ConfiguredZone;
use crate::tree::{self, File, Tree, TreePath};

#[derive(Clone, Debug, Serialize)]
pub struct InUse {
    pub zone: String,
    /// Every place that names the zone.
    pub sources: Vec<String>,
}

/// The zone name in a path such as `/usr/share/zoneinfo/posix/Europe/Kyiv`.
pub fn zone_from_path(p: &[u8]) -> Option<String> {
    const ZONEINFO: &[u8] = b"zoneinfo/";
    let at = p.windows(ZONEINFO.len()).rposition(|w| w == ZONEINFO)?;
    let rest = &p[at + ZONEINFO.len()..];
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
) -> (Vec<InUse>, Vec<String>) {
    let mut found: Vec<(String, String)> = Vec::new();
    let mut notes = Vec::new();

    localtime(tree, reference, &mut found, &mut notes);
    if let Some(text) = tree.text(b"/etc/timezone")
        && let Some(z) = text.lines().next().map(str::trim).filter(|z| !z.is_empty())
    {
        found.push((z.to_string(), "/etc/timezone".into()));
    }
    if let Some(text) = tree.text(b"/etc/sysconfig/clock") {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("ZONE=") {
                found.push((v.trim_matches('"').to_string(), "/etc/sysconfig/clock ZONE".into()));
            }
        }
    }
    if live && let Some(tz) = std::env::var_os("TZ") {
        use std::os::unix::ffi::OsStrExt;
        let tz = tz.as_bytes();
        let name = tz.strip_prefix(b":").unwrap_or(tz);
        let is_rule = std::str::from_utf8(name).is_ok_and(|rule| PosixTz::parse(rule).is_ok());
        if let Some(z) = zone_from_path(name) {
            found.push((z, "TZ".into()));
        } else if !is_rule || reference.is_some_and(|r| r.zones().contains_key(&zone_name(name))) {
            found.push((zone_name(name), "TZ".into()));
        } else {
            let tz = RawPath::from(tz);
            notes.push(format!("TZ={tz} is a POSIX rule, not a zone name"));
        }
    }
    for c in configured {
        found.push((c.zone.clone(), c.source.clone()));
    }
    for z in extra {
        found.push((z.clone(), "--zone".into()));
    }

    let mut by_zone: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (zone, source) in found {
        let sources = by_zone.entry(zone).or_default();
        if !sources.contains(&source) {
            sources.push(source);
        }
    }
    (by_zone.into_iter().map(|(zone, sources)| InUse { zone, sources }).collect(), notes)
}

/// The zone `/etc/localtime` names. It is usually a symlink, perhaps by way of others, into
/// a zoneinfo tree: the first link whose target names a zone is the setting. Otherwise
/// the file it ends at is identified by content against the reference; when there is no
/// TZif file there, programs (glibc's and musl's) use UTC.
fn localtime(
    tree: &Tree,
    reference: Option<&TzdbInstance>,
    found: &mut Vec<(String, String)>,
    notes: &mut Vec<String>,
) {
    let localtime = TreePath::new(b"/etc/localtime");
    let too_many = || format!("/etc/localtime: more than {} links", tree::MAX_SYMLINKS);
    let shown = |chain: &[TreePath]| std::iter::once(&localtime).chain(chain).join(" -> ");
    // Where the link is, should a directory on the way be a link itself.
    let Some(mut at) = tree.resolve_parent(&localtime) else {
        notes.push(too_many());
        return;
    };
    let mut chain: Vec<TreePath> = Vec::new();
    while let Some(target) = tree.symlinks.get(&at) {
        if chain.len() >= tree::MAX_SYMLINKS {
            notes.push(too_many());
            return;
        }
        let dir = at.parent();
        // As written, `..` taken by name; and resolved, every link followed before `..`.
        let written = dir.join(target);
        let raw = if target.starts_with(b"/") { target.to_vec() } else { [dir.as_bytes(), b"/", target].concat() };
        let Some(resolved) = tree.resolve_parent(&raw) else {
            notes.push(too_many());
            return;
        };
        if let Some(zone) = zone_from_path(&written).or_else(|| zone_from_path(&resolved)) {
            chain.push(written);
            found.push((zone, shown(&chain)));
            return;
        }
        chain.push(resolved.clone());
        at = resolved;
    }
    let path = shown(&chain);
    match tree.files.get(&at).map(|f| &**f) {
        Some(File::Tzif(bytes)) => match (reference, tzif::parse_raw(bytes)) {
            (Some(r), Ok(raw)) => {
                let hash = raw.expand(r.window()).content_hash();
                match r.zones_matching(hash).first() {
                    Some(z) => found.push((z.to_string(), format!("{path} (content match)"))),
                    None => notes.push(format!("{path} matches no zone in the reference copy")),
                }
            }
            (None, Ok(_)) => notes.push(format!("{path} is a copy of a zone; no reference to identify it")),
            (_, Err(e)) => notes.push(format!("{path}: {e}")),
        },
        Some(File::NotTzif) => found.push(("UTC".into(), format!("{path} is not a TZif file, so programs use UTC"))),
        // Whatever it is, it couldn't be read: unknown.
        _ if tree.unreadable.iter().any(|(p, _)| *p == at) => {
            notes.push(format!("{path} could not be read, so the zone it sets is unknown"))
        }
        // Missing, a directory, or a file read as something else.
        _ if !chain.is_empty() => {
            found.push(("UTC".into(), format!("{path} names no zone and ends at no TZif file, so programs use UTC")))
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

    /// The zone `/etc/localtime` names, and where from; or the notes about it.
    fn localtime_of(t: &Tree) -> Result<(String, String), Vec<String>> {
        let (mut found, mut notes) = (Vec::new(), Vec::new());
        localtime(t, None, &mut found, &mut notes);
        match (found.pop(), found.is_empty()) {
            (Some(f), true) if notes.is_empty() => Ok(f),
            (None, _) => Err(notes),
            _ => panic!("{found:?} {notes:?}"),
        }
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
