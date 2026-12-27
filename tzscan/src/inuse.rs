//! Which zones the scanned system uses.

use std::collections::BTreeMap;

use serde::Serialize;
use tzdata_formats::tzif;
use tzdata_model::{PosixTz, TzdbInstance};

use crate::scan::ConfiguredZone;
use crate::tree::{self, File, Tree};

#[derive(Clone, Debug, Serialize)]
pub struct InUse {
    pub zone: String,
    /// Every place that names the zone.
    pub sources: Vec<String>,
}

/// The zone name in a path such as `/usr/share/zoneinfo/posix/Europe/Kyiv`.
pub fn zone_from_path(p: &str) -> Option<String> {
    let rest = p.rsplit_once("zoneinfo/")?.1;
    let rest = rest.strip_prefix("posix/").or_else(|| rest.strip_prefix("right/")).unwrap_or(rest);
    (!rest.is_empty()).then(|| rest.to_string())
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
    if let Some(text) = tree.text("/etc/timezone")
        && let Some(z) = text.lines().next().map(str::trim).filter(|z| !z.is_empty())
    {
        found.push((z.to_string(), "/etc/timezone".into()));
    }
    if let Some(text) = tree.text("/etc/sysconfig/clock") {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("ZONE=") {
                found.push((v.trim_matches('"').to_string(), "/etc/sysconfig/clock ZONE".into()));
            }
        }
    }
    if live && let Ok(tz) = std::env::var("TZ") {
        let name = tz.strip_prefix(':').unwrap_or(&tz);
        if let Some(z) = zone_from_path(name) {
            found.push((z, "TZ".into()));
        } else if reference.is_some_and(|r| r.zones().contains_key(name)) || PosixTz::parse(name).is_err() {
            found.push((name.to_string(), "TZ".into()));
        } else {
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
/// the file it ends at is identified by content against the reference.
fn localtime(
    tree: &Tree,
    reference: Option<&TzdbInstance>,
    found: &mut Vec<(String, String)>,
    notes: &mut Vec<String>,
) {
    let mut chain = vec!["/etc/localtime".to_string()];
    let too_many = || format!("/etc/localtime: more than {} links", tree::MAX_SYMLINKS);
    loop {
        let at = chain.last().expect("the chain starts with /etc/localtime");
        let Some(target) = tree.symlinks.get(at) else { break };
        if chain.len() > tree::MAX_SYMLINKS {
            notes.push(too_many());
            return;
        }
        let (dir, _) = at.rsplit_once('/').expect("tree paths are absolute");
        let next = tree::join(dir, target);
        // As written, or with the directories on the way resolved.
        let Some(resolved) = tree.resolve_parent(&next) else {
            notes.push(too_many());
            return;
        };
        if let Some(zone) = zone_from_path(&next).or_else(|| zone_from_path(&resolved)) {
            chain.push(next);
            found.push((zone, chain.join(" -> ")));
            return;
        }
        chain.push(resolved);
    }
    let at = chain.last().expect("the chain starts with /etc/localtime");
    let path = chain.join(" -> ");
    match tree.files.get(at).map(|f| &**f) {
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
        Some(File::NotTzif) => notes.push(format!("{path}: not a TZif file")),
        _ if chain.len() > 1 => notes.push(format!("{path}: names no zone, and is not a TZif file")),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(zone_from_path("../usr/share/zoneinfo/America/New_York").as_deref(), Some("America/New_York"));
        assert_eq!(zone_from_path("/usr/share/zoneinfo/posix/UTC").as_deref(), Some("UTC"));
        assert_eq!(zone_from_path("/etc/foo"), None);
    }

    fn tree(links: &[(&str, &str)], files: &[(&str, File)]) -> Tree {
        let mut t = Tree::default();
        for (from, to) in links {
            t.symlinks.insert(from.to_string(), to.to_string());
        }
        for (path, file) in files {
            let file = match file {
                File::Tzif(b) => File::Tzif(b.clone()),
                File::NotTzif => File::NotTzif,
                _ => unreachable!(),
            };
            t.files.insert(path.to_string(), std::sync::Arc::new(file));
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
        assert_eq!(notes(&tree(&[], &[])), Vec::<String>::new());
        assert_eq!(notes(&tree(&[("/etc/localtime", "/etc/localtime")], &[])), ["/etc/localtime: more than 40 links"]);
        assert_eq!(notes(&tree(&[], &[("/etc/localtime", File::NotTzif)])), ["/etc/localtime: not a TZif file"]);
        assert_eq!(
            notes(&tree(&[("/etc/localtime", "/opt/tz")], &[("/opt/tz", tzif())])),
            ["/etc/localtime -> /opt/tz is a copy of a zone; no reference to identify it"]
        );
        assert_eq!(
            notes(&tree(&[("/etc/localtime", "/nowhere")], &[])),
            ["/etc/localtime -> /nowhere: names no zone, and is not a TZif file"]
        );
    }
}
