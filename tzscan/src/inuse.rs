//! Which zones the scanned system uses.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Serialize;
use tzdata_formats::tzif;
use tzdata_model::{PosixTz, TzdbInstance};

use crate::scan::ConfiguredZone;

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
    root: &Path,
    live: bool,
    reference: Option<&TzdbInstance>,
    configured: &[ConfiguredZone],
    extra: &[String],
) -> (Vec<InUse>, Vec<String>) {
    let mut found: Vec<(String, String)> = Vec::new();
    let mut notes = Vec::new();

    let localtime = root.join("etc/localtime");
    if let Ok(meta) = fs::symlink_metadata(&localtime) {
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&localtime) {
                let t = target.to_string_lossy();
                match zone_from_path(&t) {
                    Some(z) => found.push((z, format!("/etc/localtime -> {t}"))),
                    None => notes.push(format!("/etc/localtime links to {t}, which names no zone")),
                }
            }
        } else if let Ok(bytes) = fs::read(&localtime) {
            match (reference, tzif::parse_raw(&bytes)) {
                (Some(r), Ok(raw)) => {
                    let hash = raw.expand(r.window()).content_hash();
                    match r.zones_matching(hash).first() {
                        Some(z) => found.push((z.to_string(), "/etc/localtime (content match)".into())),
                        None => notes.push("/etc/localtime matches no zone in the reference copy".into()),
                    }
                }
                (None, Ok(_)) => notes.push("/etc/localtime is a copy; no reference to identify it".into()),
                (_, Err(e)) => notes.push(format!("/etc/localtime: {e}")),
            }
        }
    }
    if let Ok(text) = fs::read_to_string(root.join("etc/timezone"))
        && let Some(z) = text.lines().next().map(str::trim).filter(|z| !z.is_empty())
    {
        found.push((z.to_string(), "/etc/timezone".into()));
    }
    if let Ok(text) = fs::read_to_string(root.join("etc/sysconfig/clock")) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(zone_from_path("../usr/share/zoneinfo/America/New_York").as_deref(), Some("America/New_York"));
        assert_eq!(zone_from_path("/usr/share/zoneinfo/posix/UTC").as_deref(), Some("UTC"));
        assert_eq!(zone_from_path("/etc/foo"), None);
    }
}
