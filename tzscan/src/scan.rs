//! Finding the copies of time zone data in a [`Tree`].

use serde::Serialize;
use tzdata_formats::source::{self, ArchiveEntry, ArchiveKind, Group, Problem, Release, ReleaseSource};
use tzdata_model::{TzdbInstance, Window};

use crate::icu;
use crate::tree::{self, File, Tree};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CopyKind {
    /// A directory tree of TZif files.
    Zoneinfo,
    /// TZif files in a zip archive, such as Go's `zoneinfo.zip`.
    Zip,
    /// TZif files in a tar archive, such as dateutil's `dateutil-zoneinfo.tar.gz`.
    Tar,
    /// The JDK's `lib/tzdb.dat`. Contents not compared yet.
    Jdk,
    /// ICU data (`icudt*.dat`, `zoneinfo64.res`). Contents not compared yet.
    Icu,
}

impl CopyKind {
    pub fn label(self) -> &'static str {
        match self {
            CopyKind::Zoneinfo => "zoneinfo",
            CopyKind::Zip => "zip",
            CopyKind::Tar => "tar",
            CopyKind::Jdk => "jdk",
            CopyKind::Icu => "icu",
        }
    }
}

#[derive(Debug)]
pub struct TzdataCopy {
    /// Path within the scanned root, starting with `/`; for a tree inside an archive,
    /// `archive!/tree`.
    pub location: String,
    pub kind: CopyKind,
    /// Every release label found, most trusted first.
    pub releases: Vec<Release>,
    /// Zones the copy declares, even when their contents cannot be read yet.
    pub zone_count: usize,
    /// Expanded contents, for the kinds that can be read.
    pub tzdb: Option<TzdbInstance>,
    /// Entries that looked like zones but could not be read.
    pub problems: Vec<Problem>,
    pub note: Option<String>,
}

/// A time zone named in application configuration.
#[derive(Clone, Debug, Serialize)]
pub struct ConfiguredZone {
    pub zone: String,
    pub source: String,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub copies: Vec<TzdataCopy>,
    pub configured: Vec<ConfiguredZone>,
}

pub fn scan(tree: &Tree, window: Window) -> Scan {
    let mut out = Scan::default();
    let mut tzif: Vec<ArchiveEntry> = Vec::new();
    let components = |path: &str| -> Vec<String> { path.split('/').skip(1).map(str::to_string).collect() };
    for (path, file) in &tree.files {
        let name = tree::file_name(path);
        match &**file {
            File::Bytes(bytes) if tzdata_formats::tzif::is_tzif(bytes) => {
                tzif.push((components(path), Ok(bytes.clone())));
            }
            File::Bytes(bytes) if name == "postgresql.conf" => {
                out.configured.extend(postgres_zones(&String::from_utf8_lossy(bytes), path));
            }
            File::Bytes(_) => {}
            File::Jdk(header) => out.copies.push(jdk_copy(header.as_ref().ok(), path.clone())),
            File::Icu => {
                let version = icu::data_file_major_version(name);
                out.copies.push(TzdataCopy {
                    location: path.clone(),
                    kind: CopyKind::Icu,
                    releases: vec![],
                    zone_count: 0,
                    tzdb: None,
                    problems: Vec::new(),
                    note: Some(match version {
                        Some(v) => format!("ICU {v} data; tz release not read yet"),
                        None => "ICU data; tz release not read yet".into(),
                    }),
                });
            }
            File::Archive(kind, entries) => {
                let copy_kind = match kind {
                    ArchiveKind::Zip => CopyKind::Zip,
                    ArchiveKind::Tar => CopyKind::Tar,
                };
                for group in source::group_entries(entries.iter().cloned()) {
                    let location = if group.root.is_empty() { path.clone() } else { format!("{path}!/{}", group.root) };
                    let Some(mut copy) = tree_copy(group, copy_kind, window) else { continue };
                    copy.location = location;
                    if *kind == ArchiveKind::Zip {
                        let update_bash = tree::join(path, "../update.bash");
                        copy.releases =
                            tree.text(&update_bash).and_then(|t| source::go_release(&t)).into_iter().collect();
                    }
                    out.copies.push(copy);
                }
            }
        }
    }
    // A symlink to a TZif file is that zone under the link's name. Links to directories
    // aren't followed: their files are found where they are.
    for path in tree.symlinks.keys() {
        let Some(target) = tree.resolve(path) else { continue };
        if let Some(file) = tree.files.get(&target)
            && let File::Bytes(bytes) = &**file
            && tzdata_formats::tzif::is_tzif(bytes)
        {
            tzif.push((components(path), Ok(bytes.clone())));
        }
    }

    for group in source::group_entries(tzif) {
        let dir = format!("/{}", group.root);
        let Some(mut copy) = tree_copy(group, CopyKind::Zoneinfo, window) else { continue };
        copy.releases = source::releases_from(|rel| tree.text(&tree::join(&dir, rel)));
        copy.location = dir;
        out.copies.push(copy);
    }
    out.copies.sort_by(|a, b| a.location.cmp(&b.location));
    out
}

/// A copy for a group of TZif files, unless it holds no zones and nothing went wrong: a
/// lone `/etc/localtime`, say, is a default, not a copy.
fn tree_copy(group: Group, kind: CopyKind, window: Window) -> Option<TzdataCopy> {
    let (tzdb, problems) = source::tzdb_from_entries(group.entries, window);
    let zone_count = tzdb.zones().len();
    if zone_count == 0 && problems.is_empty() {
        return None;
    }
    Some(TzdataCopy {
        location: String::new(),
        kind,
        releases: vec![],
        zone_count,
        tzdb: (zone_count > 0).then_some(tzdb),
        problems,
        note: (zone_count == 0).then(|| "no readable zones".into()),
    })
}

fn jdk_copy(header: Option<&tzdata_formats::jdk::TzdbDatHeader>, location: String) -> TzdataCopy {
    TzdataCopy {
        location,
        kind: CopyKind::Jdk,
        releases: header.iter().map(|h| Release::new(h.releases.join(","), ReleaseSource::JdkHeader)).collect(),
        zone_count: header.map_or(0, |h| h.region_ids.len()),
        tzdb: None,
        problems: Vec::new(),
        note: Some(if header.is_some() { "rules not read yet" } else { "unreadable tzdb.dat" }.into()),
    }
}

/// `timezone` and `log_timezone` settings in postgresql.conf.
fn postgres_zones(text: &str, location: &str) -> Vec<ConfiguredZone> {
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim();
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            if key != "timezone" && key != "log_timezone" {
                return None;
            }
            let value = value.trim().trim_matches('\'').trim();
            (!value.is_empty()).then(|| ConfiguredZone { zone: value.to_string(), source: format!("{location} {key}") })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres() {
        let z = postgres_zones(
            "#timezone = 'UTC'\ntimezone = 'Europe/Kyiv'  # set by initdb\nlog_timezone='Etc/UTC'\n",
            "/p",
        );
        assert_eq!(z.len(), 2);
        assert_eq!(z[0].zone, "Europe/Kyiv");
        assert_eq!(z[1].source, "/p log_timezone");
    }
}
