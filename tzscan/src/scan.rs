//! Finding the copies of time zone data in a [`Tree`].

use std::collections::HashSet;

use serde::Serialize;
use tzdata_formats::path::RawPath;
use tzdata_formats::source::{self, ArchiveEntry, ArchiveKind, Contents, Group, Problem, Release, ReleaseSource};
use tzdata_model::{TzdbInstance, Window};

use crate::icu;
use crate::tree::{self, File, Tree, TreePath};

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
    pub location: RawPath,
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
    // Contents lent by the tree, not copied.
    let mut tzif: Vec<ArchiveEntry<&[u8]>> = Vec::new();
    // A tree path below the root, as an archive entry's: without the leading `/`.
    let relative = |path: &TreePath| RawPath::from(path.relative());
    for (path, file) in &tree.files {
        let name = path.file_name();
        match &**file {
            File::Tzif(bytes) => tzif.push((relative(path), Ok(bytes))),
            File::Text(text) if name == b"postgresql.conf" => out.configured.extend(postgres_zones(text, path)),
            File::Text(_) | File::NotTzif => {}
            File::Jdk(header) => out.copies.push(jdk_copy(header.as_ref().ok(), path.clone().into())),
            File::Icu => {
                let version = icu::data_file_major_version(name);
                out.copies.push(TzdataCopy {
                    location: path.clone().into(),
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
                let lent = entries.iter().map(|(path, contents)| (path.clone(), lend(contents)));
                for group in source::group_entries(lent) {
                    let location =
                        if group.root.is_empty() { path.clone().into() } else { tree::in_archive(path, &group.root) };
                    let Some(mut copy) = tree_copy(group, copy_kind, window) else { continue };
                    copy.location = location;
                    if *kind == ArchiveKind::Zip {
                        let update_bash = path.join(b"../update.bash");
                        copy.releases = tree.text(&update_bash).and_then(source::go_release).into_iter().collect();
                    }
                    out.copies.push(copy);
                }
            }
        }
    }
    // A symlink to a TZif file is that zone under the link's name, in a zoneinfo tree
    // with TZif files of its own: elsewhere, such as `/etc/localtime`, a link is a
    // setting, not a copy. Links to directories aren't followed: their files are found
    // where they are.
    let roots: HashSet<RawPath> = tzif.iter().map(|(p, _)| source::split_zone_path(p).0).collect();
    for path in tree.symlinks.keys() {
        let Some(target) = tree.resolve(path) else { continue };
        let relative = relative(path);
        if roots.contains(&source::split_zone_path(&relative).0)
            && let Some(file) = tree.files.get(&target)
            && let File::Tzif(bytes) = &**file
        {
            tzif.push((relative, Ok(bytes)));
        }
    }

    for group in source::group_entries(tzif) {
        let dir = TreePath::new(&group.root);
        let Some(mut copy) = tree_copy(group, CopyKind::Zoneinfo, window) else { continue };
        copy.releases = source::releases_from(|rel| tree.text(&dir.join(rel.as_bytes())).map(str::to_string));
        copy.location = dir.into();
        out.copies.push(copy);
    }
    out.copies.sort_by(|a, b| a.location.cmp(&b.location));
    out
}

/// A copy for a group of TZif files, unless it holds no zones and nothing went wrong: a
/// lone `/etc/localtime`, say, is a default, not a copy.
/// An archive entry's contents, lent; errors are shared, so cloning them is cheap.
fn lend(contents: &Contents) -> Contents<&[u8]> {
    contents.as_ref().map(Vec::as_slice).map_err(Clone::clone)
}

fn tree_copy(group: Group<&[u8]>, kind: CopyKind, window: Window) -> Option<TzdataCopy> {
    let (tzdb, problems) = source::tzdb_from_entries(group.entries, window);
    let zone_count = tzdb.zones().len();
    if zone_count == 0 && problems.is_empty() {
        return None;
    }
    Some(TzdataCopy {
        location: RawPath::default(),
        kind,
        releases: vec![],
        zone_count,
        tzdb: (zone_count > 0).then_some(tzdb),
        problems,
        note: (zone_count == 0).then(|| "no readable zones".into()),
    })
}

fn jdk_copy(header: Option<&tzdata_formats::jdk::TzdbDatHeader>, location: RawPath) -> TzdataCopy {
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
fn postgres_zones(text: &str, location: &TreePath) -> Vec<ConfiguredZone> {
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
            &TreePath::new(b"/p"),
        );
        assert_eq!(z.len(), 2);
        assert_eq!(z[0].zone, "Europe/Kyiv");
        assert_eq!(z[1].source, "/p log_timezone");
    }

    /// Links into a zoneinfo tree from elsewhere are settings, not copies; links within
    /// one are its aliases.
    #[test]
    fn links_count_within_zoneinfo_trees() {
        use std::sync::Arc;
        use tzdata_formats::tzif::{Tzif, Version};
        let utc = tzdata_model::LocalTimeType { utoff: 0, is_dst: false, abbr: "UTC".into() };
        let footer = Some(tzdata_model::PosixTz::parse("UTC0").unwrap());
        let bytes = Tzif::new(Version::V2, vec![], vec![utc], vec![], footer).unwrap().to_bytes();
        let mut tree = Tree::default();
        tree.files.insert(TreePath::new(b"/usr/share/zoneinfo/Etc/UTC"), Arc::new(File::Tzif(bytes)));
        for (link, target) in [
            ("/usr/share/zoneinfo/UTC", "Etc/UTC"),
            ("/etc/localtime", "/etc/tz/current"),
            ("/etc/tz/current", "/usr/share/zoneinfo/Etc/UTC"),
            ("/opt/app/zones/UTC", "/usr/share/zoneinfo/Etc/UTC"),
        ] {
            tree.symlinks.insert(TreePath::new(link.as_bytes()), target.into());
        }
        let copies = scan(&tree, Window::default()).copies;
        let found: Vec<(String, usize)> = copies.iter().map(|c| (c.location.to_string(), c.zone_count)).collect();
        assert_eq!(found, [("/usr/share/zoneinfo".to_string(), 2)]);
    }
}
