//! Walking a filesystem for copies of time zone data.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use tzdata_formats::source::{self, Group, MAX_TZIF_LEN};
use tzdata_formats::{icu, jdk};
use tzdata_model::{Dataset, Window};

/// Archives larger than this are not opened.
const MAX_ARCHIVE_LEN: u64 = 64 << 20;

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
pub struct Copy {
    /// Path within the scanned root, starting with `/`; for a tree inside an archive,
    /// `archive!/tree`.
    pub location: String,
    pub kind: CopyKind,
    pub version: Option<String>,
    pub version_source: Option<String>,
    /// Zones the copy declares, even when their contents cannot be read yet.
    pub zone_count: usize,
    /// Expanded contents, for the kinds that can be read.
    pub dataset: Option<Dataset>,
    pub note: Option<String>,
}

impl Copy {
    fn set_version(&mut self, version: String, source: String) {
        if let Some(ds) = &mut self.dataset {
            ds.version = Some(version.clone());
            ds.version_source = Some(source.clone());
        }
        self.version = Some(version);
        self.version_source = Some(source);
    }
}

/// A time zone named in application configuration.
#[derive(Clone, Debug, Serialize)]
pub struct ConfiguredZone {
    pub zone: String,
    pub source: String,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub copies: Vec<Copy>,
    pub configured: Vec<ConfiguredZone>,
    pub files_seen: u64,
    pub unreadable: u64,
}

/// Paths never worth walking on a live system.
pub const LIVE_EXCLUDES: &[&str] = &["/proc", "/sys", "/dev", "/run"];

pub fn scan(root: &Path, excludes: &[PathBuf], window: Window) -> Scan {
    let mut out = Scan::default();
    let mut tzif: Vec<(Vec<String>, Vec<u8>)> = Vec::new();
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| !excludes.iter().any(|x| e.path() == x));
    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                out.unreadable += 1;
                continue;
            }
        };
        let ft = entry.file_type();
        if ft.is_dir() {
            continue;
        }
        out.files_seen += 1;
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap_or(path);
        let components: Vec<String> = rel.iter().map(|c| c.to_string_lossy().into_owned()).collect();
        let Some(name) = components.last().cloned() else { continue };
        let location = format!("/{}", components.join("/"));

        // Symlinks matter only as zone names inside zoneinfo trees.
        let real = if ft.is_symlink() {
            match resolve_in_root(root, path) {
                Some(p) => p,
                None => continue,
            }
        } else {
            path.to_path_buf()
        };
        let Ok(meta) = fs::metadata(&real) else {
            out.unreadable += 1;
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let len = meta.len();

        if !ft.is_symlink() {
            if name == "tzdb.dat" {
                out.copies.push(jdk_copy(&real, location));
                continue;
            }
            if icu::is_data_file(&name) || name == "zoneinfo64.res" {
                let version = icu::data_file_major_version(&name).map(|v| format!("ICU {v}"));
                out.copies.push(Copy {
                    location,
                    kind: CopyKind::Icu,
                    version: None,
                    version_source: None,
                    zone_count: 0,
                    dataset: None,
                    note: Some(match version {
                        Some(v) => format!("{v} data; tz release not read yet"),
                        None => "ICU data; tz release not read yet".into(),
                    }),
                });
                continue;
            }
            if name == "postgresql.conf" {
                if let Ok(text) = fs::read_to_string(&real) {
                    out.configured.extend(postgres_zones(&text, &location));
                }
                continue;
            }
            let is_zip = name.ends_with(".zip");
            let is_tar = (name.ends_with(".tar.gz") || name.ends_with(".tgz") || name.ends_with(".tar"))
                && name.contains("zoneinfo");
            if (is_zip || is_tar) && len <= MAX_ARCHIVE_LEN {
                if let Ok(bytes) = fs::read(&real) {
                    let entries = if is_zip { source::zip_entries(&bytes) } else { source::tar_entries(&bytes) };
                    let kind = if is_zip { CopyKind::Zip } else { CopyKind::Tar };
                    for group in source::group_entries(entries.unwrap_or_default()) {
                        let mut copy = tree_copy(&group, kind, window);
                        copy.location = if group.root.is_empty() {
                            location.clone()
                        } else {
                            format!("{location}!/{}", group.root)
                        };
                        if is_zip && let Some((v, s)) = source::detect_zip_version(&real) {
                            copy.set_version(v, s);
                        }
                        out.copies.push(copy);
                    }
                }
                continue;
            }
        }
        if !(44..=MAX_TZIF_LEN).contains(&len) {
            continue;
        }
        match source::read_if_tzif(&real) {
            Ok(Some(bytes)) => tzif.push((components, bytes)),
            Ok(None) => {}
            Err(_) => out.unreadable += 1,
        }
    }

    for group in source::group_entries(tzif) {
        let mut copy = tree_copy(&group, CopyKind::Zoneinfo, window);
        copy.location = format!("/{}", group.root);
        if let Some((v, s)) = source::detect_dir_version(&root.join(&group.root)) {
            copy.set_version(v, s);
        }
        out.copies.push(copy);
    }
    out.copies.sort_by(|a, b| a.location.cmp(&b.location));
    out
}

fn tree_copy(group: &Group, kind: CopyKind, window: Window) -> Copy {
    let dataset = source::dataset_from_entries(&group.entries, window);
    Copy {
        location: String::new(),
        kind,
        version: None,
        version_source: None,
        zone_count: dataset.zones.len(),
        dataset: Some(dataset),
        note: None,
    }
}

fn jdk_copy(path: &Path, location: String) -> Copy {
    let header = fs::read(path).ok().and_then(|b| jdk::read_header(&b).ok());
    Copy {
        location,
        kind: CopyKind::Jdk,
        version: header.as_ref().map(|h| h.versions.join(",")),
        version_source: header.as_ref().map(|_| "tzdb.dat header".into()),
        zone_count: header.as_ref().map_or(0, |h| h.region_ids.len()),
        dataset: None,
        note: Some(if header.is_some() { "rules not read yet" } else { "unreadable tzdb.dat" }.into()),
    }
}

/// Resolve a symlink as if `root` were `/`, refusing to leave `root`.
pub fn resolve_in_root(root: &Path, link: &Path) -> Option<PathBuf> {
    let mut path = link.to_path_buf();
    for _ in 0..40 {
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.file_type().is_symlink() {
            return Some(path);
        }
        let target = fs::read_link(&path).ok()?;
        let joined =
            if target.is_absolute() { root.join(target.strip_prefix("/").ok()?) } else { path.parent()?.join(target) };
        path = normalize(&joined);
        if !path.starts_with(root) {
            return None;
        }
    }
    None
}

/// Remove `.` and `..` components lexically.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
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

    #[test]
    fn symlinks_stay_in_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("usr/share/zoneinfo/Etc")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("usr/share/zoneinfo/Etc/UTC"), "x").unwrap();
        std::os::unix::fs::symlink("/usr/share/zoneinfo/Etc/UTC", root.join("etc/localtime")).unwrap();
        std::os::unix::fs::symlink("../../../../../etc/passwd", root.join("usr/share/zoneinfo/evil")).unwrap();
        assert_eq!(resolve_in_root(root, &root.join("etc/localtime")), Some(root.join("usr/share/zoneinfo/Etc/UTC")));
        assert_eq!(resolve_in_root(root, &root.join("usr/share/zoneinfo/evil")), None);
    }
}
