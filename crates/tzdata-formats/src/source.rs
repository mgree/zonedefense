//! Loading zoneinfo trees from directories, zip files and tar archives.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use thiserror::Error;
use tzdata_model::{TzdbInstance, Window};

use crate::tzif::TzifError;
use crate::{jdk, tzif};

/// Directory names that occur inside zone names. A TZif file's zoneinfo root is found by
/// walking up from it past these.
const AREAS: &[&str] = &[
    "Africa",
    "America",
    "Antarctica",
    "Arctic",
    "Asia",
    "Atlantic",
    "Australia",
    "Brazil",
    "Canada",
    "Chile",
    "Etc",
    "Europe",
    "Indian",
    "Mexico",
    "Pacific",
    "US",
    "SystemV",
    // Subareas of America.
    "Argentina",
    "Indiana",
    "Kentucky",
    "North_Dakota",
];

/// TZif files in zoneinfo trees that are defaults, not zones.
const DEFAULTS: &[&str] = &["localtime", "posixrules"];

/// Files that start like TZif but are not one zone, and why.
const NOT_ZONES: &[(&str, &str)] =
    &[("concatenated-zoneinfo.dat", "jiff's bundle of every zone, which needs its tzname.rs to read")];

/// Zone files are small; anything bigger is not one.
pub const MAX_TZIF_LEN: u64 = 1 << 20;

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("{0}: {1}")]
    Io(PathBuf, #[source] io::Error),
    #[error("{0}: {1}")]
    Format(PathBuf, String),
    #[error("{0}: no TZif data found")]
    Empty(PathBuf),
    #[error("{path}: JDK tzdb.dat (tzdb {versions}) is not supported yet")]
    UnsupportedJdk { path: PathBuf, versions: String },
}

/// Split a TZif file's path into its zoneinfo root and its zone name:
/// `usr/share/zoneinfo/America/Argentina/Salta` gives `usr/share/zoneinfo` and
/// `America/Argentina/Salta`.
fn split_zone_path(components: &[String]) -> (String, String) {
    let mut i = components.len().checked_sub(1).expect("a path has a file name");
    while i > 0 && AREAS.contains(&components[i - 1].as_str()) {
        i -= 1;
    }
    (components[..i].join("/"), components[i..].join("/"))
}

/// TZif entries that share a zoneinfo root.
#[derive(Debug, Default)]
pub struct Group {
    /// The root's path components joined with `/`; empty for an archive's top level.
    pub root: String,
    /// Zone name and TZif bytes.
    pub entries: Vec<(String, Vec<u8>)>,
}

/// Group TZif entries, given by path components, by zoneinfo root.
pub fn group_entries(entries: impl IntoIterator<Item = (Vec<String>, Vec<u8>)>) -> Vec<Group> {
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    for (components, bytes) in entries {
        let (root, name) = split_zone_path(&components);
        let g = groups.entry(root.clone()).or_insert_with(|| Group { root, entries: Vec::new() });
        g.entries.push((name, bytes));
    }
    groups.into_values().collect()
}

/// A tz release label, such as `2024a`, and where it was found, such as `+VERSION`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub label: String,
    pub source: String,
}

impl Release {
    fn new(label: impl Into<String>, source: impl Into<String>) -> Release {
        Release { label: label.into(), source: source.into() }
    }
}

/// Why an entry that starts like TZif was not read as a zone or default.
#[derive(Debug, Error)]
pub enum EntryError {
    #[error(transparent)]
    Tzif(#[from] TzifError),
    #[error("skipped: {0}")]
    NotAZone(&'static str),
}

/// An entry that could not be read as a zone or default.
#[derive(Debug)]
pub struct Problem {
    pub name: String,
    pub error: EntryError,
}

/// Parse the TZif entries of a zoneinfo tree, by zone name, and expand them into an
/// instance: [`DEFAULTS`] as defaults, the rest as zones. Entries that can't be read are
/// returned as problems.
pub fn tzdb_from_entries(entries: &[(String, Vec<u8>)], window: Window) -> (TzdbInstance, Vec<Problem>) {
    let mut tzdb = TzdbInstance::new(window);
    let mut problems = Vec::new();
    for (name, bytes) in entries {
        let file_name = name.rsplit('/').next().unwrap_or(name);
        if let Some(&(_, why)) = NOT_ZONES.iter().find(|(n, _)| *n == file_name) {
            problems.push(Problem { name: name.clone(), error: EntryError::NotAZone(why) });
            continue;
        }
        match tzif::parse_raw(bytes) {
            Ok(raw) if DEFAULTS.contains(&name.as_str()) => tzdb.insert_default(name.clone(), &raw),
            Ok(raw) => tzdb.insert(name.clone(), &raw),
            Err(error) => problems.push(Problem { name: name.clone(), error: error.into() }),
        }
    }
    (tzdb, problems)
}

/// Read a file if it starts with the TZif magic and is small enough to be one.
pub fn read_if_tzif(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut f = File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > MAX_TZIF_LEN || meta.len() < 44 {
        return Ok(None);
    }
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() || !tzif::is_tzif(&magic) {
        return Ok(None);
    }
    let mut bytes = magic.to_vec();
    f.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// Load a zoneinfo tree rooted at `dir`. Zone names are paths relative to `dir`. The
/// `posix/` and `right/` subtrees some distributions ship are separate copies and are
/// skipped.
pub fn load_dir(dir: &Path, window: Window) -> Result<Loaded, LoadError> {
    let mut entries = Vec::new();
    let walker = walkdir::WalkDir::new(dir).follow_links(false).sort_by_file_name();
    let walker = walker.into_iter().filter_entry(|e| {
        !(e.depth() == 1 && e.file_type().is_dir() && matches!(e.file_name().to_str(), Some("posix" | "right")))
    });
    for entry in walker {
        let entry = entry.map_err(|e| LoadError::Io(dir.to_path_buf(), e.into()))?;
        if entry.file_type().is_dir() {
            continue;
        }
        let Ok(Some(bytes)) = read_if_tzif(entry.path()) else { continue };
        let rel = entry.path().strip_prefix(dir).unwrap();
        let name = rel.iter().map(|c| c.to_string_lossy()).collect::<Vec<_>>().join("/");
        entries.push((name, bytes));
    }
    if entries.is_empty() {
        return Err(LoadError::Empty(dir.to_path_buf()));
    }
    let (tzdb, problems) = tzdb_from_entries(&entries, window);
    Ok(Loaded {
        tzdb,
        description: format!("zoneinfo directory {}", dir.display()),
        release: detect_dir_version(dir),
        problems,
    })
}

/// A TZif file's path components and bytes.
pub type ArchiveEntry = (Vec<String>, Vec<u8>);

/// TZif entries of a zip archive, as path components.
pub fn zip_entries(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, String> {
    let mut zip = zip::ZipArchive::new(io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| e.to_string())?;
        if !f.is_file() || f.size() > MAX_TZIF_LEN {
            continue;
        }
        let mut data = Vec::with_capacity(f.size() as usize);
        if f.read_to_end(&mut data).is_err() || !tzif::is_tzif(&data) {
            continue;
        }
        let Ok(name) = f.name() else { continue };
        out.push((split_archive_path(&name), data));
    }
    Ok(out)
}

/// TZif entries of a tar archive, gzipped or not, as path components. Hard and symbolic
/// links to TZif entries (zoneinfo tarballs use them for aliases) are followed within the
/// archive.
pub fn tar_entries(bytes: &[u8]) -> Result<Vec<ArchiveEntry>, String> {
    let reader: Box<dyn Read + '_> =
        if bytes.starts_with(&[0x1f, 0x8b]) { Box::new(flate2::read::GzDecoder::new(bytes)) } else { Box::new(bytes) };
    let mut archive = tar::Archive::new(reader);
    let mut files: BTreeMap<Vec<String>, Vec<u8>> = BTreeMap::new();
    let mut links: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let path = split_archive_path(&entry.path().map_err(|e| e.to_string())?.to_string_lossy());
        let ty = entry.header().entry_type();
        if ty.is_hard_link() || ty.is_symlink() {
            let Ok(Some(target)) = entry.link_name() else { continue };
            let target = target.to_string_lossy();
            let target = if ty.is_symlink() && !target.starts_with('/') {
                let mut p: Vec<String> = path[..path.len().saturating_sub(1)].to_vec();
                for c in target.split('/') {
                    match c {
                        "" | "." => {}
                        ".." => {
                            p.pop();
                        }
                        c => p.push(c.to_string()),
                    }
                }
                p
            } else {
                split_archive_path(&target)
            };
            links.push((path, target));
            continue;
        }
        if !ty.is_file() || entry.size() > MAX_TZIF_LEN {
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data).map_err(|e| e.to_string())?;
        if tzif::is_tzif(&data) {
            files.insert(path, data);
        }
    }
    // Links to links: resolve repeatedly, a bounded number of times.
    for _ in 0..8 {
        let mut added = false;
        for (path, target) in &links {
            if !files.contains_key(path)
                && let Some(data) = files.get(target).cloned()
            {
                files.insert(path.clone(), data);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    Ok(files.into_iter().collect())
}

fn split_archive_path(p: &str) -> Vec<String> {
    p.split('/').filter(|c| !c.is_empty() && *c != ".").map(str::to_string).collect()
}

pub fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06")
}

pub fn is_tar(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1f, 0x8b]) || bytes.get(257..262) == Some(b"ustar")
}

/// An instance loaded by [`load_path`], and what is known about where it came from.
#[derive(Debug)]
pub struct Loaded {
    pub tzdb: TzdbInstance,
    /// What was read, such as `zip archive /usr/lib/go/lib/time/zoneinfo.zip`.
    pub description: String,
    pub release: Option<Release>,
    /// Entries that looked like zones but could not be read.
    pub problems: Vec<Problem>,
}

/// Load a zoneinfo directory, a zip or tar archive of TZif files, or a single TZif file
/// (whose zone is named after the file). An archive holding several zoneinfo trees
/// yields its largest.
pub fn load_path(path: &Path, window: Window) -> Result<Loaded, LoadError> {
    let io_err = |e| LoadError::Io(path.to_path_buf(), e);
    let meta = fs::metadata(path).map_err(io_err)?;
    if meta.is_dir() {
        for jdk_file in ["lib/tzdb.dat", "jre/lib/tzdb.dat", "tzdb.dat"] {
            let p = path.join(jdk_file);
            if p.is_file() && !path.join("America").exists() {
                return Err(jdk_error(&p));
            }
        }
        return load_dir(path, window);
    }
    let bytes = fs::read(path).map_err(io_err)?;
    if tzif::is_tzif(&bytes) {
        // A lone file is a zone, whatever its name.
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut tzdb = TzdbInstance::new(window);
        let mut problems = Vec::new();
        match tzif::parse_raw(&bytes) {
            Ok(raw) => tzdb.insert(name, &raw),
            Err(error) => problems.push(Problem { name, error: error.into() }),
        }
        return Ok(Loaded { tzdb, description: format!("TZif file {}", path.display()), release: None, problems });
    }
    if jdk::read_header(&bytes).is_ok() {
        return Err(jdk_error(path));
    }
    let (kind, entries) = if is_zip(&bytes) {
        ("zip", zip_entries(&bytes))
    } else if is_tar(&bytes) {
        ("tar", tar_entries(&bytes))
    } else {
        return Err(LoadError::Format(path.to_path_buf(), "not a directory, TZif file, zip or tar archive".into()));
    };
    let entries = entries.map_err(|e| LoadError::Format(path.to_path_buf(), e))?;
    let groups = group_entries(entries);
    let n_groups = groups.len();
    let group = groups.into_iter().max_by_key(|g| g.entries.len()).ok_or(LoadError::Empty(path.to_path_buf()))?;
    let (tzdb, problems) = tzdb_from_entries(&group.entries, window);
    let release = if kind == "zip" { detect_zip_version(path) } else { None };
    let mut description = format!("{kind} archive {}", path.display());
    if !group.root.is_empty() {
        description.push_str(&format!(", tree {}/", group.root));
    }
    if n_groups > 1 {
        description.push_str(&format!(" (largest of {n_groups} trees)"));
    }
    Ok(Loaded { tzdb, description, release, problems })
}

fn jdk_error(path: &Path) -> LoadError {
    let versions = fs::read(path)
        .ok()
        .and_then(|b| jdk::read_header(&b).ok())
        .map(|h| h.versions.join(", "))
        .unwrap_or_else(|| "unknown".into());
    LoadError::UnsupportedJdk { path: path.to_path_buf(), versions }
}

/// `2024a` from the first line of `tzdata.zi`, `# version 2024a`.
pub fn version_from_tzdata_zi(text: &str) -> Option<String> {
    let v = text.lines().next()?.strip_prefix("# version ")?.trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// The value of `NAME = "value"` or `NAME = 'value'` in Python or shell source.
fn assignment(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix(name)?.trim_start();
        let v = rest.strip_prefix('=')?.trim();
        let v = v.trim_matches(|c| c == '"' || c == '\'');
        (!v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')).then(|| v.to_string())
    })
}

/// The release label of a zoneinfo directory and where it was found: `+VERSION` and
/// `tzdata.zi` (tzcode installs), or the `__init__.py` of Python's `tzdata`
/// (`IANA_VERSION`) and `pytz` (`OLSON_VERSION`) packages.
pub fn detect_dir_version(dir: &Path) -> Option<Release> {
    let read = |p: PathBuf| fs::read_to_string(p).ok();
    if let Some(v) = read(dir.join("+VERSION")) {
        let v = v.trim();
        if !v.is_empty() {
            return Some(Release::new(v, "+VERSION"));
        }
    }
    // Builds from a git checkout label tzdata.zi "unknown" or "unknown-dirty"; a
    // package's own declaration is better then.
    let zi = read(dir.join("tzdata.zi")).and_then(|t| version_from_tzdata_zi(&t));
    if let Some(v) = &zi
        && !v.starts_with("unknown")
    {
        return Some(Release::new(v, "tzdata.zi"));
    }
    if let Some(init) = dir.parent().and_then(|p| read(p.join("__init__.py"))) {
        for name in ["IANA_VERSION", "OLSON_VERSION"] {
            if let Some(v) = assignment(&init, name) {
                return Some(Release::new(v, format!("../__init__.py {name}")));
            }
        }
    }
    zi.map(|v| Release::new(v, "tzdata.zi"))
}

/// Go ships `lib/time/zoneinfo.zip` next to `update.bash`, which records `DATA=2024a`.
pub fn detect_zip_version(zip: &Path) -> Option<Release> {
    let text = fs::read_to_string(zip.parent()?.join("update.bash")).ok()?;
    assignment(&text, "DATA").map(|v| Release::new(v, "update.bash DATA"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tzif::{Tzif, Version};
    use tzdata_model::{LocalTimeType, PosixTz};

    pub(crate) fn utc_tzif() -> Vec<u8> {
        let utc = LocalTimeType { utoff: 0, is_dst: false, abbr: "UTC".into() };
        Tzif::new(Version::V2, vec![], vec![utc], vec![], Some(PosixTz::parse("UTC0").unwrap())).unwrap().to_bytes()
    }

    fn comps(p: &str) -> Vec<String> {
        split_archive_path(p)
    }

    #[test]
    fn splits_zone_paths() {
        let split = |p| split_zone_path(&comps(p));
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            split("usr/share/zoneinfo/America/Argentina/Salta"),
            pair("usr/share/zoneinfo", "America/Argentina/Salta")
        );
        assert_eq!(split("usr/share/zoneinfo/posix/Europe/Kyiv"), pair("usr/share/zoneinfo/posix", "Europe/Kyiv"));
        assert_eq!(split("zoneinfo/UTC"), pair("zoneinfo", "UTC"));
        assert_eq!(split("UTC"), pair("", "UTC"));
    }

    /// Every directory in a zone or link name of the system's tz source is in [`AREAS`].
    #[test]
    fn areas_cover_the_tz_source() {
        let Ok(source) = fs::read_to_string("/usr/share/zoneinfo/tzdata.zi") else { return };
        let mut missing = std::collections::BTreeSet::new();
        for line in source.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let name = match f.as_slice() {
                ["Z", name, ..] | ["L", _, name, ..] => *name,
                _ => continue,
            };
            let dirs = name.split('/').collect::<Vec<_>>();
            missing.extend(dirs[..dirs.len() - 1].iter().filter(|d| !AREAS.contains(d)).map(|d| d.to_string()));
        }
        assert!(missing.is_empty(), "not in AREAS: {missing:?}");
    }

    #[test]
    fn groups_by_root() {
        let t = utc_tzif();
        let groups = group_entries(vec![
            (comps("a/zoneinfo/UTC"), t.clone()),
            (comps("a/zoneinfo/Etc/UTC"), t.clone()),
            (comps("a/zoneinfo/localtime"), t.clone()),
            (comps("a/zoneinfo/New_York.dpkg-old"), t.clone()),
            (comps("b/tz/Europe/Paris"), t.clone()),
        ]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].root, "a/zoneinfo");
        assert_eq!(groups[0].entries.len(), 4);
        assert_eq!(groups[1].entries[0].0, "Europe/Paris");
    }

    #[test]
    fn loads_dir_and_zip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tzdata/zoneinfo");
        fs::create_dir_all(root.join("Etc")).unwrap();
        fs::create_dir_all(root.join("right")).unwrap();
        fs::write(root.join("UTC"), utc_tzif()).unwrap();
        fs::write(root.join("Etc/UTC"), utc_tzif()).unwrap();
        fs::write(root.join("right/UTC"), utc_tzif()).unwrap();
        fs::write(root.join("README"), "not a zone").unwrap();
        // Starts like TZif but is cut short: a problem, not a zone.
        fs::write(root.join("Etc/Broken"), [&b"TZif2"[..], &[0; 50]].concat()).unwrap();
        fs::write(dir.path().join("tzdata/__init__.py"), "IANA_VERSION = \"2024a\"\n").unwrap();
        let loaded = load_path(&root, Window::default()).unwrap();
        assert_eq!(loaded.tzdb.zones().keys().collect::<Vec<_>>(), vec!["Etc/UTC", "UTC"]);
        assert_eq!(loaded.release, Some(Release::new("2024a", "../__init__.py IANA_VERSION")));
        assert_eq!(loaded.problems.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Etc/Broken"]);

        let zip_path = dir.path().join("zoneinfo.zip");
        let mut w = zip::ZipWriter::new(File::create(&zip_path).unwrap());
        for name in ["UTC", "Etc/UTC"] {
            w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            io::Write::write_all(&mut w, &utc_tzif()).unwrap();
        }
        w.finish().unwrap();
        fs::write(dir.path().join("update.bash"), "CODE=2024a\nDATA=2024b\n").unwrap();
        let loaded = load_path(&zip_path, Window::default()).unwrap();
        assert_eq!(loaded.tzdb.zones().len(), 2);
        assert_eq!(loaded.release, Some(Release::new("2024b", "update.bash DATA")));
        assert!(loaded.problems.is_empty());
    }

    #[test]
    fn tar_links() {
        let mut b = tar::Builder::new(Vec::new());
        let data = utc_tzif();
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_cksum();
        b.append_data(&mut h, "Etc/UTC", data.as_slice()).unwrap();
        for (ty, name, target) in [
            (tar::EntryType::Link, "UTC", "Etc/UTC"),
            (tar::EntryType::Symlink, "Etc/Zulu", "UTC"),
            (tar::EntryType::Symlink, "Zulu", "Etc/Zulu"),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(ty);
            h.set_size(0);
            b.append_link(&mut h, name, target).unwrap();
        }
        let bytes = b.into_inner().unwrap();
        let names: Vec<String> = tar_entries(&bytes).unwrap().into_iter().map(|(p, _)| p.join("/")).collect();
        assert_eq!(names, vec!["Etc/UTC", "Etc/Zulu", "UTC", "Zulu"]);
    }

    #[test]
    fn defaults_and_skipped_files() {
        let t = utc_tzif();
        let entries: Vec<(String, Vec<u8>)> =
            ["UTC", "localtime", "posixrules", "Etc/localtime", "New_York.dpkg-old", "concatenated-zoneinfo.dat"]
                .into_iter()
                .map(|n| (n.to_string(), t.clone()))
                .collect();
        let (tzdb, problems) = tzdb_from_entries(&entries, Window::default());
        assert_eq!(tzdb.zones().keys().collect::<Vec<_>>(), ["Etc/localtime", "New_York.dpkg-old", "UTC"]);
        assert_eq!(tzdb.defaults().keys().collect::<Vec<_>>(), ["localtime", "posixrules"]);
        assert_eq!(problems.len(), 1);
        assert!(matches!(problems[0].error, EntryError::NotAZone(_)), "{:?}", problems[0]);
    }

    #[test]
    fn versions() {
        assert_eq!(version_from_tzdata_zi("# version 2026f\n# This zic input"), Some("2026f".into()));
        assert_eq!(assignment("OLSON_VERSION = '2024a'", "OLSON_VERSION"), Some("2024a".into()));
    }
}
