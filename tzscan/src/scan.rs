//! Finding the copies of time zone data in a [`Tree`].

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Serialize, Serializer};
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

impl fmt::Display for CopyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            CopyKind::Zoneinfo => "zoneinfo",
            CopyKind::Zip => "zip",
            CopyKind::Tar => "tar",
            CopyKind::Jdk => "jdk",
            CopyKind::Icu => "icu",
        })
    }
}

/// Why a copy's contents aren't compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyNote {
    /// ICU data, with the major version its file name gives.
    IcuNotRead(Option<u32>),
    JdkRulesNotRead,
    JdkUnreadable,
    /// TZif entries were found, but none could be read.
    NoReadableZones,
}

impl fmt::Display for CopyNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CopyNote::IcuNotRead(Some(v)) => write!(f, "ICU {v} data; tz release not read yet"),
            CopyNote::IcuNotRead(None) => f.write_str("ICU data; tz release not read yet"),
            CopyNote::JdkRulesNotRead => f.write_str("rules not read yet"),
            CopyNote::JdkUnreadable => f.write_str("unreadable tzdb.dat"),
            CopyNote::NoReadableZones => f.write_str("no readable zones"),
        }
    }
}

impl Serialize for CopyNote {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[derive(Debug)]
pub struct TzdataCopy {
    /// Path within the scanned root, starting with `/`; for a tree inside an archive,
    /// `archive!/tree`, to show.
    pub location: RawPath,
    /// For a tree inside an archive, the archive's path, which `location` can't be
    /// split to give: any path may hold `!/`.
    pub archive: Option<RawPath>,
    pub kind: CopyKind,
    /// Every release label found, most trusted first.
    pub releases: Vec<Release>,
    /// Zones the copy declares, even when their contents cannot be read yet.
    pub zone_count: usize,
    /// Expanded contents, for the kinds that can be read.
    pub tzdb: Option<TzdbInstance>,
    /// Entries that looked like zones but could not be read.
    pub problems: Vec<Problem>,
    pub note: Option<CopyNote>,
}

/// A time zone named in application configuration.
#[derive(Clone, Debug)]
pub struct ConfiguredZone {
    pub zone: String,
    pub source: Configured,
}

/// Where application configuration names a zone: a file, and the settings in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Configured {
    /// `postgresql.conf` or `postgresql.auto.conf`.
    pub path: TreePath,
    /// At least one.
    pub keys: Vec<PostgresKey>,
}

impl fmt::Display for Configured {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Configured { path, keys } = self;
        write!(f, "{path} ")?;
        let mut sep = "";
        for key in keys {
            write!(f, "{sep}{key}")?;
            sep = ", ";
        }
        Ok(())
    }
}

/// The postgres settings that name zones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PostgresKey {
    TimeZone,
    LogTimeZone,
}

impl PostgresKey {
    const ALL: [PostgresKey; 2] = [PostgresKey::TimeZone, PostgresKey::LogTimeZone];

    fn name(self) -> &'static str {
        match self {
            PostgresKey::TimeZone => "timezone",
            PostgresKey::LogTimeZone => "log_timezone",
        }
    }
}

impl fmt::Display for PostgresKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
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
            File::Text(text) if [&b"postgresql.conf"[..], b"postgresql.auto.conf"].contains(&name) => {
                out.configured.extend(postgres_zones(text, path))
            }
            File::Text(_) | File::NotTzif => {}
            File::Jdk(header) => out.copies.push(jdk_copy(header.as_ref().ok(), path.clone().into())),
            File::Icu => out.copies.push(TzdataCopy {
                location: path.clone().into(),
                archive: None,
                kind: CopyKind::Icu,
                releases: vec![],
                zone_count: 0,
                tzdb: None,
                problems: Vec::new(),
                note: Some(CopyNote::IcuNotRead(icu::data_file_major_version(name))),
            }),
            File::Archive(kind, entries) => {
                let copy_kind = match kind {
                    ArchiveKind::Zip => CopyKind::Zip,
                    ArchiveKind::Tar => CopyKind::Tar,
                };
                let lent = entries.iter().map(|(path, contents)| (path.clone(), lend(contents)));
                for group in source::group_entries(lent) {
                    let (location, archive) = if group.root.is_empty() {
                        (path.clone().into(), None)
                    } else {
                        (tree::in_archive(path, &group.root), Some(path.clone().into()))
                    };
                    let Some(mut copy) = tree_copy(group, location, copy_kind, window) else { continue };
                    copy.archive = archive;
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
        let Some(mut copy) = tree_copy(group, dir.clone().into(), CopyKind::Zoneinfo, window) else { continue };
        copy.releases = source::releases_from(|rel| tree.text(&dir.join(rel.as_bytes())).map(str::to_string));
        out.copies.push(copy);
    }
    out.copies.sort_by(|a, b| a.location.cmp(&b.location));
    out
}

/// An archive entry's contents, lent; errors are shared, so cloning them is cheap.
fn lend(contents: &Contents) -> Contents<&[u8]> {
    contents.as_ref().map(Vec::as_slice).map_err(Clone::clone)
}

/// A copy for a group of TZif files, unless it holds no zones and nothing went wrong: a
/// lone `/etc/localtime`, say, is a default, not a copy.
fn tree_copy(group: Group<&[u8]>, location: RawPath, kind: CopyKind, window: Window) -> Option<TzdataCopy> {
    let (tzdb, problems) = source::tzdb_from_entries(group.entries, window);
    let zone_count = tzdb.zones().len();
    if zone_count == 0 && problems.is_empty() {
        return None;
    }
    Some(TzdataCopy {
        location,
        archive: None,
        kind,
        releases: vec![],
        zone_count,
        tzdb: (zone_count > 0).then_some(tzdb),
        problems,
        note: (zone_count == 0).then_some(CopyNote::NoReadableZones),
    })
}

fn jdk_copy(header: Option<&tzdata_formats::jdk::TzdbDatHeader>, location: RawPath) -> TzdataCopy {
    TzdataCopy {
        location,
        archive: None,
        kind: CopyKind::Jdk,
        releases: header.iter().map(|h| Release::new(h.releases.join(","), ReleaseSource::JdkHeader)).collect(),
        zone_count: header.map_or(0, |h| h.region_ids.len()),
        tzdb: None,
        problems: Vec::new(),
        note: Some(if header.is_some() { CopyNote::JdkRulesNotRead } else { CopyNote::JdkUnreadable }),
    }
}

/// The `timezone` and `log_timezone` settings in a postgres configuration file: the last
/// of each, as postgres takes them.
fn postgres_zones(text: &str, path: &TreePath) -> Vec<ConfiguredZone> {
    let mut set: BTreeMap<PostgresKey, String> = BTreeMap::new();
    for line in text.lines() {
        for key in PostgresKey::ALL {
            if let Some(value) = postgres_setting(line, key.name()) {
                set.insert(key, value);
            }
        }
    }
    // One source per zone, naming every setting that sets it.
    let mut by_zone: BTreeMap<String, Vec<PostgresKey>> = BTreeMap::new();
    for (key, zone) in set.into_iter().filter(|(_, zone)| !zone.is_empty()) {
        by_zone.entry(zone).or_default().push(key);
    }
    by_zone
        .into_iter()
        .map(|(zone, keys)| ConfiguredZone { zone, source: Configured { path: path.clone(), keys } })
        .collect()
}

/// The value `line` of a postgres configuration file sets `name` to, as postgres reads
/// it: the name in any case, then an optional `=`, then a value, quoted (a quote doubled
/// or escaped by a backslash within) or not; `#` starts a comment.
fn postgres_setting(line: &str, name: &str) -> Option<String> {
    let (key, rest) = line.trim_start().split_at_checked(name.len())?;
    let part_of_name = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
    if !key.eq_ignore_ascii_case(name) || rest.starts_with(part_of_name) {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let Some(quoted) = rest.strip_prefix('\'') else {
        return rest.split(|c: char| c.is_whitespace() || c == '#').next().map(str::to_string);
    };
    let mut value = String::new();
    let mut chars = quoted.chars();
    loop {
        match chars.next()? {
            '\'' if chars.as_str().starts_with('\'') => {
                chars.next();
                value.push('\'');
            }
            '\'' => return Some(value),
            '\\' => value.push(chars.next()?),
            c => value.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres() {
        let zones = |text: &str| -> Vec<String> {
            postgres_zones(text, &TreePath::new(b"/p")).iter().map(|z| format!("{}: {}", z.source, z.zone)).collect()
        };
        assert_eq!(
            zones("#timezone = 'UTC'\ntimezone = 'Europe/Kyiv'  # set by initdb\nlog_timezone='Etc/UTC'\n"),
            ["/p log_timezone: Etc/UTC", "/p timezone: Europe/Kyiv"]
        );
        // Any case, no `=`, unquoted, the last setting of each.
        assert_eq!(
            zones("TimeZone 'America/New_York'\n  LOG_TIMEZONE = UTC # comment\nlog_timezone = Asia/Tokyo#x\n"),
            ["/p timezone: America/New_York", "/p log_timezone: Asia/Tokyo"]
        );
        // One source for a zone both set.
        assert_eq!(zones("timezone = UTC\nlog_timezone = UTC\n"), ["/p timezone, log_timezone: UTC"]);
        // Quotes within quotes, a `#` within quotes, and settings that aren't these.
        assert_eq!(
            zones("timezone = 'a''b\\'c#d'\ntimezone_abbreviations = 'Default'\nlog_timezone = ''\n"),
            ["/p timezone: a'b'c#d"]
        );
        // An unterminated quote sets nothing.
        assert_eq!(zones("timezone = 'UTC\n"), Vec::<String>::new());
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
