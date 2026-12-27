//! An in-memory view of a filesystem: every path seen, the target of every symlink, and
//! the contents of only the files tzscan reads. A live directory, a root filesystem tar
//! and an image's layers all become a [`Tree`], so the scan never touches disk.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::sync::Arc;

use thiserror::Error;
use tzdata_formats::jdk::{self, TzdbDatError, TzdbDatHeader};
use tzdata_formats::source::{self, ArchiveEntry, ArchiveKind, PYTHON_VERSION_NAMES};
use tzdata_formats::tzif;

use crate::icu;

/// Files larger than this are not read as candidate TZif or text files. Real TZif files
/// are under 4 KB; this only skips files that can't be zones.
pub const SMALL_FILE_LEN: u64 = 1 << 20;

/// Archives larger than this are not opened.
pub const MAX_ARCHIVE_LEN: u64 = 64 << 20;

/// Paths of configuration files read wherever they are found.
const CONFIG_PATHS: [&str; 3] = ["/etc/localtime", "/etc/timezone", "/etc/sysconfig/clock"];

/// File names read as text wherever they are found: release labels, and configuration
/// naming zones.
const TEXT_NAMES: [&str; 4] = ["+VERSION", "tzdata.zi", "update.bash", "postgresql.conf"];

/// What tzscan keeps of a file.
#[derive(Debug)]
pub enum File {
    /// The whole file: a TZif file, `/etc/localtime` whatever it holds, or one of the
    /// text files tzscan reads.
    Bytes(Vec<u8>),
    /// A JDK `tzdb.dat`: its header, or why it couldn't be read.
    Jdk(Result<TzdbDatHeader, TzdbDatError>),
    /// ICU data, recognized by name; not read yet.
    Icu,
    /// The TZif entries of a zip or tar archive; an archive that can't be read is listed
    /// in [`Tree::unreadable`] instead.
    Archive(ArchiveKind, Vec<ArchiveEntry>),
}

/// Why a path couldn't be read.
#[derive(Clone, Debug, Error)]
pub enum Unreadable {
    #[error(transparent)]
    Io(Arc<io::Error>),
    #[error("zip archive: {0}")]
    Zip(#[source] Arc<zip::result::ZipError>),
}

impl From<io::Error> for Unreadable {
    fn from(e: io::Error) -> Self {
        Unreadable::Io(Arc::new(e))
    }
}

impl From<zip::result::ZipError> for Unreadable {
    fn from(e: zip::result::ZipError) -> Self {
        Unreadable::Zip(Arc::new(e))
    }
}

/// A filesystem, by absolute path (`/usr/share/zoneinfo/UTC`) within its root.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    /// Shared, because a hard link in a tar names the same file twice.
    pub files: BTreeMap<String, Arc<File>>,
    /// Symlinks and their targets, as written.
    pub symlinks: BTreeMap<String, String>,
    /// Directories; only image layers need them, to tell when a directory replaces a
    /// lower layer's file.
    pub dirs: BTreeSet<String>,
    /// Paths a layer deletes from the layers below it: `.wh.` files.
    pub whiteouts: Vec<String>,
    /// Directories a layer hides the lower layers' contents of: `.wh..wh..opq` files.
    pub opaque: Vec<String>,
    /// Every non-directory seen, kept or not.
    pub files_seen: u64,
    pub unreadable: Vec<(String, Unreadable)>,
}

/// What to read of a file, decided from its path and length alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    Nothing,
    /// Keep the file if it starts like TZif.
    MaybeTzif,
    /// Keep the whole file.
    Bytes,
    /// Keep a Python `__init__.py` if it records a tz release.
    PythonInit,
    Jdk,
    Icu,
    Archive(ArchiveKind),
}

/// The file name of an absolute path.
pub fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub fn wanted(path: &str, len: u64) -> Wanted {
    let name = file_name(path);
    if name == "tzdb.dat" {
        return Wanted::Jdk;
    }
    if icu::is_data_file(name) || name == "zoneinfo64.res" {
        return Wanted::Icu;
    }
    if name.ends_with(".zip") || (name.contains("zoneinfo") && is_tar_name(name)) {
        return if len <= MAX_ARCHIVE_LEN {
            Wanted::Archive(if name.ends_with(".zip") { ArchiveKind::Zip } else { ArchiveKind::Tar })
        } else {
            Wanted::Nothing
        };
    }
    if len > SMALL_FILE_LEN {
        return Wanted::Nothing;
    }
    if CONFIG_PATHS.contains(&path) || TEXT_NAMES.contains(&name) {
        return Wanted::Bytes;
    }
    if name == "__init__.py" {
        return Wanted::PythonInit;
    }
    // Shorter files can't hold the magic number.
    if len >= 4 { Wanted::MaybeTzif } else { Wanted::Nothing }
}

fn is_tar_name(name: &str) -> bool {
    name.ends_with(".tar.gz") || name.ends_with(".tgz") || name.ends_with(".tar")
}

/// Read what [`wanted`] asked for; `None` if the file turns out not to be wanted.
pub fn read(wanted: Wanted, mut reader: impl Read) -> Result<Option<File>, Unreadable> {
    fn all(mut reader: impl Read) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
    Ok(match wanted {
        Wanted::Nothing => None,
        Wanted::Icu => Some(File::Icu),
        Wanted::Bytes => Some(File::Bytes(all(reader)?)),
        Wanted::Jdk => Some(File::Jdk(jdk::read_header(&all(reader)?))),
        Wanted::PythonInit => {
            let bytes = all(reader)?;
            let text = String::from_utf8_lossy(&bytes);
            PYTHON_VERSION_NAMES.iter().any(|n| text.contains(n)).then_some(File::Bytes(bytes))
        }
        Wanted::MaybeTzif => {
            let mut magic = Vec::with_capacity(4);
            (&mut reader).take(4).read_to_end(&mut magic)?;
            if !tzif::is_tzif(&magic) {
                return Ok(None);
            }
            reader.read_to_end(&mut magic)?;
            Some(File::Bytes(magic))
        }
        Wanted::Archive(kind) => {
            let bytes = all(reader)?;
            let entries = match kind {
                ArchiveKind::Zip => source::zip_entries(io::Cursor::new(bytes))?,
                ArchiveKind::Tar => source::tar_entries(&bytes)?,
            };
            Some(File::Archive(kind, entries))
        }
    })
}

/// Remove `.` and `..` lexically from an absolute path; `..` at the root stays at the
/// root, as in a chroot.
pub fn normalize(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    format!("/{}", out.join("/"))
}

/// The absolute path of `rel` relative to the directory `dir`.
pub fn join(dir: &str, rel: &str) -> String {
    if rel.starts_with('/') { normalize(rel) } else { normalize(&format!("{dir}/{rel}")) }
}

impl Tree {
    /// Record a file found at `path`, by what [`wanted`] asks of it.
    pub fn add_file(&mut self, path: String, wanted: Wanted, reader: impl Read) {
        self.files_seen += 1;
        match read(wanted, reader) {
            Ok(Some(file)) => {
                self.files.insert(path, Arc::new(file));
            }
            Ok(None) => {}
            Err(e) => self.unreadable.push((path, e)),
        }
    }

    /// Record a zip archive on disk, reading only its directory and its TZif entries.
    pub fn add_zip_file(&mut self, path: String, file: std::fs::File) {
        self.files_seen += 1;
        match source::zip_entries(file) {
            Ok(entries) => {
                self.files.insert(path, Arc::new(File::Archive(ArchiveKind::Zip, entries)));
            }
            Err(e) => self.unreadable.push((path, e.into())),
        }
    }

    /// Resolve every symlink in `path`, as if the tree's root were `/`. `None` for a loop
    /// or a chain of more than 40 links.
    pub fn resolve(&self, path: &str) -> Option<String> {
        let mut rest: Vec<String> = path.split('/').rev().map(str::to_string).collect();
        let mut done: Vec<String> = Vec::new();
        let mut hops = 0;
        while let Some(c) = rest.pop() {
            match c.as_str() {
                "" | "." => continue,
                ".." => {
                    done.pop();
                    continue;
                }
                _ => done.push(c),
            }
            let here = format!("/{}", done.join("/"));
            if let Some(target) = self.symlinks.get(&here) {
                hops += 1;
                if hops > 40 {
                    return None;
                }
                done.pop();
                if target.starts_with('/') {
                    done.clear();
                }
                rest.extend(target.split('/').rev().map(str::to_string));
            }
        }
        Some(format!("/{}", done.join("/")))
    }

    /// The text of the file at `path`, following symlinks.
    pub fn text(&self, path: &str) -> Option<String> {
        match &**self.files.get(&self.resolve(path)?)? {
            File::Bytes(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        }
    }

    /// Lay `upper`, an image layer, over this tree: its whiteouts and opaque directories
    /// hide what is below, and its entries replace what they overlap.
    pub fn apply_layer(&mut self, upper: Tree) {
        for dir in &upper.opaque {
            self.remove_under(dir);
        }
        for path in &upper.whiteouts {
            self.remove(path);
            self.remove_under(path);
        }
        // An entry replaces whatever the lower layers have at its path, and a file or
        // link replaces a directory's contents.
        for path in upper.files.keys().chain(upper.symlinks.keys()) {
            self.remove(path);
            self.remove_under(path);
        }
        for dir in &upper.dirs {
            self.remove(dir);
        }
        self.files.extend(upper.files);
        self.symlinks.extend(upper.symlinks);
        self.dirs.extend(upper.dirs);
        self.files_seen += upper.files_seen;
        self.unreadable.extend(upper.unreadable);
    }

    fn remove(&mut self, path: &str) {
        self.files.remove(path);
        self.symlinks.remove(path);
        self.dirs.remove(path);
    }

    /// Remove everything below the directory `dir`.
    fn remove_under(&mut self, dir: &str) {
        let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
        let under = |p: &String| !p.starts_with(&prefix);
        self.files.retain(|p, _| under(p));
        self.symlinks.retain(|p, _| under(p));
        self.dirs.retain(under);
    }

    /// Drop everything at or below each of `excludes`.
    pub fn exclude(&mut self, excludes: &[String]) {
        for x in excludes {
            self.remove(x);
            self.remove_under(x);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(links: &[(&str, &str)], files: &[&str]) -> Tree {
        let mut t = Tree::default();
        for (from, to) in links {
            t.symlinks.insert(from.to_string(), to.to_string());
        }
        for f in files {
            t.files.insert(f.to_string(), Arc::new(File::Icu));
        }
        t
    }

    #[test]
    fn resolves_like_a_chroot() {
        let t = tree(
            &[
                ("/etc/localtime", "/usr/share/zoneinfo/Etc/UTC"),
                ("/usr/share/zoneinfo/UTC", "Etc/UTC"),
                ("/lib", "usr/lib"),
                ("/usr/lib/evil", "../../../../../etc/passwd"),
                ("/loop", "/loop"),
            ],
            &[],
        );
        assert_eq!(t.resolve("/etc/localtime").as_deref(), Some("/usr/share/zoneinfo/Etc/UTC"));
        assert_eq!(t.resolve("/usr/share/zoneinfo/UTC").as_deref(), Some("/usr/share/zoneinfo/Etc/UTC"));
        // A link in the middle of a path.
        assert_eq!(t.resolve("/lib/x/y").as_deref(), Some("/usr/lib/x/y"));
        // `..` stops at the root, so nothing leaves the tree.
        assert_eq!(t.resolve("/lib/evil").as_deref(), Some("/etc/passwd"));
        assert_eq!(t.resolve("/loop"), None);
    }

    #[test]
    fn layers_hide_and_replace() {
        let mut lower = tree(&[("/link", "/a")], &["/a", "/gone", "/dir/x", "/opaque/old", "/became-dir"]);
        let mut upper = tree(&[], &["/opaque/new", "/became-dir/inner", "/link"]);
        upper.whiteouts = vec!["/gone".into(), "/dir".into()];
        upper.opaque = vec!["/opaque".into()];
        upper.dirs.insert("/became-dir".into());
        lower.apply_layer(upper);
        let files: Vec<&str> = lower.files.keys().map(String::as_str).collect();
        assert_eq!(files, ["/a", "/became-dir/inner", "/link", "/opaque/new"]);
        assert!(lower.symlinks.is_empty());
    }

    #[test]
    fn wants_by_name_and_size() {
        assert_eq!(wanted("/usr/lib/jvm/lib/tzdb.dat", 100_000), Wanted::Jdk);
        assert_eq!(wanted("/usr/local/go/lib/time/zoneinfo.zip", 400_000), Wanted::Archive(ArchiveKind::Zip));
        assert_eq!(wanted("/x/dateutil-zoneinfo.tar.gz", 200_000), Wanted::Archive(ArchiveKind::Tar));
        assert_eq!(wanted("/x/backup.tar.gz", 200_000), Wanted::MaybeTzif);
        assert_eq!(wanted("/x/big.zip", MAX_ARCHIVE_LEN + 1), Wanted::Nothing);
        assert_eq!(wanted("/etc/localtime", 3), Wanted::Bytes);
        assert_eq!(wanted("/etc/timezone", 14), Wanted::Bytes);
        assert_eq!(wanted("/usr/share/zoneinfo/tzdata.zi", 110_000), Wanted::Bytes);
        assert_eq!(wanted("/usr/share/zoneinfo/UTC", 3), Wanted::Nothing);
        assert_eq!(wanted("/usr/share/zoneinfo/UTC", 114), Wanted::MaybeTzif);
        assert_eq!(wanted("/var/log/huge", SMALL_FILE_LEN + 1), Wanted::Nothing);
    }

    #[test]
    fn reads_only_what_is_wanted() {
        let read = |w, b: &[u8]| read(w, b).unwrap();
        assert!(matches!(read(Wanted::MaybeTzif, b"TZif2rest"), Some(File::Bytes(b)) if b == b"TZif2rest"));
        assert!(read(Wanted::MaybeTzif, b"#!/bin/sh").is_none());
        assert!(read(Wanted::PythonInit, b"OLSON_VERSION = '2023c'").is_some());
        assert!(read(Wanted::PythonInit, b"import os").is_none());
    }
}
