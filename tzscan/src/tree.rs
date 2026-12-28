//! An in-memory view of a filesystem: every path seen, the target of every symlink, and
//! the contents of only the files tzscan reads. A live directory, a root filesystem tar
//! and an image's layers all become a [`Tree`], so the scan never touches disk.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};
use std::ops::Bound;
use std::sync::Arc;

use thiserror::Error;
use tzdata_formats::jdk::{self, TzdbDatError, TzdbDatHeader};
use tzdata_formats::path::RawPath;
use tzdata_formats::source::{self, ArchiveEntry, ArchiveKind, EntryError, PYTHON_VERSION_NAMES, TarEntries, TarError};
use tzdata_formats::tzif::{self, Sniffed};

use crate::icu;

/// Which lines of a text file tzscan keeps: the few it reads, never the whole file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lines {
    /// The first line: a release label, or a zone name.
    First,
    /// Lines that start, after any indentation, with one of these.
    Starting(&'static [&'static str]),
}

/// Text files read by path, wherever they are found, and the lines kept of each.
const TEXT_PATHS: [(&str, Lines); 2] =
    [("/etc/timezone", Lines::First), ("/etc/sysconfig/clock", Lines::Starting(&["ZONE="]))];

/// Text files read by name, wherever they are found, and the lines kept of each: release
/// labels, and configuration naming zones.
const TEXT_NAMES: [(&str, Lines); 4] = [
    ("+VERSION", Lines::First),
    ("tzdata.zi", Lines::First),
    ("update.bash", Lines::Starting(&["DATA"])),
    ("postgresql.conf", Lines::Starting(&["timezone", "log_timezone"])),
];

/// The most symlinks followed in resolving one path, as in Linux.
pub const MAX_SYMLINKS: usize = 40;

/// The longest line kept. Every line tzscan reads is short; a longer line is skipped
/// without being held.
pub const MAX_LINE: u64 = 64 << 10;

/// What tzscan keeps of a file.
#[derive(Debug)]
pub enum File {
    /// A TZif file, as [`tzif::read`] reads it.
    Tzif(Vec<u8>),
    /// `/etc/localtime`, read and found not to be TZif.
    NotTzif,
    /// The lines kept of a text file (see [`Lines`]), each ending in a newline.
    Text(String),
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
    /// A tar archive, from the start or past some entry.
    #[error("tar archive: {0}")]
    Tar(#[source] Arc<TarError>),
    /// An entry of an archive with no TZif entries that could be read.
    #[error(transparent)]
    Entry(EntryError),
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

/// A filesystem, by absolute path (`/usr/share/zoneinfo/UTC`) within its root. Paths
/// are bytes, as the filesystem has them, normalized (see [`normalize`]).
#[derive(Clone, Debug, Default)]
pub struct Tree {
    /// Shared, because a hard link in a tar names the same file twice.
    pub files: BTreeMap<RawPath, Arc<File>>,
    /// Symlinks and their targets, as written.
    pub symlinks: BTreeMap<RawPath, RawPath>,
    /// Directories; only image layers need them, to tell when a directory replaces a
    /// lower layer's file.
    pub dirs: BTreeSet<RawPath>,
    /// Paths a layer deletes from the layers below it: `.wh.` files.
    pub whiteouts: Vec<RawPath>,
    /// Directories a layer hides the lower layers' contents of: `.wh..wh..opq` files.
    pub opaque: Vec<RawPath>,
    /// Every non-directory seen, kept or not.
    pub files_seen: u64,
    pub unreadable: Vec<(RawPath, Unreadable)>,
}

/// What to read of a file, decided from its path alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    Nothing,
    /// Keep the file if it is TZif.
    MaybeTzif,
    /// `/etc/localtime`: keep it if it is TZif, and note it if not.
    Localtime,
    Text(Lines),
    /// Keep the release assignments of a Python `__init__.py`, if it has any.
    PythonInit,
    Jdk,
    Icu,
    Archive(ArchiveKind),
}

/// The file name of an absolute path.
pub fn file_name(path: &[u8]) -> &[u8] {
    split_last(path).1
}

/// A path's directory and file name: `/a/b` gives `/a` and `b`, and `/a` gives `/` and
/// `a`.
pub fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(0) => (b"/", &path[1..]),
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (b"", path),
    }
}

/// Whether `name` holds `part`.
fn contains(name: &[u8], part: &[u8]) -> bool {
    name.windows(part.len()).any(|w| w == part)
}

pub fn wanted(path: &[u8]) -> Wanted {
    let name = file_name(path);
    if name == b"tzdb.dat" {
        return Wanted::Jdk;
    }
    if icu::is_data_file(name) || name == b"zoneinfo64.res" {
        return Wanted::Icu;
    }
    if name.ends_with(b".zip") {
        return Wanted::Archive(ArchiveKind::Zip);
    }
    if contains(name, b"zoneinfo") && is_tar_name(name) {
        return Wanted::Archive(ArchiveKind::Tar);
    }
    if path == b"/etc/localtime" {
        return Wanted::Localtime;
    }
    let by_path = TEXT_PATHS.iter().find(|(p, _)| p.as_bytes() == path);
    if let Some(&(_, lines)) = by_path.or_else(|| TEXT_NAMES.iter().find(|(n, _)| n.as_bytes() == name)) {
        return Wanted::Text(lines);
    }
    if name == b"__init__.py" {
        return Wanted::PythonInit;
    }
    Wanted::MaybeTzif
}

fn is_tar_name(name: &[u8]) -> bool {
    name.ends_with(b".tar.gz") || name.ends_with(b".tgz") || name.ends_with(b".tar")
}

/// The lines of a text that `lines` keeps, each ending in a newline. A line longer than
/// [`MAX_LINE`] is skipped as it is read.
fn read_lines(reader: impl Read, lines: Lines) -> io::Result<String> {
    let mut reader = BufReader::new(reader);
    let mut out = String::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut reader).take(MAX_LINE).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(out);
        }
        // Shorter than the limit, the line ended at a newline or the end of the input.
        let whole = (n as u64) < MAX_LINE
            || line.ends_with(b"\n")
            || match reader.fill_buf()?.first() {
                None => true,
                Some(b'\n') => {
                    reader.consume(1);
                    line.push(b'\n');
                    true
                }
                Some(_) => {
                    skip_line(&mut reader)?;
                    false
                }
            };
        let keep = whole
            && match lines {
                Lines::First => true,
                Lines::Starting(starts) => {
                    let text = line.trim_ascii_start();
                    starts.iter().any(|s| text.starts_with(s.as_bytes()))
                }
            };
        if keep {
            out.push_str(&String::from_utf8_lossy(&line));
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        if lines == Lines::First {
            return Ok(out);
        }
    }
}

/// Read past the rest of a line without holding it.
fn skip_line(reader: &mut impl BufRead) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(i) => {
                reader.consume(i + 1);
                return Ok(());
            }
            None => {
                let n = buf.len();
                reader.consume(n);
            }
        }
    }
}

/// Remove `.` and `..` lexically from a path, made absolute: `..` at the root stays at
/// the root, as in a chroot.
pub fn normalize(path: &[u8]) -> RawPath {
    let mut out: Vec<&[u8]> = Vec::new();
    for c in path.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    absolute(&out)
}

/// The absolute path of these components.
fn absolute(components: &[&[u8]]) -> RawPath {
    let mut path = Vec::new();
    for c in components {
        path.push(b'/');
        path.extend_from_slice(c);
    }
    if path.is_empty() {
        path.push(b'/');
    }
    RawPath::from(path)
}

/// The absolute path of `rel` relative to the directory `dir`.
pub fn join(dir: &[u8], rel: &[u8]) -> RawPath {
    if rel.starts_with(b"/") { normalize(rel) } else { normalize(&[dir, b"/", rel].concat()) }
}

impl Tree {
    /// Read what [`wanted`] asked for of the file at `path`; `None` if the file turns out
    /// not to be wanted. Only zips from a stream are read whole, since a zip's directory is
    /// at its end; `len`, the stream's size for the file, if it has one, sizes the buffer for
    /// them. A tar that breaks off gives the entries before the break, and the break is
    /// recorded as unreadable.
    fn read(
        &mut self,
        path: &RawPath,
        wanted: Wanted,
        reader: impl Read,
        len: Option<u64>,
    ) -> Result<Option<File>, Unreadable> {
        Ok(match wanted {
            Wanted::Nothing => None,
            Wanted::Icu => Some(File::Icu),
            Wanted::Text(lines) => Some(File::Text(read_lines(reader, lines)?)),
            Wanted::Jdk => Some(File::Jdk(match jdk::read_header_from(BufReader::new(reader)) {
                Ok(header) => Ok(header),
                Err(jdk::ReadError::Format(e)) => Err(e),
                Err(jdk::ReadError::Io(e)) => return Err(e.into()),
            })),
            Wanted::PythonInit => {
                let text = read_lines(reader, Lines::Starting(&PYTHON_VERSION_NAMES))?;
                (!text.is_empty()).then_some(File::Text(text))
            }
            Wanted::MaybeTzif => match tzif::read(reader)? {
                Sniffed::Tzif(bytes) => Some(File::Tzif(bytes)),
                Sniffed::NotTzif => None,
            },
            Wanted::Localtime => Some(match tzif::read(reader)? {
                Sniffed::Tzif(bytes) => File::Tzif(bytes),
                Sniffed::NotTzif => File::NotTzif,
            }),
            Wanted::Archive(ArchiveKind::Tar) => {
                let TarEntries { entries, error } = source::tar_entries(reader);
                if let Some(e) = error {
                    self.unreadable.push((path.clone(), Unreadable::Tar(Arc::new(e))));
                }
                Some(File::Archive(ArchiveKind::Tar, entries))
            }
            Wanted::Archive(ArchiveKind::Zip) => {
                let mut bytes = Vec::new();
                // A size the stream claims but doesn't back only costs a smaller buffer.
                if let Some(len) = len.and_then(|n| usize::try_from(n).ok()) {
                    let _ = bytes.try_reserve_exact(len);
                }
                let mut reader = reader;
                reader.read_to_end(&mut bytes)?;
                Some(File::Archive(ArchiveKind::Zip, source::zip_entries(io::Cursor::new(bytes))?))
            }
        })
    }

    /// Record a file found at `path`, by what [`wanted`] asks of it.
    pub fn add_file(&mut self, path: RawPath, wanted: Wanted, reader: impl Read, len: Option<u64>) {
        self.files_seen += 1;
        match self.read(&path, wanted, reader, len) {
            Ok(Some(File::Archive(kind, entries))) => self.add_archive(path, kind, entries),
            Ok(Some(file)) => {
                self.files.insert(path, Arc::new(file));
            }
            Ok(None) => {}
            Err(e) => self.unreadable.push((path, e)),
        }
    }

    /// Record a zip archive on disk, reading only its directory and its TZif entries.
    pub fn add_zip_file(&mut self, path: RawPath, file: std::fs::File) {
        self.files_seen += 1;
        match source::zip_entries(file) {
            Ok(entries) => self.add_archive(path, ArchiveKind::Zip, entries),
            Err(e) => self.unreadable.push((path, e.into())),
        }
    }

    /// Record an archive's entries. Entries that couldn't be read are the problems of a
    /// copy if the archive holds TZif entries too; otherwise there is no copy, only
    /// unreadable files (`archive!/entry`), such as the encrypted entries of a zip
    /// that has nothing to do with time zones.
    fn add_archive(&mut self, path: RawPath, kind: ArchiveKind, entries: Vec<ArchiveEntry>) {
        if entries.iter().any(|(_, contents)| contents.is_ok()) {
            self.files.insert(path, Arc::new(File::Archive(kind, entries)));
            return;
        }
        for (entry, contents) in entries {
            if let Err(e) = contents {
                self.unreadable.push((in_archive(&path, &entry), Unreadable::Entry(e)));
            }
        }
    }

    /// Resolve every symlink in `path`, as if the tree's root were `/`. `None` for a loop
    /// or a chain of more than [`MAX_SYMLINKS`] links.
    pub fn resolve(&self, path: &[u8]) -> Option<RawPath> {
        fn components(p: &[u8]) -> Vec<&[u8]> {
            p.split(|&b| b == b'/').rev().collect()
        }
        let mut rest: Vec<&[u8]> = components(path);
        let mut done: Vec<&[u8]> = Vec::new();
        let mut hops = 0;
        while let Some(c) = rest.pop() {
            match c {
                b"" | b"." => continue,
                b".." => {
                    done.pop();
                    continue;
                }
                _ => done.push(c),
            }
            if let Some(target) = self.symlinks.get(absolute(&done).as_bytes()) {
                hops += 1;
                if hops > MAX_SYMLINKS {
                    return None;
                }
                done.pop();
                if target.starts_with(b"/") {
                    done.clear();
                }
                rest.extend(components(target));
            }
        }
        Some(absolute(&done))
    }

    /// Where the file or link `path` names is: every symlink resolved but the last
    /// component.
    pub fn resolve_parent(&self, path: &[u8]) -> Option<RawPath> {
        let path = normalize(path);
        match split_last(&path) {
            (dir, name) if !name.is_empty() => Some(join(&self.resolve(dir)?, name)),
            _ => Some(path),
        }
    }

    /// The lines kept of the text file at `path`, following symlinks.
    pub fn text(&self, path: &[u8]) -> Option<&str> {
        match &**self.files.get(&self.resolve(path)?)? {
            File::Text(text) => Some(text),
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

    fn remove(&mut self, path: &[u8]) {
        self.files.remove(path);
        self.symlinks.remove(path);
        self.dirs.remove(path);
    }

    /// Remove everything below the directory `dir`. Paths below it sort together, so
    /// finding them takes a range query, not a pass over the tree.
    fn remove_under(&mut self, dir: &[u8]) {
        let prefix = if dir == b"/" { dir.to_vec() } else { [dir, b"/"].concat() };
        let under = |keys: &mut dyn Iterator<Item = &RawPath>| -> Vec<RawPath> {
            keys.take_while(|p| p.starts_with(&prefix)).cloned().collect()
        };
        let from = (Bound::Included(prefix.as_slice()), Bound::Unbounded);
        for p in under(&mut self.files.range::<[u8], _>(from).map(|(p, _)| p)) {
            self.files.remove(&p);
        }
        for p in under(&mut self.symlinks.range::<[u8], _>(from).map(|(p, _)| p)) {
            self.symlinks.remove(&p);
        }
        for p in under(&mut self.dirs.range::<[u8], _>(from)) {
            self.dirs.remove(&p);
        }
    }

    /// Drop everything at or below each of `excludes`.
    pub fn exclude(&mut self, excludes: &[RawPath]) {
        for x in excludes {
            self.remove(x);
            self.remove_under(x);
        }
    }
}

/// The path of an archive's entry: `archive!/entry`.
pub fn in_archive(archive: &[u8], entry: &[u8]) -> RawPath {
    RawPath::from([archive, b"!/", entry].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(links: &[(&str, &str)], files: &[&str]) -> Tree {
        let mut t = Tree::default();
        for (from, to) in links {
            t.symlinks.insert((*from).into(), (*to).into());
        }
        for f in files {
            t.files.insert((*f).into(), Arc::new(File::Icu));
        }
        t
    }

    #[test]
    fn resolves_like_a_chroot() {
        let resolve = |t: &Tree, p: &str| t.resolve(p.as_bytes()).map(|p| p.to_string());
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
        assert_eq!(resolve(&t, "/etc/localtime").as_deref(), Some("/usr/share/zoneinfo/Etc/UTC"));
        assert_eq!(resolve(&t, "/usr/share/zoneinfo/UTC").as_deref(), Some("/usr/share/zoneinfo/Etc/UTC"));
        // A link in the middle of a path.
        assert_eq!(resolve(&t, "/lib/x/y").as_deref(), Some("/usr/lib/x/y"));
        // `..` stops at the root, so nothing leaves the tree.
        assert_eq!(resolve(&t, "/lib/evil").as_deref(), Some("/etc/passwd"));
        assert_eq!(resolve(&t, "/loop"), None);
        assert_eq!(resolve(&t, "/").as_deref(), Some("/"));
    }

    #[test]
    fn splits_and_joins_paths() {
        assert_eq!(split_last(b"/a/b"), (&b"/a"[..], &b"b"[..]));
        assert_eq!(split_last(b"/a"), (&b"/"[..], &b"a"[..]));
        assert_eq!(split_last(b"/"), (&b"/"[..], &b""[..]));
        assert_eq!(normalize(b"a/./b/../c//d/"), "/a/c/d");
        assert_eq!(normalize(b"/../.."), "/");
        assert_eq!(join(b"/etc", b"../usr/share/zoneinfo/UTC"), "/usr/share/zoneinfo/UTC");
        assert_eq!(join(b"/etc", b"/opt/x"), "/opt/x");
        assert_eq!(normalize(b"/bad\xff/x"), RawPath::from(&b"/bad\xff/x"[..]));
    }

    #[test]
    fn layers_hide_and_replace() {
        let mut lower =
            tree(&[("/link", "/a")], &["/a", "/gone", "/dir/x", "/dir/y/z", "/dirx", "/opaque/old", "/became-dir"]);
        let mut upper = tree(&[], &["/opaque/new", "/became-dir/inner", "/link"]);
        upper.whiteouts = vec!["/gone".into(), "/dir".into()];
        upper.opaque = vec!["/opaque".into()];
        upper.dirs.insert("/became-dir".into());
        lower.apply_layer(upper);
        let files: Vec<String> = lower.files.keys().map(RawPath::to_string).collect();
        assert_eq!(files, ["/a", "/became-dir/inner", "/dirx", "/link", "/opaque/new"]);
        assert!(lower.symlinks.is_empty());
    }

    #[test]
    fn wants_by_name() {
        let wanted = |p: &str| wanted(p.as_bytes());
        assert_eq!(wanted("/usr/lib/jvm/lib/tzdb.dat"), Wanted::Jdk);
        assert_eq!(wanted("/usr/local/go/lib/time/zoneinfo.zip"), Wanted::Archive(ArchiveKind::Zip));
        assert_eq!(wanted("/x/dateutil-zoneinfo.tar.gz"), Wanted::Archive(ArchiveKind::Tar));
        assert_eq!(wanted("/x/backup.tar.gz"), Wanted::MaybeTzif);
        assert_eq!(wanted("/etc/localtime"), Wanted::Localtime);
        assert_eq!(wanted("/srv/etc/localtime"), Wanted::MaybeTzif);
        assert_eq!(wanted("/etc/timezone"), Wanted::Text(Lines::First));
        assert_eq!(wanted("/usr/share/zoneinfo/tzdata.zi"), Wanted::Text(Lines::First));
        assert_eq!(wanted("/var/lib/pgsql/data/postgresql.conf"), Wanted::Text(TEXT_NAMES[3].1));
        assert_eq!(wanted("/usr/share/zoneinfo/UTC"), Wanted::MaybeTzif);
    }

    #[test]
    fn reads_only_what_is_wanted() {
        let read = |w, b: &[u8]| Tree::default().read(&"/x".into(), w, b, None).unwrap();
        assert!(matches!(read(Wanted::MaybeTzif, b"TZif2rest"), Some(File::Tzif(b)) if b == b"TZif2rest"));
        assert!(read(Wanted::MaybeTzif, b"#!/bin/sh").is_none());
        assert!(matches!(read(Wanted::Localtime, b"#!/bin/sh"), Some(File::NotTzif)));
        assert!(read(Wanted::PythonInit, b"import os").is_none());
        let text = |w, b: &[u8]| match read(w, b) {
            Some(File::Text(t)) => t,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            text(Wanted::PythonInit, b"import os\n    OLSON_VERSION = '2023c'"),
            "    OLSON_VERSION = '2023c'\n"
        );
        assert_eq!(text(Wanted::Text(Lines::First), b"2024a\nmore\n"), "2024a\n");
        assert_eq!(text(Wanted::Text(Lines::First), b""), "");
        let pg = Wanted::Text(Lines::Starting(&["timezone"]));
        assert_eq!(
            text(pg, b"# timezone = 'UTC'\nmax_connections = 9\n timezone = 'Asia/Tokyo'\n"),
            " timezone = 'Asia/Tokyo'\n"
        );
    }

    /// Lines too long to hold anything tzscan reads are passed over, not kept, and the
    /// lines after them still count; a long first line means no first line.
    #[test]
    fn skips_long_lines() {
        let long = vec![b'x'; MAX_LINE as usize * 3];
        let input = [&long[..], b"\nDATA=2024a\n", &long[..], b"DATA=no newline after a long line"].concat();
        let read = |lines| match Tree::default().read(&"/x".into(), Wanted::Text(lines), &input[..], None).unwrap() {
            Some(File::Text(t)) => t,
            other => panic!("{other:?}"),
        };
        assert_eq!(read(Lines::Starting(&["DATA"])), "DATA=2024a\n");
        assert_eq!(read(Lines::First), "");
        // A line exactly as long as the limit, without a newline, is whole.
        let exact = [b"DATA=".as_slice(), &vec![b'1'; MAX_LINE as usize - 5]].concat();
        match Tree::default().read(&"/x".into(), Wanted::Text(Lines::Starting(&["DATA"])), &exact[..], None).unwrap() {
            Some(File::Text(t)) => assert_eq!(t.len(), MAX_LINE as usize + 1),
            other => panic!("{other:?}"),
        }
    }

    /// An archive whose only entries couldn't be read gives unreadable files, not a copy.
    #[test]
    fn unreadable_archives_are_not_copies() {
        let error = || Err(EntryError::Io(Arc::new(io::Error::other("encrypted"))));
        let mut t = Tree::default();
        let entries = vec![("certs/a.pem".into(), error())];
        t.add_archive("/x/certs.zip".into(), ArchiveKind::Zip, entries);
        assert!(t.files.is_empty());
        let unreadable: Vec<String> = t.unreadable.iter().map(|(p, _)| p.to_string()).collect();
        assert_eq!(unreadable, ["/x/certs.zip!/certs/a.pem"]);
        let entries = vec![("UTC".into(), Ok(b"TZif2".to_vec())), ("Bad".into(), error())];
        t.add_archive("/x/zones.zip".into(), ArchiveKind::Zip, entries);
        assert!(matches!(&*t.files[&b"/x/zones.zip"[..]], File::Archive(_, e) if e.len() == 2));
    }

    /// A tar that breaks off keeps the entries before the break; the break is unreadable.
    #[test]
    fn keeps_what_a_broken_tar_holds() {
        let mut b = tar::Builder::new(Vec::new());
        for name in ["UTC", "Zulu"] {
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_cksum();
            b.append_data(&mut h, name, &b"TZif2"[..]).unwrap();
        }
        let whole = b.into_inner().unwrap();
        let mut t = Tree::default();
        let path = "/x/zoneinfo.tar";
        t.add_file(path.into(), wanted(path.as_bytes()), &whole[..1024 + 100], None);
        assert!(matches!(&*t.files[path.as_bytes()], File::Archive(_, e) if e.len() == 1));
        let [(at, Unreadable::Tar(e))] = &t.unreadable[..] else { panic!("{:?}", t.unreadable) };
        assert_eq!(at, path);
        assert!(e.to_string().starts_with("cannot read past UTC: "), "{e}");
    }
}
