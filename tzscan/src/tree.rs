//! An in-memory view of a filesystem: every path seen, the target of every symlink, and
//! the contents of only the files tzscan reads. A live directory, a root filesystem tar
//! and an image's layers all become a [`Tree`], so the scan never touches disk.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read};
use std::ops::{Bound, Deref};
use std::sync::Arc;

use serde::Serialize;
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
    /// Lines that start, after any indentation, with one of these, in any case.
    Starting(&'static [&'static str]),
}

/// Text files read by path, wherever they are found, and the lines kept of each.
const TEXT_PATHS: [(&str, Lines); 2] =
    [("/etc/timezone", Lines::First), ("/etc/sysconfig/clock", Lines::Starting(&["ZONE="]))];

/// Text files read by name, wherever they are found, and the lines kept of each: release
/// labels, and configuration naming zones.
const TEXT_NAMES: [(&str, Lines); 5] = [
    ("+VERSION", Lines::First),
    ("tzdata.zi", Lines::First),
    ("update.bash", Lines::Starting(&["DATA"])),
    ("postgresql.conf", Lines::Starting(&POSTGRES_KEYS)),
    ("postgresql.auto.conf", Lines::Starting(&POSTGRES_KEYS)),
];

/// The postgres settings that name zones, as lines start; postgres takes names in any case.
const POSTGRES_KEYS: [&str; 2] = ["timezone", "log_timezone"];

/// The most symlinks followed in resolving one path, as in Linux.
pub const MAX_SYMLINKS: usize = 40;

/// The longest line kept. Every line tzscan reads is short; a longer line is skipped
/// without being held.
pub const MAX_LINE: u64 = 64 << 10;

/// A path in a [`Tree`]: absolute and normalized, so `/`, or `/` before components
/// joined by `/`, none of them empty, `.` or `..`. Bytes, as the filesystem has them.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreePath(RawPath);

impl TreePath {
    pub fn root() -> TreePath {
        TreePath(RawPath::from("/"))
    }

    /// `path` made absolute, with `.` and `..` taken away by their names alone: `..` at
    /// the root stays at the root, as in a chroot. For paths as an archive writes them;
    /// [`Tree::resolve`] follows symlinks before `..`.
    pub fn new(path: &[u8]) -> TreePath {
        let mut components: Vec<&[u8]> = Vec::new();
        for c in path.split(|&b| b == b'/') {
            match c {
                b"" | b"." => {}
                b".." => {
                    components.pop();
                }
                c => components.push(c),
            }
        }
        TreePath::of(&components)
    }

    /// The path of these components, each of them a name in its directory.
    fn of(components: &[&[u8]]) -> TreePath {
        let mut path = Vec::new();
        for c in components {
            path.push(b'/');
            path.extend_from_slice(c);
        }
        if path.is_empty() {
            path.push(b'/');
        }
        TreePath(RawPath::from(path))
    }

    /// `rel` from this directory, by names alone, as [`TreePath::new`] takes them; an
    /// absolute `rel` starts from the root.
    pub fn join(&self, rel: &[u8]) -> TreePath {
        if rel.starts_with(b"/") { TreePath::new(rel) } else { TreePath::new(&[self.as_bytes(), b"/", rel].concat()) }
    }

    /// The entry `name` in this directory. A name read from a directory is one component,
    /// and is added as it is; anything else is joined.
    pub fn child(&self, name: &[u8]) -> TreePath {
        if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
            return self.join(name);
        }
        let dir = self.as_bytes();
        let mut path = Vec::with_capacity(dir.len() + 1 + name.len());
        path.extend_from_slice(dir);
        if dir != b"/" {
            path.push(b'/');
        }
        path.extend_from_slice(name);
        TreePath(RawPath::from(path))
    }

    /// The directory this path is in; the root is its own.
    pub fn parent(&self) -> TreePath {
        TreePath(RawPath::from(split_last(self).0))
    }

    /// The last component; empty for the root.
    pub fn file_name(&self) -> &[u8] {
        split_last(self).1
    }

    /// The path without its leading `/`, as an archive entry's path is.
    pub fn relative(&self) -> &[u8] {
        self.strip_prefix(b"/").unwrap_or(self)
    }

    /// The paths of this path's directories, from the root down, not this path itself.
    fn ancestors(&self) -> impl Iterator<Item = &[u8]> {
        let path = self.as_bytes();
        let root = (path != b"/").then_some(&b"/"[..]);
        let below = path.iter().enumerate().skip(1).filter(|&(_, &b)| b == b'/').filter_map(|(i, _)| path.get(..i));
        root.into_iter().chain(below)
    }

    /// Whether this path is `dir` or below it.
    fn is_at_or_under(&self, dir: &[u8]) -> bool {
        self.as_bytes() == dir || self.ancestors().any(|a| a == dir)
    }
}

impl Deref for TreePath {
    type Target = RawPath;

    fn deref(&self) -> &RawPath {
        &self.0
    }
}

/// So that maps keyed by tree paths can be searched by `&[u8]`; the order is the same.
impl Borrow<[u8]> for TreePath {
    fn borrow(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl From<TreePath> for RawPath {
    fn from(TreePath(path): TreePath) -> RawPath {
        path
    }
}

impl fmt::Display for TreePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for TreePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for TreePath {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl PartialEq<str> for TreePath {
    fn eq(&self, other: &str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl PartialEq<&str> for TreePath {
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

/// A path's directory and last component: `/a/b` gives `/a` and `b`, `/a` gives `/` and
/// `a`, and `/` gives `/` and nothing.
fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(0) => (b"/", path.get(1..).unwrap_or_default()),
        Some(i) => (path.get(..i).unwrap_or_default(), path.get(i + 1..).unwrap_or_default()),
        None => (b"", path),
    }
}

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
    #[error("entry {entry}: {error}")]
    Entry { entry: RawPath, error: EntryError },
    /// A hard link in a tar stream to a file read for another purpose, by its own
    /// name, and not kept for this one; a stream can't be read again.
    #[error("hard link to {target}, which was read for another purpose and can't be read again for this one")]
    HardLink { target: TreePath },
    /// A link in a tar with no target.
    #[error("a link with no target")]
    NoTarget,
    /// A layer's whiteout naming no file in its directory: `.wh.`, `.wh..` or `.wh...`.
    #[error("a whiteout that names no file")]
    Whiteout,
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
    pub files: BTreeMap<TreePath, Arc<File>>,
    /// Symlinks and their targets, as written.
    pub symlinks: BTreeMap<TreePath, RawPath>,
    /// Directories; only image layers need them, to tell when a directory replaces a
    /// lower layer's file.
    pub dirs: BTreeSet<TreePath>,
    /// Paths a layer deletes from the layers below it: `.wh.` files.
    pub whiteouts: BTreeSet<TreePath>,
    /// Directories a layer hides the lower layers' contents of: `.wh..wh..opq` files.
    pub opaque: BTreeSet<TreePath>,
    /// Every non-directory seen, kept or not.
    pub files_seen: u64,
    pub unreadable: Vec<(TreePath, Unreadable)>,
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

/// Whether `name` holds `part`; everything holds nothing.
fn contains(name: &[u8], part: &[u8]) -> bool {
    part.is_empty() || name.windows(part.len()).any(|w| w == part)
}

pub fn wanted(path: &TreePath) -> Wanted {
    let name = path.file_name();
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
    if *path == "/etc/localtime" {
        return Wanted::Localtime;
    }
    let by_path = TEXT_PATHS.iter().find(|(p, _)| p.as_bytes() == path.as_bytes());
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
                    starts.iter().any(|s| text.get(..s.len()).is_some_and(|t| t.eq_ignore_ascii_case(s.as_bytes())))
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

/// What was kept of a file, and why a tar couldn't be read to its end, if it couldn't.
#[derive(Debug, Default)]
struct Kept {
    file: Option<File>,
    broken: Option<TarError>,
}

impl From<File> for Kept {
    fn from(file: File) -> Self {
        Kept { file: Some(file), broken: None }
    }
}

/// Read what [`wanted`] asked for of a file; nothing if the file turns out not to be
/// wanted. A tar that breaks off gives the entries before the break.
fn read(wanted: Wanted, reader: impl Read) -> Result<Kept, Unreadable> {
    Ok(match wanted {
        Wanted::Nothing => Kept::default(),
        Wanted::Icu => File::Icu.into(),
        Wanted::Text(lines) => File::Text(read_lines(reader, lines)?).into(),
        Wanted::Jdk => File::Jdk(match jdk::read_header_from(BufReader::new(reader)) {
            Ok(header) => Ok(header),
            Err(jdk::ReadError::Format(e)) => Err(e),
            Err(jdk::ReadError::Io(e)) => return Err(e.into()),
        })
        .into(),
        Wanted::PythonInit => {
            let text = read_lines(reader, Lines::Starting(&PYTHON_VERSION_NAMES))?;
            Kept { file: (!text.is_empty()).then_some(File::Text(text)), broken: None }
        }
        Wanted::MaybeTzif => match tzif::read(reader)? {
            Sniffed::Tzif(bytes) => File::Tzif(bytes).into(),
            Sniffed::NotTzif => Kept::default(),
        },
        Wanted::Localtime => match tzif::read(reader)? {
            Sniffed::Tzif(bytes) => File::Tzif(bytes),
            Sniffed::NotTzif => File::NotTzif,
        }
        .into(),
        Wanted::Archive(ArchiveKind::Tar) => {
            let TarEntries { entries, error } = source::tar_entries(reader);
            Kept { file: Some(File::Archive(ArchiveKind::Tar, entries)), broken: error }
        }
        Wanted::Archive(ArchiveKind::Zip) => {
            File::Archive(ArchiveKind::Zip, source::zip_stream_entries(reader)?).into()
        }
    })
}

impl Tree {
    /// Record a file found at `path`, by what [`wanted`] asks of it.
    pub fn add_file(&mut self, path: TreePath, wanted: Wanted, reader: impl Read) {
        self.files_seen += 1;
        match read(wanted, reader) {
            Ok(Kept { file, broken }) => {
                if let Some(e) = broken {
                    self.unreadable.push((path.clone(), Unreadable::Tar(Arc::new(e))));
                }
                match file {
                    Some(File::Archive(kind, entries)) => self.add_archive(path, kind, entries),
                    Some(file) => {
                        self.files.insert(path, Arc::new(file));
                    }
                    None => {}
                }
            }
            Err(e) => self.unreadable.push((path, e)),
        }
    }

    /// Record a hard link in a tar to an earlier entry, `target`: share what was kept of
    /// the target, and what kept it from being read, when reading it for its own path
    /// kept what this path wants.
    pub fn add_hard_link(&mut self, path: TreePath, target: TreePath) {
        let failed: Vec<Unreadable> =
            self.unreadable.iter().filter(|(p, _)| *p == target).map(|(_, e)| e.clone()).collect();
        let kept = self.files.get(&target).cloned();
        let kept = match (wanted(&path), wanted(&target)) {
            (Wanted::Nothing, _) => return,
            (link, target) if link == target => kept,
            // Both are TZif or not: read for one, it is known for the other.
            (link @ (Wanted::MaybeTzif | Wanted::Localtime), Wanted::MaybeTzif | Wanted::Localtime) => {
                match kept.as_deref() {
                    Some(File::Tzif(_)) => kept,
                    _ => (link == Wanted::Localtime && failed.is_empty()).then(|| Arc::new(File::NotTzif)),
                }
            }
            _ => {
                self.unreadable.push((path, Unreadable::HardLink { target }));
                return;
            }
        };
        if let Some(file) = kept {
            self.files.insert(path.clone(), file);
        }
        self.unreadable.extend(failed.into_iter().map(|e| (path.clone(), e)));
    }

    /// Record a zip archive on disk, reading only its directory and its TZif entries.
    pub fn add_zip_file(&mut self, path: TreePath, file: std::fs::File) {
        self.files_seen += 1;
        match source::zip_entries(io::BufReader::new(file)) {
            Ok(entries) => self.add_archive(path, ArchiveKind::Zip, entries),
            Err(e) => self.unreadable.push((path, e.into())),
        }
    }

    /// Record an archive's entries. Entries that couldn't be read are the problems of a
    /// copy if the archive holds TZif entries too; otherwise there is no copy, only the
    /// archive's unreadable entries, such as the encrypted entries of a zip that has
    /// nothing to do with time zones.
    fn add_archive(&mut self, path: TreePath, kind: ArchiveKind, entries: Vec<ArchiveEntry>) {
        if entries.iter().any(|(_, contents)| contents.is_ok()) {
            self.files.insert(path, Arc::new(File::Archive(kind, entries)));
            return;
        }
        for (entry, contents) in entries {
            if let Err(error) = contents {
                self.unreadable.push((path.clone(), Unreadable::Entry { entry, error }));
            }
        }
    }

    /// Resolve every symlink in `path`, as if the tree's root were `/`, before taking
    /// each `..`, as the kernel does. `None` for a loop or a chain of more than
    /// [`MAX_SYMLINKS`] links.
    pub fn resolve(&self, path: &[u8]) -> Option<TreePath> {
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
            if let Some(target) = self.symlinks.get(TreePath::of(&done).as_bytes()) {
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
        Some(TreePath::of(&done))
    }

    /// Where the file or link `path` names is: every symlink resolved but in the last
    /// component.
    pub fn resolve_parent(&self, path: &[u8]) -> Option<TreePath> {
        match split_last(path) {
            (_, b"" | b"." | b"..") => self.resolve(path),
            (dir, name) => Some(self.resolve(dir)?.child(name)),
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
        // What this layer couldn't read is gone with what hides it, before it changes.
        self.unreadable.retain(|(path, _)| !upper.hides(path));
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

    /// Whether this layer hides what a lower one has at `path`: deletes or replaces it,
    /// or a directory it is in.
    fn hides(&self, path: &TreePath) -> bool {
        let replaced =
            |p: &[u8]| self.files.contains_key(p) || self.symlinks.contains_key(p) || self.whiteouts.contains(p);
        replaced(path) || self.dirs.contains(path) || path.ancestors().any(|a| replaced(a) || self.opaque.contains(a))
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
        let under = |keys: &mut dyn Iterator<Item = &TreePath>| -> Vec<TreePath> {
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

    /// Drop everything at or below each of `excludes`, what couldn't be read there too.
    pub fn exclude(&mut self, excludes: &[TreePath]) {
        for x in excludes {
            self.remove(x);
            self.remove_under(x);
        }
        self.unreadable.retain(|(path, _)| !excludes.iter().any(|x| path.is_at_or_under(x)));
    }
}

/// Where a tree in an archive is: `archive!/tree`.
pub fn in_archive(archive: &TreePath, tree: &[u8]) -> RawPath {
    RawPath::from([archive.as_bytes(), b"!/", tree].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(p: &str) -> TreePath {
        TreePath::new(p.as_bytes())
    }

    fn tree(links: &[(&str, &str)], files: &[&str]) -> Tree {
        let mut t = Tree::default();
        for (from, to) in links {
            t.symlinks.insert(at(from), (*to).into());
        }
        for f in files {
            t.files.insert(at(f), Arc::new(File::Icu));
        }
        t
    }

    fn paths<'a>(keys: impl Iterator<Item = &'a TreePath>) -> Vec<String> {
        keys.map(TreePath::to_string).collect()
    }

    #[test]
    fn makes_paths_normal() {
        assert_eq!(at("a/./b/../c//d/"), "/a/c/d");
        assert_eq!(at("/../.."), "/");
        assert_eq!(at(""), "/");
        assert_eq!(at("/etc").join(b"../usr/share/zoneinfo/UTC"), "/usr/share/zoneinfo/UTC");
        assert_eq!(at("/etc").join(b"/opt/x"), "/opt/x");
        assert_eq!(TreePath::new(b"/bad\xff/x").as_bytes(), b"/bad\xff/x");
        // A name from a directory is added as it is; anything else is joined.
        assert_eq!(TreePath::root().child(b"etc"), "/etc");
        assert_eq!(at("/etc").child(b"localtime"), "/etc/localtime");
        assert_eq!(at("/etc").child(b".."), "/");
        assert_eq!(at("/etc").child(b"a/../b"), "/etc/b");
        assert_eq!(at("/etc").child(b""), "/etc");
        assert_eq!(at("/a/b").parent(), "/a");
        assert_eq!(at("/a").parent(), "/");
        assert_eq!(TreePath::root().parent(), "/");
        assert_eq!(at("/a/b").file_name(), b"b");
        assert_eq!(TreePath::root().file_name(), b"");
        assert_eq!(at("/a/b").relative(), b"a/b");
        let ancestors =
            |p: &str| at(p).ancestors().map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>();
        assert_eq!(ancestors("/a/b/c"), ["/", "/a", "/a/b"]);
        assert_eq!(ancestors("/"), Vec::<String>::new());
        assert!(at("/a/b").is_at_or_under(b"/a") && at("/a").is_at_or_under(b"/a") && at("/a").is_at_or_under(b"/"));
        assert!(!at("/ab").is_at_or_under(b"/a"));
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

    /// `..` after a link to a directory goes up from where the link leads, as the kernel
    /// has it, not from where the link is.
    #[test]
    fn follows_links_before_going_up() {
        let t = tree(&[("/zi", "usr/share/zoneinfo"), ("/zi/UTC", "Etc/UTC")], &[]);
        let parent = |p: &str| t.resolve_parent(p.as_bytes()).map(|p| p.to_string());
        assert_eq!(parent("/zi/../localtime").as_deref(), Some("/usr/share/localtime"));
        assert_eq!(parent("/zi/UTC").as_deref(), Some("/usr/share/zoneinfo/UTC"));
        assert_eq!(parent("/zi/..").as_deref(), Some("/usr/share"));
        assert_eq!(parent("/").as_deref(), Some("/"));
    }

    #[test]
    fn layers_hide_and_replace() {
        let mut lower =
            tree(&[("/link", "/a")], &["/a", "/gone", "/dir/x", "/dir/y/z", "/dirx", "/opaque/old", "/became-dir"]);
        let mut upper = tree(&[], &["/opaque/new", "/became-dir/inner", "/link"]);
        upper.whiteouts = [at("/gone"), at("/dir")].into();
        upper.opaque = [at("/opaque")].into();
        upper.dirs.insert(at("/became-dir"));
        lower.apply_layer(upper);
        assert_eq!(paths(lower.files.keys()), ["/a", "/became-dir/inner", "/dirx", "/link", "/opaque/new"]);
        assert!(lower.symlinks.is_empty());
    }

    /// What a lower layer couldn't read goes with whatever hides it; what an excluded
    /// path couldn't read goes with it.
    #[test]
    fn unreadable_goes_with_its_path() {
        let unreadable = |paths: &[&str]| -> Vec<(TreePath, Unreadable)> {
            paths.iter().map(|p| (at(p), io::Error::other("unreadable").into())).collect()
        };
        let still = |t: &Tree| t.unreadable.iter().map(|(p, _)| p.to_string()).collect::<Vec<_>>();
        let mut lower = tree(&[], &[]);
        lower.unreadable = unreadable(&[
            "/gone",
            "/dir/x",
            "/opaque/old",
            "/replaced",
            "/became-file/x",
            "/became-dir",
            "/kept",
            "/dirx/y",
        ]);
        let mut upper = tree(&[("/became-file", "/x")], &["/replaced"]);
        upper.whiteouts = [at("/gone"), at("/dir")].into();
        upper.opaque = [at("/opaque")].into();
        upper.dirs.insert(at("/became-dir"));
        upper.unreadable = unreadable(&["/upper"]);
        lower.apply_layer(upper);
        assert_eq!(still(&lower), ["/kept", "/dirx/y", "/upper"]);

        let mut t = tree(&[], &["/proc/x", "/kept"]);
        t.unreadable = unreadable(&["/proc", "/proc/1/environ", "/process", "/kept/x"]);
        t.exclude(&[at("/proc")]);
        assert_eq!(still(&t), ["/process", "/kept/x"]);
        assert_eq!(paths(t.files.keys()), ["/kept"]);
    }

    #[test]
    fn wants_by_name() {
        let wanted = |p: &str| wanted(&at(p));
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
        assert!(contains(b"abc", b"") && contains(b"", b"") && contains(b"abc", b"bc") && !contains(b"ab", b"abc"));
    }

    fn kept(w: Wanted, b: &[u8]) -> Option<File> {
        let Kept { file, broken: None } = read(w, b).unwrap() else { panic!("only tars break") };
        file
    }

    #[test]
    fn reads_only_what_is_wanted() {
        match kept(Wanted::MaybeTzif, b"TZif2rest") {
            Some(File::Tzif(b)) if b == b"TZif2rest" => {}
            other => panic!("{other:?}"),
        }
        assert!(kept(Wanted::MaybeTzif, b"#!/bin/sh").is_none());
        match kept(Wanted::Localtime, b"#!/bin/sh") {
            Some(File::NotTzif) => {}
            other => panic!("{other:?}"),
        }
        assert!(kept(Wanted::PythonInit, b"import os").is_none());
        let text = |w, b: &[u8]| match kept(w, b) {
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
        let text = |lines, input: &[u8]| match kept(Wanted::Text(lines), input) {
            Some(File::Text(t)) => t,
            other => panic!("{other:?}"),
        };
        assert_eq!(text(Lines::Starting(&["DATA"]), &input), "DATA=2024a\n");
        assert_eq!(text(Lines::First, &input), "");
        // A line exactly as long as the limit, without a newline, is whole.
        let exact = [b"DATA=".as_slice(), &vec![b'1'; MAX_LINE as usize - 5]].concat();
        assert_eq!(text(Lines::Starting(&["DATA"]), &exact).len(), MAX_LINE as usize + 1);
    }

    /// A zip in a stream is read whole, by its directory, even when its entries' sizes
    /// come after their data, as a zip written to a stream has them.
    #[test]
    fn reads_zips_from_streams() {
        let mut w = zip::ZipWriter::new_stream(Vec::new());
        for (name, data) in [("UTC", &b"TZif2 and more"[..]), ("README", b"not a zone")] {
            w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            io::Write::write_all(&mut w, data).unwrap();
        }
        let bytes = w.finish().unwrap().into_inner();
        let Some(File::Archive(ArchiveKind::Zip, entries)) = kept(Wanted::Archive(ArchiveKind::Zip), &bytes) else {
            panic!("a zip")
        };
        let names: Vec<String> = entries.iter().map(|(p, c)| format!("{p} {}", c.is_ok())).collect();
        assert_eq!(names, ["UTC true"]);
    }

    /// An archive whose only entries couldn't be read gives unreadable files, not a copy.
    #[test]
    fn unreadable_archives_are_not_copies() {
        let error = || Err(EntryError::Io(Arc::new(io::Error::other("encrypted"))));
        let mut t = Tree::default();
        let entries = vec![("certs/a.pem".into(), error())];
        t.add_archive(at("/x/certs.zip"), ArchiveKind::Zip, entries);
        assert!(t.files.is_empty());
        let unreadable: Vec<String> = t.unreadable.iter().map(|(p, e)| format!("{p}: {e}")).collect();
        assert_eq!(unreadable, ["/x/certs.zip: entry certs/a.pem: unreadable: encrypted"]);
        let entries = vec![("UTC".into(), Ok(b"TZif2".to_vec())), ("Bad".into(), error())];
        t.add_archive(at("/x/zones.zip"), ArchiveKind::Zip, entries);
        match &*t.files[&b"/x/zones.zip"[..]] {
            File::Archive(_, e) if e.len() == 2 => {}
            other => panic!("{other:?}"),
        }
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
        let path = at("/x/zoneinfo.tar");
        t.add_file(path.clone(), wanted(&path), &whole[..1024 + 100]);
        match &*t.files[&path] {
            File::Archive(_, e) if e.len() == 1 => {}
            other => panic!("{other:?}"),
        }
        let [(broken, Unreadable::Tar(e))] = &t.unreadable[..] else { panic!("{:?}", t.unreadable) };
        assert_eq!(*broken, path);
        assert!(e.to_string().starts_with("cannot read past UTC: "), "{e}");
    }
}
