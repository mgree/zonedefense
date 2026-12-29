//! Loading zoneinfo trees from directories, zip files and tar archives.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use itertools::Itertools as _;
use serde::Serialize;
use thiserror::Error;
use tzdata_model::{TzdbInstance, Window};

use crate::compression::{self, DecompressError};
use crate::path::{RawPath, zone_name};
use crate::tzif::{Sniffed, TzifError};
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

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("{0}: {1}")]
    Io(RawPath, #[source] io::Error),
    #[error("{0}: zip archive: {1}")]
    Zip(RawPath, #[source] zip::result::ZipError),
    #[error("{0}: tar archive: {1}")]
    Tar(RawPath, #[source] TarError),
    #[error("{0}: {1}-compressed, which can't be read yet; decompress it first")]
    Compressed(RawPath, compression::Unsupported),
    #[error("{0}: not a directory, TZif file, zip or tar archive")]
    UnknownFormat(RawPath),
    #[error("{0}: no TZif data found")]
    Empty(RawPath),
    #[error("{0}: JDK tzdb.dat: {1}")]
    BadJdk(RawPath, #[source] jdk::TzdbDatError),
    #[error("{path}: JDK tzdb.dat (tzdb {releases}) is not supported yet")]
    UnsupportedJdk { path: RawPath, releases: JdkReleases },
}

/// The releases a JDK `tzdb.dat` names.
#[derive(Debug)]
pub struct JdkReleases(pub Vec<String>);

impl fmt::Display for JdkReleases {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let JdkReleases(releases) = self;
        if releases.is_empty() {
            return f.write_str("none listed");
        }
        let releases = releases.iter().format(", ");
        write!(f, "{releases}")
    }
}

/// Split a TZif file's relative path into its zoneinfo root and its zone name:
/// `usr/share/zoneinfo/America/Argentina/Salta` gives `usr/share/zoneinfo` and
/// `America/Argentina/Salta`.
pub fn split_zone_path(path: &[u8]) -> (RawPath, String) {
    let components: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    // Splitting gives one component at least, so the name has one at least too.
    let mut i = components.len() - 1;
    while i > 0 && AREAS.iter().any(|area| area.as_bytes() == components[i - 1]) {
        i -= 1;
    }
    (RawPath::from(components[..i].join(&b'/')), zone_name(&components[i..].join(&b'/')))
}

/// A file's TZif bytes, owned or lent, or why it could not be read.
pub type Contents<B = Vec<u8>> = Result<B, EntryError>;

/// A file's path, relative and without empty or `.` components, and its contents.
pub type ArchiveEntry<B = Vec<u8>> = (RawPath, Contents<B>);

/// TZif entries that share a zoneinfo root, their contents owned (`Vec<u8>`) or lent
/// (`&[u8]`).
#[derive(Debug, Default)]
pub struct Group<B = Vec<u8>> {
    /// The root's path; empty for an archive's top level.
    pub root: RawPath,
    /// Zone name and contents.
    pub entries: Vec<(String, Contents<B>)>,
}

/// Group entries by zoneinfo root.
pub fn group_entries<B>(entries: impl IntoIterator<Item = ArchiveEntry<B>>) -> Vec<Group<B>> {
    let mut groups: BTreeMap<RawPath, Group<B>> = BTreeMap::new();
    for (path, bytes) in entries {
        let (root, name) = split_zone_path(&path);
        let g = groups.entry(root.clone()).or_insert_with(|| Group { root, entries: Vec::new() });
        g.entries.push((name, bytes));
    }
    groups.into_values().collect()
}

/// Where a release label was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseSource {
    /// A `+VERSION` file in the tree.
    VersionFile,
    /// The first line of the tree's `tzdata.zi`.
    TzdataZi,
    /// An assignment to the named variable in the `__init__.py` above the tree: Python's
    /// `tzdata` (`IANA_VERSION`) and `pytz` (`OLSON_VERSION`) packages.
    PythonInit(&'static str),
    /// `DATA=` in the `update.bash` beside Go's `zoneinfo.zip`.
    GoUpdateBash,
    /// The header of a JDK `tzdb.dat`.
    JdkHeader,
}

impl fmt::Display for ReleaseSource {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ReleaseSource::VersionFile => f.write_str("+VERSION"),
            ReleaseSource::TzdataZi => f.write_str("tzdata.zi"),
            ReleaseSource::PythonInit(name) => write!(f, "../__init__.py {name}"),
            ReleaseSource::GoUpdateBash => f.write_str("update.bash DATA"),
            ReleaseSource::JdkHeader => f.write_str("tzdb.dat header"),
        }
    }
}

/// A tz release label, such as `2024a`, and where it was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub label: String,
    pub source: ReleaseSource,
}

impl Release {
    pub fn new(label: impl Into<String>, source: ReleaseSource) -> Release {
        Release { label: label.into(), source }
    }

    /// Builds from a git checkout label their data `unknown` or `unknown-dirty`.
    pub fn is_unknown(&self) -> bool {
        self.label.starts_with("unknown")
    }
}

/// Whether a copy's release labels name different releases. `unknown` labels name none.
pub fn releases_disagree(releases: &[Release]) -> bool {
    let mut known = releases.iter().filter(|r| !r.is_unknown());
    known.next().is_some_and(|first| known.any(|r| r.label != first.label))
}

/// Why an entry was not read as a zone or default. Cloneable, so that a scanner can keep
/// an archive's entries and still make a copy's instance from them.
#[derive(Clone, Debug, Error)]
pub enum EntryError {
    #[error(transparent)]
    Tzif(#[from] TzifError),
    #[error("skipped: {0}")]
    NotAZone(&'static str),
    #[error("unreadable: {0}")]
    Io(#[source] Arc<io::Error>),
    #[error("unreadable: {0}")]
    Zip(#[source] Arc<zip::result::ZipError>),
}

impl From<io::Error> for EntryError {
    fn from(e: io::Error) -> Self {
        EntryError::Io(Arc::new(e))
    }
}

impl From<zip::result::ZipError> for EntryError {
    fn from(e: zip::result::ZipError) -> Self {
        EntryError::Zip(Arc::new(e))
    }
}

/// An entry that could not be read as a zone or default.
#[derive(Debug)]
pub struct Problem {
    pub name: String,
    pub error: EntryError,
}

/// Parse the entries of a zoneinfo tree, by zone name, and expand them into an instance:
/// [`DEFAULTS`] as defaults, the rest as zones. Entries that can't be read are returned
/// as problems.
pub fn tzdb_from_entries<B: AsRef<[u8]>>(
    entries: impl IntoIterator<Item = (String, Contents<B>)>,
    window: Window,
) -> (TzdbInstance, Vec<Problem>) {
    let mut tzdb = TzdbInstance::new(window);
    let mut problems = Vec::new();
    for (name, contents) in entries {
        let file_name = name.rsplit('/').next().unwrap_or(&name);
        if let Some(&(_, why)) = NOT_ZONES.iter().find(|(n, _)| *n == file_name) {
            problems.push(Problem { name, error: EntryError::NotAZone(why) });
            continue;
        }
        match contents.and_then(|bytes| Ok(tzif::parse_raw(bytes.as_ref())?)) {
            Ok(raw) if DEFAULTS.contains(&name.as_str()) => tzdb.insert_default(name, &raw),
            Ok(raw) => tzdb.insert(name, &raw),
            Err(error) => problems.push(Problem { name, error }),
        }
    }
    (tzdb, problems)
}

/// Read a file if it starts with the TZif magic.
pub fn try_read_tzif(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let f = File::open(path)?;
    if !f.metadata()?.is_file() {
        return Ok(None);
    }
    Ok(match tzif::read(f)? {
        Sniffed::Tzif(bytes) => Some(bytes),
        Sniffed::NotTzif => None,
    })
}

/// Load a zoneinfo tree rooted at `dir`. Zone names are paths relative to `dir`. The
/// `posix/` and `right/` subtrees some distributions ship are separate copies and are
/// skipped. Files and directories that can't be read are problems, not errors: only an
/// unreadable `dir` is.
pub fn load_dir(dir: &Path, window: Window) -> Result<Loaded, LoadError> {
    // Walking from `dir` gives paths below it.
    let name_of = |path: &Path| zone_name(path.strip_prefix(dir).unwrap_or(path).as_os_str().as_bytes());
    let mut entries = Vec::new();
    let walker = walkdir::WalkDir::new(dir).follow_links(false).sort_by_file_name();
    let walker = walker.into_iter().filter_entry(|e| {
        !(e.depth() == 1
            && e.file_type().is_dir()
            && e.file_name().to_str().is_some_and(|n| n == "posix" || n == "right"))
    });
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) if e.depth() == 0 => return Err(LoadError::Io(dir.into(), e.into())),
            Err(e) => {
                let name = e.path().map(name_of).unwrap_or_default();
                entries.push((name, Err(io::Error::from(e).into())));
                continue;
            }
        };
        if entry.file_type().is_dir() {
            continue;
        }
        match try_read_tzif(entry.path()) {
            Ok(Some(bytes)) => entries.push((name_of(entry.path()), Ok(bytes))),
            Ok(None) => {}
            Err(e) => entries.push((name_of(entry.path()), Err(e.into()))),
        }
    }
    if entries.is_empty() {
        return Err(LoadError::Empty(dir.into()));
    }
    let (tzdb, problems) = tzdb_from_entries(entries, window);
    let releases = detect_dir_releases(dir);
    Ok(Loaded { tzdb, origin: Origin::Dir(dir.into()), releases, problems, broken: None })
}

/// TZif entries of a zip archive, as path components. Entries that can't be read are
/// returned with their errors. Each entry is read only as far as TZif could go (see
/// [`tzif::read`]), so a large archive of other files costs little more than its
/// directory.
pub fn zip_entries(archive: impl Read + Seek) -> Result<Vec<ArchiveEntry>, zip::result::ZipError> {
    let mut out = Vec::new();
    by_directory(&mut zip::ZipArchive::new(archive)?, |_| false, &mut out);
    Ok(out)
}

/// The entries `zip`'s central directory lists, but those `done` says were read already,
/// added to `out`.
fn by_directory<R: Read + Seek>(
    zip: &mut zip::ZipArchive<R>,
    done: impl Fn(&[u8]) -> bool,
    out: &mut Vec<ArchiveEntry>,
) {
    let skip: Vec<bool> = zip.file_names_raw().map(done).collect();
    for i in 0..zip.len() {
        if skip.get(i) == Some(&true) {
            continue;
        }
        let name = match zip.name_for_index(i) {
            Some(Ok(name)) => name.into_owned(),
            _ => format!("entry {i}"),
        };
        add_zip_entry(out, &name, zip.by_index(i));
    }
}

/// Add a zip entry to `out` if it is TZif, or with why it couldn't be read.
fn add_zip_entry<R: Read>(
    out: &mut Vec<ArchiveEntry>,
    name: &str,
    entry: zip::result::ZipResult<zip::read::ZipFile<'_, R>>,
) {
    let read = entry.and_then(|f| {
        if !f.is_file() {
            return Ok(None);
        }
        Ok(match tzif::read(f)? {
            Sniffed::Tzif(data) => Some(data),
            Sniffed::NotTzif => None,
        })
    });
    match read {
        Ok(Some(data)) => out.push((archive_path(name.as_bytes()), Ok(data))),
        Ok(None) => {}
        Err(e) => out.push((archive_path(name.as_bytes()), Err(e.into()))),
    }
}

/// TZif entries of a zip read as a stream, as [`zip_entries`] gives them. The zip is read
/// in one pass, by its local headers, holding nothing but each entry's TZif bytes, as
/// far as it can be: an entry whose sizes come after its data, as a zip written to a
/// stream has them, can't be read that way. From such an entry on, the rest of the
/// stream is held in memory and read by the central directory at its end.
pub fn zip_stream_entries(reader: impl Read) -> Result<Vec<ArchiveEntry>, zip::result::ZipError> {
    let mut stream = Recorder { inner: BufReader::new(reader), entry: Vec::new(), read: 0, start: 0 };
    let mut out = Vec::new();
    let mut done: HashSet<Vec<u8>> = HashSet::new();
    loop {
        stream.start_entry();
        match zip::read::read_zipfile_from_stream(&mut stream) {
            Ok(None) => return Ok(out),
            Ok(Some(f)) => {
                let name = match f.name() {
                    Ok(name) => name.into_owned(),
                    Err(_) => format!("entry {n}", n = done.len()),
                };
                done.insert(f.name_raw().to_vec());
                add_zip_entry(&mut out, &name, Ok(f));
            }
            Err(_) => break,
        }
    }
    let Recorder { inner: mut rest, entry: mut tail, start, .. } = stream;
    rest.read_to_end(&mut tail)?;
    let mut zip = zip::ZipArchive::new(Tail { skipped: start, tail, at: 0 })?;
    by_directory(&mut zip, |name| done.contains(name), &mut out);
    Ok(out)
}

/// The longest a zip's local header can be: its signature, fixed fields, and a name and
/// extra field of up to 64 KiB each.
const LOCAL_HEADER_MAX: usize = 4 + 26 + 2 * u16::MAX as usize;

/// A stream that keeps the bytes of the zip entry being read, up to the longest a local
/// header can be, so that reading can start again at that entry by other means.
struct Recorder<R> {
    inner: R,
    /// The bytes of the entry being read, from its local header on.
    entry: Vec<u8>,
    /// How many bytes have been read in all.
    read: u64,
    /// Where the entry being read starts.
    start: u64,
}

impl<R> Recorder<R> {
    fn start_entry(&mut self) {
        self.entry.clear();
        self.start = self.read;
    }
}

impl<R: Read> Read for Recorder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let read = buf.get(..n).ok_or_else(|| io::Error::other("a read claimed more bytes than it had room for"))?;
        self.read += n as u64;
        if self.entry.len() < LOCAL_HEADER_MAX {
            self.entry.extend_from_slice(read);
        }
        Ok(n)
    }
}

/// A zip whose first `skipped` bytes were read already and aren't held: they read as
/// zeros. The central directory lies past them, and only entries past them are read.
struct Tail {
    skipped: u64,
    tail: Vec<u8>,
    at: u64,
}

impl Read for Tail {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = match self.skipped.checked_sub(self.at).filter(|&before| before > 0) {
            Some(before) => {
                let n = buf.len().min(usize::try_from(before).unwrap_or(usize::MAX));
                buf.iter_mut().take(n).for_each(|b| *b = 0);
                n
            }
            None => {
                let from = usize::try_from(self.at.saturating_sub(self.skipped)).unwrap_or(usize::MAX);
                let rest = self.tail.get(from..).unwrap_or_default();
                let n = buf.len().min(rest.len());
                buf.iter_mut().zip(rest).for_each(|(b, r)| *b = *r);
                n
            }
        };
        self.at += n as u64;
        Ok(n)
    }
}

impl Seek for Tail {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let len = self.skipped + self.tail.len() as u64;
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => len.checked_add_signed(d),
            SeekFrom::Current(d) => self.at.checked_add_signed(d),
        };
        self.at = at.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a seek before the start"))?;
        Ok(self.at)
    }
}

/// Why a tar archive could not be read to its end.
#[derive(Debug, Error)]
pub enum TarError {
    #[error("{0}-compressed, which can't be read yet; decompress it first")]
    Compressed(compression::Unsupported),
    #[error("cannot read {at}: {source}")]
    Read {
        at: Place,
        #[source]
        source: io::Error,
    },
}

/// Where in a tar archive reading stopped.
#[derive(Debug)]
pub enum Place {
    Start,
    /// After the entry of this path.
    After(RawPath),
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Start => f.write_str("from the start"),
            Place::After(path) => write!(f, "past {path}"),
        }
    }
}

/// A tar archive's TZif entries, as far as it could be read.
#[derive(Debug)]
pub struct TarEntries {
    pub entries: Vec<ArchiveEntry>,
    /// Why the rest of the archive couldn't be read, if it couldn't.
    pub error: Option<TarError>,
}

/// TZif entries of a tar archive, gzipped or not, as path components. Hard and symbolic
/// links to TZif entries (zoneinfo tarballs use them for aliases) are followed within the
/// archive. The archive is read as a stream, and each entry only as far as TZif could go.
/// An archive that breaks off keeps the entries before the break.
pub fn tar_entries(archive: impl Read) -> TarEntries {
    let mut files: BTreeMap<RawPath, Contents> = BTreeMap::new();
    let mut links: Vec<(RawPath, RawPath)> = Vec::new();
    let error = read_tar(archive, &mut files, &mut links).err();
    // Links to links: resolve repeatedly, a bounded number of times.
    for _ in 0..8 {
        let mut added = false;
        for (path, target) in &links {
            if !files.contains_key(path)
                && let Some(contents) = files.get(target).cloned()
            {
                files.insert(path.clone(), contents);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    TarEntries { entries: files.into_iter().collect(), error }
}

/// Read a tar archive's TZif files and links into `files` and `links`, as far as it goes.
/// An entry whose data breaks off is kept with its error, or with the TZif bytes before
/// the break, for parsing to find truncated.
fn read_tar(
    archive: impl Read,
    files: &mut BTreeMap<RawPath, Contents>,
    links: &mut Vec<(RawPath, RawPath)>,
) -> Result<(), TarError> {
    let reader = compression::decompressed(archive).map_err(|e| match e {
        DecompressError::Unsupported(c) => TarError::Compressed(c),
        DecompressError::Io(source) => TarError::Read { at: Place::Start, source },
    })?;
    let mut archive = tar::Archive::new(reader);
    archive.set_ignore_zeros(true);
    let mut at = Place::Start;
    let entries = archive.entries().map_err(|source| TarError::Read { at: Place::Start, source })?;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(source) => return Err(TarError::Read { at, source }),
        };
        let raw_path = entry.path_bytes().into_owned();
        let path = archive_path(&raw_path);
        at = Place::After(RawPath::from(raw_path));
        let ty = entry.header().entry_type();
        if ty.is_hard_link() || ty.is_symlink() {
            let Some(target) = entry.link_name_bytes() else { continue };
            let target = if ty.is_symlink() && !target.starts_with(b"/") {
                let mut p: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
                p.pop();
                for c in target.split(|&b| b == b'/') {
                    match c {
                        b"" | b"." => {}
                        b".." => {
                            p.pop();
                        }
                        c => p.push(c),
                    }
                }
                RawPath::from(p.join(&b'/'))
            } else {
                archive_path(&target)
            };
            links.push((path, target));
            continue;
        }
        if !ty.is_file() {
            continue;
        }
        match tzif::read(entry) {
            Ok(Sniffed::Tzif(data)) => {
                files.insert(path, Ok(data));
            }
            Ok(Sniffed::NotTzif) => {}
            Err(e) => {
                files.insert(path, Err(e.into()));
            }
        }
    }
    Ok(())
}

/// An archive entry's path without empty or `.` components.
fn archive_path(p: &[u8]) -> RawPath {
    let components: Vec<&[u8]> = p.split(|&b| b == b'/').filter(|c| !c.is_empty() && *c != b".").collect();
    RawPath::from(components.join(&b'/'))
}

pub fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06")
}

/// Where a tar header's `ustar` magic ends.
const TAR_MAGIC_END: usize = 262;

pub fn is_tar(bytes: &[u8]) -> bool {
    compression::is_gzip(bytes) || bytes.get(257..TAR_MAGIC_END) == Some(b"ustar")
}

/// An instance loaded by [`load_path`], and what is known about where it came from.
#[derive(Debug)]
pub struct Loaded {
    pub tzdb: TzdbInstance,
    /// What was read; its `Display` describes it.
    pub origin: Origin,
    /// Every release label found, most trusted first; see [`detect_dir_releases`].
    pub releases: Vec<Release>,
    /// Entries that looked like zones but could not be read.
    pub problems: Vec<Problem>,
    /// Why a tar archive could not be read to its end, if it couldn't: the instance holds
    /// the zones before the break.
    pub broken: Option<TarError>,
}

/// What an instance was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    Dir(RawPath),
    TzifFile(RawPath),
    /// An archive's largest tree, and the roots of its other trees, which weren't loaded.
    Archive {
        kind: ArchiveKind,
        path: RawPath,
        root: TreeRoot,
        other_trees: Vec<TreeRoot>,
    },
}

impl Origin {
    /// The roots of an archive's trees that weren't loaded.
    pub fn other_trees(&self) -> &[TreeRoot] {
        match self {
            Origin::Archive { other_trees, .. } => other_trees,
            Origin::Dir(_) | Origin::TzifFile(_) => &[],
        }
    }
}

/// Where a zoneinfo tree is in an archive: its path, empty for the archive's top level.
/// Serialized as that path; displayed as `posix/`, or `the top level`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TreeRoot(pub RawPath);

impl TreeRoot {
    pub fn is_top_level(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for TreeRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let TreeRoot(root) = self;
        if root.is_empty() { f.write_str("the top level") } else { write!(f, "{root}/") }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    Tar,
}

impl fmt::Display for ArchiveKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ArchiveKind::Zip => "zip",
            ArchiveKind::Tar => "tar",
        })
    }
}

/// What was read, such as `zip archive /usr/lib/go/lib/time/zoneinfo.zip`.
impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Dir(dir) => {
                write!(f, "zoneinfo directory {dir}")
            }
            Origin::TzifFile(path) => {
                write!(f, "TZif file {path}")
            }
            Origin::Archive { kind, path, root, other_trees } => {
                write!(f, "{kind} archive {path}")?;
                if !root.is_top_level() {
                    write!(f, ", tree {root}")?;
                }
                if !other_trees.is_empty() {
                    let trees = other_trees.len() + 1;
                    write!(f, " (largest of {trees} trees)")?;
                }
                Ok(())
            }
        }
    }
}

/// Load a zoneinfo directory, a zip or tar archive of TZif files, or a single TZif file
/// (whose zone is named after the file). An archive holding several zoneinfo trees
/// yields its largest.
pub fn load_path(path: &Path, window: Window) -> Result<Loaded, LoadError> {
    let io_err = |e| LoadError::Io(path.into(), e);
    let meta = fs::metadata(path).map_err(io_err)?;
    if meta.is_dir() {
        for jdk_file in ["lib/tzdb.dat", "jre/lib/tzdb.dat", "tzdb.dat"] {
            let p = RawPath::from(path.join(jdk_file));
            if p.as_path().is_file() && !path.join("America").exists() {
                let file = File::open(&p).map_err(|e| LoadError::Io(p.clone(), e))?;
                let header = jdk::read_header_from(BufReader::new(file)).map_err(|e| match e {
                    jdk::ReadError::Format(e) => LoadError::BadJdk(p.clone(), e),
                    jdk::ReadError::Io(e) => LoadError::Io(p.clone(), e),
                })?;
                return Err(LoadError::UnsupportedJdk { path: p, releases: JdkReleases(header.releases) });
            }
        }
        return load_dir(path, window);
    }
    let file = File::open(path).map_err(io_err)?;
    if meta.is_file() {
        load_file(path, file, window)
    } else {
        // A pipe, say, which can't be read again from the start as each format is tried.
        let mut bytes = Vec::new();
        let mut file = file;
        file.read_to_end(&mut bytes).map_err(io_err)?;
        load_file(path, io::Cursor::new(bytes), window)
    }
}

/// [`load_path`] for a file, read as far as its format needs.
fn load_file(path: &Path, mut file: impl Read + Seek, window: Window) -> Result<Loaded, LoadError> {
    let io_err = |e| LoadError::Io(path.into(), e);
    if let Sniffed::Tzif(bytes) = tzif::read(&mut file).map_err(io_err)? {
        // A lone file is a zone, whatever its name.
        let name = path.file_name().map(|n| zone_name(n.as_bytes())).unwrap_or_default();
        let mut tzdb = TzdbInstance::new(window);
        let mut problems = Vec::new();
        match tzif::parse_raw(&bytes) {
            Ok(raw) => tzdb.insert(name, &raw),
            Err(error) => problems.push(Problem { name, error: error.into() }),
        }
        let origin = Origin::TzifFile(path.into());
        return Ok(Loaded { tzdb, origin, releases: vec![], problems, broken: None });
    }
    file.rewind().map_err(io_err)?;
    match jdk::read_header_from(BufReader::new(&mut file)) {
        Ok(header) => {
            return Err(LoadError::UnsupportedJdk { path: path.into(), releases: JdkReleases(header.releases) });
        }
        Err(jdk::ReadError::Format(_)) => {}
        Err(jdk::ReadError::Io(e)) => return Err(io_err(e)),
    }
    file.rewind().map_err(io_err)?;
    let mut head = Vec::with_capacity(TAR_MAGIC_END);
    (&mut file).take(TAR_MAGIC_END as u64).read_to_end(&mut head).map_err(io_err)?;
    file.rewind().map_err(io_err)?;
    let (kind, entries, broken) = if is_zip(&head) {
        let entries = zip_entries(BufReader::new(file)).map_err(|e| LoadError::Zip(path.into(), e))?;
        (ArchiveKind::Zip, entries, None)
    } else if let Some(c) = compression::Unsupported::of(&head) {
        return Err(LoadError::Compressed(path.into(), c));
    } else if is_tar(&head) {
        // A break with nothing before it is no instance; else it's a warning.
        match tar_entries(file) {
            TarEntries { entries, error: Some(e) } if entries.is_empty() => {
                return Err(LoadError::Tar(path.into(), e));
            }
            TarEntries { entries, error } => (ArchiveKind::Tar, entries, error),
        }
    } else {
        return Err(LoadError::UnknownFormat(path.into()));
    };
    // The largest tree, the last of those as large; the others in order by root.
    let mut groups = group_entries(entries).into_iter();
    let first = groups.next().ok_or(LoadError::Empty(path.into()))?;
    let (group, mut others) = groups.fold((first, Vec::new()), |(largest, mut others), g| {
        if g.entries.len() >= largest.entries.len() {
            others.push(largest.root);
            (g, others)
        } else {
            others.push(g.root);
            (largest, others)
        }
    });
    others.sort();
    let other_trees = others.into_iter().map(TreeRoot).collect();
    let root = TreeRoot(group.root);
    let (tzdb, problems) = tzdb_from_entries(group.entries, window);
    let releases = match kind {
        ArchiveKind::Zip => detect_zip_releases(path),
        ArchiveKind::Tar => vec![],
    };
    let origin = Origin::Archive { kind, path: path.into(), root, other_trees };
    Ok(Loaded { tzdb, origin, releases, problems, broken })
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

/// Every release label of a zoneinfo directory, most trusted first: `+VERSION` and
/// `tzdata.zi` (tzcode installs), then the `__init__.py` of Python's `tzdata`
/// (`IANA_VERSION`) and `pytz` (`OLSON_VERSION`) packages. `unknown` labels come last.
/// More than one label means the sources can be checked against each other; see
/// [`releases_disagree`].
pub fn detect_dir_releases(dir: &Path) -> Vec<Release> {
    releases_from(|rel| fs::read_to_string(dir.join(rel)).ok())
}

/// [`detect_dir_releases`] for a tree that isn't on disk: `read` gives the text of a file
/// by its path relative to the zoneinfo directory, such as `+VERSION` or
/// `../__init__.py`.
pub fn releases_from(read: impl Fn(&str) -> Option<String>) -> Vec<Release> {
    let mut found = Vec::new();
    if let Some(v) = read("+VERSION").map(|v| v.trim().to_string())
        && !v.is_empty()
    {
        found.push(Release::new(v, ReleaseSource::VersionFile));
    }
    if let Some(v) = read("tzdata.zi").and_then(|t| version_from_tzdata_zi(&t)) {
        found.push(Release::new(v, ReleaseSource::TzdataZi));
    }
    if let Some(init) = read("../__init__.py") {
        for name in PYTHON_VERSION_NAMES {
            if let Some(v) = assignment(&init, name) {
                found.push(Release::new(v, ReleaseSource::PythonInit(name)));
            }
        }
    }
    found.sort_by_key(Release::is_unknown);
    found
}

/// The variables Python's `tzdata` and `pytz` packages record their release in.
pub const PYTHON_VERSION_NAMES: [&str; 2] = ["IANA_VERSION", "OLSON_VERSION"];

/// Go ships `lib/time/zoneinfo.zip` next to `update.bash`, which records `DATA=2024a`.
pub fn detect_zip_releases(zip: &Path) -> Vec<Release> {
    let text = zip.parent().and_then(|d| fs::read_to_string(d.join("update.bash")).ok());
    text.and_then(|t| go_release(&t)).into_iter().collect()
}

/// The release in the text of Go's `update.bash`.
pub fn go_release(update_bash: &str) -> Option<Release> {
    assignment(update_bash, "DATA").map(|v| Release::new(v, ReleaseSource::GoUpdateBash))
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

    fn comps(p: &str) -> RawPath {
        archive_path(p.as_bytes())
    }

    #[test]
    fn splits_zone_paths() {
        let split = |p: &str| split_zone_path(p.as_bytes());
        let pair = |a: &str, b: &str| (RawPath::from(a), b.to_string());
        assert_eq!(
            split("usr/share/zoneinfo/America/Argentina/Salta"),
            pair("usr/share/zoneinfo", "America/Argentina/Salta")
        );
        assert_eq!(split("usr/share/zoneinfo/posix/Europe/Kyiv"), pair("usr/share/zoneinfo/posix", "Europe/Kyiv"));
        assert_eq!(split("zoneinfo/UTC"), pair("zoneinfo", "UTC"));
        assert_eq!(split("UTC"), pair("", "UTC"));
        assert_eq!(split_zone_path(b"zoneinfo/Etc/bad\xff"), (RawPath::from("zoneinfo"), r"Etc/bad\xff".to_string()));
    }

    /// Every directory in a zone or link name of the tz source is in [`AREAS`].
    #[test]
    fn areas_cover_the_tz_source() {
        let zi = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/debian-2026f/tzdata.zi");
        let source = fs::read_to_string(zi).unwrap();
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
            (comps("a/zoneinfo/UTC"), Ok(t.clone())),
            (comps("a/zoneinfo/Etc/UTC"), Ok(t.clone())),
            (comps("a/zoneinfo/localtime"), Ok(t.clone())),
            (comps("a/zoneinfo/New_York.dpkg-old"), Ok(t.clone())),
            (comps("b/tz/Europe/Paris"), Ok(t.clone())),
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
        assert_eq!(loaded.releases, [Release::new("2024a", ReleaseSource::PythonInit("IANA_VERSION"))]);
        assert_eq!(loaded.problems.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Etc/Broken"]);

        let zip_path = dir.path().join("zoneinfo.zip");
        let mut w = zip::ZipWriter::new(File::create(&zip_path).unwrap());
        for name in ["UTC", "Etc/UTC", "posix/UTC"] {
            w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            io::Write::write_all(&mut w, &utc_tzif()).unwrap();
        }
        w.finish().unwrap();
        fs::write(dir.path().join("update.bash"), "CODE=2024a\nDATA=2024b\n").unwrap();
        let loaded = load_path(&zip_path, Window::default()).unwrap();
        assert_eq!(loaded.tzdb.zones().len(), 2);
        assert_eq!(loaded.releases, [Release::new("2024b", ReleaseSource::GoUpdateBash)]);
        assert!(loaded.problems.is_empty());
        // The smaller tree isn't loaded, but it is named.
        assert_eq!(loaded.origin.other_trees(), [TreeRoot("posix".into())]);
    }

    /// What can't be read is reported, not skipped.
    #[test]
    fn load_dir_reports_what_it_cannot_read() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("UTC"), utc_tzif()).unwrap();
        fs::write(root.join("Short"), b"TZif").unwrap();
        symlink(root.join("Nowhere"), root.join("Gone")).unwrap();
        fs::create_dir(root.join("Locked")).unwrap();
        fs::write(root.join("Locked/Zone"), utc_tzif()).unwrap();
        fs::set_permissions(root.join("Locked"), fs::Permissions::from_mode(0o000)).unwrap();
        let locked_out = fs::read_dir(root.join("Locked")).is_err(); // not when running as root
        let loaded = load_dir(root, Window::default());
        fs::set_permissions(root.join("Locked"), fs::Permissions::from_mode(0o755)).unwrap();
        let loaded = loaded.unwrap();
        assert_eq!(
            loaded.tzdb.zones().keys().collect::<Vec<_>>(),
            ["UTC"].into_iter().chain((!locked_out).then_some("Locked/Zone")).collect::<Vec<_>>()
        );
        let problems: Vec<_> = loaded.problems.iter().map(|p| (p.name.as_str(), &p.error)).collect();
        match problems[0] {
            ("Gone", EntryError::Io(_)) => {}
            other => panic!("{other:?}"),
        }
        if locked_out {
            match problems[1] {
                ("Locked", EntryError::Io(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        match problems.last() {
            Some(("Short", EntryError::Tzif(TzifError::Truncated))) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(problems.len(), 2 + locked_out as usize);
    }

    #[test]
    fn zip_entry_that_cannot_be_read() {
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for name in ["UTC", "Etc/UTC"] {
            w.start_file(name, stored).unwrap();
            io::Write::write_all(&mut w, &utc_tzif()).unwrap();
        }
        let mut bytes = w.finish().unwrap().into_inner();
        // Corrupt the second entry's data, so its checksum fails.
        let second = bytes.windows(4).enumerate().filter(|(_, w)| w == b"TZif").nth(2).unwrap().0;
        bytes[second + 30] ^= 1;
        let entries = zip_entries(io::Cursor::new(&bytes)).unwrap();
        assert!(entries[0].1.is_ok());
        assert_eq!(entries[1].0, "Etc/UTC");
        match &entries[1].1 {
            Err(EntryError::Zip(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    /// A zip of TZif entries and a text file, stored, with every entry's sizes in its
    /// local header.
    fn plain_zip(names: &[&str]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for name in names {
            w.start_file(*name, stored).unwrap();
            io::Write::write_all(&mut w, &utc_tzif()).unwrap();
        }
        w.start_file("README", stored).unwrap();
        io::Write::write_all(&mut w, b"not a zone").unwrap();
        w.finish().unwrap().into_inner()
    }

    fn names(entries: &[ArchiveEntry]) -> Vec<String> {
        entries.iter().map(|(p, c)| format!("{p}{}", if c.is_ok() { "" } else { " (unreadable)" })).collect()
    }

    /// A zip in a stream is read from its local headers, and by its central directory
    /// from the first entry whose sizes come after its data.
    #[test]
    fn reads_zips_from_streams() {
        // Every entry from its local header.
        let plain = plain_zip(&["UTC", "Etc/UTC"]);
        assert_eq!(names(&zip_stream_entries(&plain[..]).unwrap()), ["UTC", "Etc/UTC"]);
        assert_eq!(
            names(&zip_stream_entries(&plain[..]).unwrap()),
            names(&zip_entries(io::Cursor::new(&plain)).unwrap())
        );

        // The second entry's sizes come after its data, so it and those after it are read
        // by the directory; the first isn't read twice.
        let mut mixed = plain_zip(&["UTC", "Etc/UTC", "Zulu"]);
        let second = mixed.windows(4).enumerate().filter(|(_, w)| w == b"PK\x03\x04").nth(1).unwrap().0;
        mixed[second + 6] |= 0x08;
        assert!(zip::read::read_zipfile_from_stream(&mut &mixed[second..]).is_err(), "unstreamable");
        assert_eq!(names(&zip_stream_entries(&mixed[..]).unwrap()), ["UTC", "Etc/UTC", "Zulu"]);

        // Every entry's sizes after its data, as a zip written to a stream has them.
        let mut w = zip::ZipWriter::new_stream(Vec::new());
        for name in ["UTC", "Etc/UTC"] {
            w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            io::Write::write_all(&mut w, &utc_tzif()).unwrap();
        }
        let streamed = w.finish().unwrap().into_inner();
        assert_eq!(names(&zip_stream_entries(&streamed[..]).unwrap()), ["UTC", "Etc/UTC"]);

        // Not a zip at all.
        assert!(zip_stream_entries(&b"PK\x03\x04 and then nothing"[..]).is_err());
        assert!(zip_stream_entries(&b""[..]).is_err());
    }

    /// The bytes read already read as zeros, the rest as they are, wherever a seek puts
    /// the reader.
    #[test]
    fn tails_read_past_what_was_skipped() {
        let mut tail = Tail { skipped: 3, tail: b"abc".to_vec(), at: 0 };
        let mut all = Vec::new();
        tail.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"\0\0\0abc");
        let mut two = [9; 2];
        tail.seek(SeekFrom::Start(2)).unwrap();
        tail.read_exact(&mut two).unwrap();
        assert_eq!(two, *b"\0a");
        assert_eq!(tail.seek(SeekFrom::End(-1)).unwrap(), 5);
        assert_eq!(tail.read(&mut two).unwrap(), 1);
        assert_eq!(tail.seek(SeekFrom::Current(4)).unwrap(), 10);
        assert_eq!(tail.read(&mut two).unwrap(), 0);
        assert!(tail.seek(SeekFrom::End(-7)).is_err());
    }

    #[test]
    fn load_path_errors() {
        let dir = tempfile::tempdir().unwrap();
        let load = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, bytes).unwrap();
            load_path(&path, Window::default())
        };
        match load("text", b"hello") {
            Err(LoadError::UnknownFormat(_)) => {}
            other => panic!("{other:?}"),
        }
        match load("a.zip", b"PK\x03\x04garbage") {
            Err(LoadError::Zip(..)) => {}
            other => panic!("{other:?}"),
        }
        match load("a.tgz", &[0x1f, 0x8b, 0, 0, 0]) {
            Err(LoadError::Tar(..)) => {}
            other => panic!("{other:?}"),
        }
        let zstd = load("a.tar.zst", &[0x28, 0xb5, 0x2f, 0xfd, 0, 0]);
        match zstd {
            Err(LoadError::Compressed(_, compression::Unsupported::Zstd)) => {}
            other => panic!("{other:?}"),
        }
    }

    /// A tar of TZif files, one per name.
    fn tar_of(names: &[&str]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let data = utc_tzif();
        for name in names {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_cksum();
            b.append_data(&mut h, name, data.as_slice()).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn keeps_what_a_broken_tar_holds() {
        let whole = tar_of(&["UTC", "Etc/UTC", "Zulu"]);
        let len = utc_tzif().len();
        // Into the header of the third entry, and into the data of the second.
        let header_cut = &whole[..2 * (512 + len.next_multiple_of(512)) + 100];
        let TarEntries { entries, error: Some(TarError::Read { at: Place::After(at), .. }) } = tar_entries(header_cut)
        else {
            panic!("the tar breaks off in a header")
        };
        assert_eq!(at, "Etc/UTC");
        assert!(entries.iter().all(|(_, c)| c.is_ok()));
        assert_eq!(entries.iter().map(|(p, _)| p.to_string()).collect::<Vec<_>>(), ["Etc/UTC", "UTC"]);

        let data_cut = &whole[..512 + len.next_multiple_of(512) + 512 + 10];
        let TarEntries { entries, error: Some(TarError::Read { at: Place::After(at), .. }) } = tar_entries(data_cut)
        else {
            panic!("the tar breaks off in an entry's data")
        };
        assert_eq!(at, "Etc/UTC");
        let (tzdb, problems) =
            tzdb_from_entries(entries.into_iter().map(|(p, c)| (p.to_string(), c)), Window::default());
        assert_eq!(tzdb.zones().keys().collect::<Vec<_>>(), ["UTC"]);
        match &problems[..] {
            [Problem { name, .. }] if name == "Etc/UTC" => {}
            other => panic!("{other:?}"),
        }

        // Not a tar at all, and a compression that can't be read.
        let TarEntries { entries, error: Some(TarError::Read { at: Place::Start, .. }) } = tar_entries(&[1; 600][..])
        else {
            panic!("junk is no tar")
        };
        assert!(entries.is_empty());
        let zstd = [0x28, 0xb5, 0x2f, 0xfd, 0, 0];
        match tar_entries(&zstd[..]) {
            TarEntries { error: Some(TarError::Compressed(compression::Unsupported::Zstd)), .. } => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn loads_a_broken_tar_as_far_as_it_goes_and_a_piped_one_whole() {
        let dir = tempfile::tempdir().unwrap();
        let whole = tar_of(&["UTC", "Etc/UTC"]);
        let path = dir.path().join("zones.tar");
        fs::write(&path, &whole[..whole.len() / 2 + 100]).unwrap();
        let loaded = load_path(&path, Window::default()).unwrap();
        assert_eq!(loaded.tzdb.zones().keys().collect::<Vec<_>>(), ["UTC"]);
        match &loaded.broken {
            Some(TarError::Read { at: Place::After(at), .. }) if *at == "Etc/UTC" => {}
            other => panic!("{other:?}"),
        }
        match &loaded.problems[..] {
            [Problem { name, .. }] if name == "Etc/UTC" => {}
            other => panic!("{other:?}"),
        }
        // Broken before any zone.
        fs::write(&path, &whole[..300]).unwrap(); // past the magic, within the first header
        match load_path(&path, Window::default()) {
            Err(LoadError::Tar(..)) => {}
            other => panic!("{other:?}"),
        }
        // A file that can't seek, read through the same code from memory.
        let loaded = load_file(&path, io::Cursor::new(whole), Window::default()).unwrap();
        assert_eq!(loaded.tzdb.zones().len(), 2);
    }

    /// Names that differ only in bytes that aren't UTF-8 name different zones, in a
    /// directory and in a tar.
    #[test]
    fn keeps_names_apart_by_their_bytes() {
        use std::ffi::OsStr;
        let names: [&[u8]; 3] = [b"Etc/bad\xff", b"Etc/bad\xfe", br"Etc/bad\xff"];
        let expected = [r"Etc/bad\\xff", r"Etc/bad\xfe", r"Etc/bad\xff"];
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("Etc")).unwrap();
        let mut b = tar::Builder::new(Vec::new());
        for name in names {
            fs::write(dir.path().join(OsStr::from_bytes(name)), utc_tzif()).unwrap();
            let mut h = tar::Header::new_gnu();
            h.set_size(utc_tzif().len() as u64);
            h.set_cksum();
            b.append_data(&mut h, OsStr::from_bytes(name), utc_tzif().as_slice()).unwrap();
        }
        let tar_path = dir.path().join("zones.tar");
        fs::write(&tar_path, b.into_inner().unwrap()).unwrap();
        for path in [dir.path(), &tar_path] {
            let loaded = load_path(path, Window::default()).unwrap();
            assert_eq!(loaded.tzdb.zones().keys().collect::<Vec<_>>(), expected, "{}", path.display());
        }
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
        let TarEntries { entries, error: None } = tar_entries(&bytes[..]) else { panic!("the tar reads whole") };
        let names: Vec<String> = entries.into_iter().map(|(p, _)| p.to_string()).collect();
        assert_eq!(names, vec!["Etc/UTC", "Etc/Zulu", "UTC", "Zulu"]);
    }

    #[test]
    fn reads_concatenated_tars() {
        use std::io::Write;
        let one = |name: &str| {
            let mut b = tar::Builder::new(Vec::new());
            let data = utc_tzif();
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_cksum();
            b.append_data(&mut h, name, data.as_slice()).unwrap();
            b.into_inner().unwrap()
        };
        let gzip = |bytes: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(bytes).unwrap();
            e.finish().unwrap()
        };
        let names = |bytes: &[u8]| -> Vec<String> {
            let TarEntries { entries, error: None } = tar_entries(bytes) else { panic!("the tar reads whole") };
            entries.into_iter().map(|(p, _)| p.to_string()).collect()
        };
        // `cat a.tar b.tar`, and `cat a.tar.gz b.tar.gz`.
        let plain = [one("UTC"), one("Etc/UTC")].concat();
        let gzipped = [gzip(&one("UTC")), gzip(&one("Etc/UTC"))].concat();
        assert_eq!(names(&plain), ["Etc/UTC", "UTC"]);
        assert_eq!(names(&gzipped), ["Etc/UTC", "UTC"]);
    }

    #[test]
    fn defaults_and_skipped_files() {
        let t = utc_tzif();
        let entries: Vec<(String, Contents)> =
            ["UTC", "localtime", "posixrules", "Etc/localtime", "New_York.dpkg-old", "concatenated-zoneinfo.dat"]
                .into_iter()
                .map(|n| (n.to_string(), Ok(t.clone())))
                .collect();
        let (tzdb, problems) = tzdb_from_entries(entries, Window::default());
        assert_eq!(tzdb.zones().keys().collect::<Vec<_>>(), ["Etc/localtime", "New_York.dpkg-old", "UTC"]);
        assert_eq!(tzdb.defaults().keys().collect::<Vec<_>>(), ["localtime", "posixrules"]);
        assert_eq!(problems.len(), 1);
        match &problems[0].error {
            EntryError::NotAZone(_) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn versions() {
        assert_eq!(version_from_tzdata_zi("# version 2026f\n# This zic input"), Some("2026f".into()));
        assert_eq!(assignment("OLSON_VERSION = '2024a'", "OLSON_VERSION"), Some("2024a".into()));
    }

    #[test]
    fn dir_releases_in_order() {
        use ReleaseSource::*;
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("zoneinfo");
        fs::create_dir(&tree).unwrap();
        let write = |path: &Path, text: &str| fs::write(path, text).unwrap();
        let labels = || detect_dir_releases(&tree).into_iter().map(|r| (r.label, r.source)).collect::<Vec<_>>();
        let pair = |l: &str, s| (l.to_string(), s);
        assert_eq!(labels(), []);

        write(&tree.join("tzdata.zi"), "# version unknown-dirty\n");
        write(&dir.path().join("__init__.py"), "IANA_VERSION = \"2024b\"\n");
        assert_eq!(labels(), [pair("2024b", PythonInit("IANA_VERSION")), pair("unknown-dirty", TzdataZi)]);
        assert!(!releases_disagree(&detect_dir_releases(&tree)), "unknown names no release");

        write(&tree.join("+VERSION"), "2024b\n");
        write(&tree.join("tzdata.zi"), "# version 2024b\n");
        let releases = detect_dir_releases(&tree);
        assert_eq!(releases[0], Release::new("2024b", VersionFile));
        assert!(!releases_disagree(&releases));

        // A partial upgrade: the tree's data is newer than its package says.
        write(&tree.join("tzdata.zi"), "# version 2026f\n");
        assert!(releases_disagree(&detect_dir_releases(&tree)));

        write(&tree.join("+VERSION"), "unknown\n");
        assert_eq!(labels()[0], pair("2026f", TzdataZi));
    }
}
