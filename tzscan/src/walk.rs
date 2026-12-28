//! Reading a live directory tree into a [`Tree`], with several threads.
//!
//! The work is mostly waiting on the filesystem, one `open` or `getdents` at a time, so
//! threads that each read a directory keep more requests in flight. Workers share a
//! [`WorkQueue`] of directories still to read; each keeps what it finds in its own
//! [`Tree`], and the trees are merged once every thread has joined.
//!
//! Every directory is opened relative to its parent's descriptor, and every file relative
//! to its directory's, so the kernel never resolves a full path again. A directory still
//! to read holds its parent open; a parent closes once all its subdirectories are read.
//! What can't be opened for want of file descriptors is put off by its whole path,
//! holding nothing open, and tried again as others finish.
//! Symlinks are recorded, never followed: what a link points at is found where it is.

use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, RawDir};
use serde::Serialize;
use thiserror::Error;
use tzdata_formats::path::RawPath;
use tzdata_formats::source::ArchiveKind;

use crate::queue::{MayRetry, Outcome, WorkQueue};
use crate::tree::{self, Tree};

/// Raise the soft limit on open files to the hard limit. The walk keeps a directory open
/// while any of its subdirectories waits to be read, so it holds open about as many
/// directories as its threads' paths are deep, all together; the usual soft limit of
/// 1024 is too few for deep trees and many threads. An unlimited hard limit, which Linux
/// doesn't allow for open files (it caps them at `fs.nr_open`), leaves the soft limit as
/// it is. (So would an unlimited soft limit, which a finite hard limit rules out.)
pub fn raise_open_file_limit() -> Result<(), FileLimitError> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    let (Some(soft), Some(hard)) = (limit.current, limit.maximum) else { return Ok(()) };
    setrlimit(Resource::Nofile, Rlimit { current: Some(hard), maximum: Some(hard) }).map_err(|source| FileLimitError {
        soft,
        hard,
        source,
    })
}

#[derive(Debug, Error)]
#[error("cannot raise the limit on open files from {soft} to {hard}: {source}")]
pub struct FileLimitError {
    soft: u64,
    hard: u64,
    #[source]
    source: rustix::io::Errno,
}

/// The default number of threads: the work is mostly waiting, so more than the cores.
pub fn default_jobs() -> NonZeroUsize {
    const FEWEST: NonZeroUsize = NonZeroUsize::new(4).unwrap();
    const MOST: NonZeroUsize = NonZeroUsize::new(32).unwrap();
    const PER_CORE: NonZeroUsize = NonZeroUsize::new(2).unwrap();
    thread::available_parallelism().map_or(FEWEST, |cores| cores.saturating_mul(PER_CORE).clamp(FEWEST, MOST))
}

/// What the walk has still to read.
enum Item {
    Dir(Dir),
    /// A file put off because it couldn't be opened for want of file descriptors.
    File(File),
}

/// A directory still to read, and its path in the tree.
struct Dir {
    name: Name,
    path: RawPath,
    /// Whether it may be reached through a symlink: only the root may.
    follow: bool,
}

/// A file put off, its path in the tree, and what to read of it.
struct File {
    name: Name,
    path: RawPath,
    wanted: tree::Wanted,
}

/// A directory the walk holds open, and its path on this machine, which its entries'
/// paths extend.
struct OpenDir {
    fd: OwnedFd,
    path: Vec<u8>,
}

/// Where something to read is on this machine.
enum Name {
    /// A name in a directory held open: what the walk reads by.
    In(Arc<OpenDir>, CString),
    /// A whole path, which holds nothing open: the root's, and that of an item put off,
    /// so that the items put off can't keep the others from opening.
    Path(CString),
}

impl Name {
    fn open(&self, flags: OFlags) -> rustix::io::Result<OwnedFd> {
        match self {
            Name::In(dir, name) => rustix::fs::openat(&dir.fd, name, flags, Mode::empty()),
            Name::Path(path) => rustix::fs::openat(CWD, path, flags, Mode::empty()),
        }
    }

    /// The path on this machine.
    fn machine_path(&self) -> Vec<u8> {
        match self {
            Name::In(dir, name) => {
                let mut path = dir.path.clone();
                if !path.ends_with(b"/") {
                    path.push(b'/');
                }
                path.extend_from_slice(name.to_bytes());
                path
            }
            Name::Path(path) => path.to_bytes().to_vec(),
        }
    }

    /// The same place, by its whole path: holding nothing open.
    fn detach(self) -> Name {
        match self {
            // Every byte of the path comes from the root's C string or from directory
            // entries' names, which are C strings too.
            Name::In(..) => Name::Path(CString::new(self.machine_path()).expect("names hold no NUL")),
            path @ Name::Path(_) => path,
        }
    }
}

const FILE_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::CLOEXEC).union(OFlags::NOFOLLOW);

/// Whether opening failed for want of file descriptors, this process's or the system's,
/// which other items free as they finish: worth trying again.
fn out_of_fds(e: rustix::io::Errno) -> bool {
    e == rustix::io::Errno::MFILE || e == rustix::io::Errno::NFILE
}

/// Room for a batch of directory entries; one entry takes at most 280 bytes.
const DIR_BUFFER: usize = 64 << 10;

/// Read the tree under `root`, skipping `skip` (tree paths: absolute within the root).
pub fn walk(root: &Path, skip: &HashSet<RawPath>, jobs: NonZeroUsize) -> Tree {
    // Paths from the command line and from the kernel are C strings.
    let name = CString::new(root.as_os_str().as_bytes()).expect("a path from the command line has no NUL");
    let queue = WorkQueue::new(vec![Item::Dir(Dir { name: Name::Path(name), path: "/".into(), follow: true })]);
    let trees: Vec<Tree> = thread::scope(|s| {
        let workers: Vec<_> = (0..jobs.get())
            .map(|_| {
                s.spawn(|| {
                    let mut tree = Tree::default();
                    let mut buf = Vec::with_capacity(DIR_BUFFER);
                    queue.run(|item, may_retry| match item {
                        Item::Dir(dir) => read_dir(dir, may_retry, skip, &mut tree, &mut buf),
                        Item::File(file) => read_file(file, may_retry, &mut tree),
                    });
                    tree
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().expect("a walker thread panicked")).collect()
    });
    let mut out = Tree::default();
    for t in trees {
        out.files.extend(t.files);
        out.symlinks.extend(t.symlinks);
        out.files_seen += t.files_seen;
        out.unreadable.extend(t.unreadable);
    }
    out.unreadable.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn child_path(dir: &[u8], name: &CStr) -> RawPath {
    let name = name.to_bytes();
    RawPath::from(if dir == b"/" { [dir, name].concat() } else { [dir, b"/", name].concat() })
}

/// Record the entries of one directory in `tree`, and return its subdirectories, and
/// the files that couldn't be opened for want of file descriptors. A directory that
/// can't be opened for want of them is put off, if it may be.
fn read_dir(
    dir: Dir,
    may_retry: Option<MayRetry>,
    skip: &HashSet<RawPath>,
    tree: &mut Tree,
    buf: &mut Vec<u8>,
) -> Outcome<Item> {
    let mut more = Vec::new();
    let follow = if dir.follow { OFlags::empty() } else { OFlags::NOFOLLOW };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | follow;
    let fd = match (dir.name.open(flags), may_retry) {
        (Ok(fd), _) => Arc::new(OpenDir { fd, path: dir.name.machine_path() }),
        (Err(e), Some(may)) if out_of_fds(e) => {
            return Outcome::PutOff(Item::Dir(Dir { name: dir.name.detach(), ..dir }), may);
        }
        (Err(e), _) => {
            tree.unreadable.push((dir.path, io::Error::from(e).into()));
            return Outcome::Done(more);
        }
    };
    let mut entries = RawDir::new(&fd.fd, buf.spare_capacity_mut());
    while let Some(entry) = entries.next() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                // The rest of the directory can't be read either.
                tree.unreadable.push((dir.path.clone(), io::Error::from(e).into()));
                break;
            }
        };
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let path = child_path(&dir.path, name);
        if skip.contains(&path) {
            continue;
        }
        let ty = match entry.file_type() {
            // Some filesystems don't say in the directory: ask the inode.
            FileType::Unknown => match rustix::fs::statat(&fd.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => FileType::from_raw_mode(stat.st_mode),
                Err(e) => {
                    tree.files_seen += 1;
                    tree.unreadable.push((path, io::Error::from(e).into()));
                    continue;
                }
            },
            ty => ty,
        };
        match ty {
            FileType::Directory => {
                more.push(Item::Dir(Dir { name: Name::In(fd.clone(), name.to_owned()), path, follow: false }))
            }
            FileType::Symlink => {
                tree.files_seen += 1;
                match rustix::fs::readlinkat(&fd.fd, name, Vec::new()) {
                    Ok(target) => {
                        tree.symlinks.insert(path, RawPath::from(target.into_bytes()));
                    }
                    Err(e) => tree.unreadable.push((path, io::Error::from(e).into())),
                }
            }
            FileType::RegularFile => {
                let wanted = tree::wanted(&path);
                if wanted == tree::Wanted::Nothing {
                    tree.files_seen += 1;
                    continue;
                }
                match rustix::fs::openat(&fd.fd, name, FILE_FLAGS, Mode::empty()) {
                    Err(e) if out_of_fds(e) => {
                        more.push(Item::File(File { name: Name::In(fd.clone(), name.to_owned()), path, wanted }))
                    }
                    opened => add_file(tree, path, wanted, opened),
                }
            }
            // Sockets, pipes and devices hold no files.
            _ => {}
        }
    }
    Outcome::Done(more)
}

/// Read a file put off for want of file descriptors, putting it off again if it may be.
fn read_file(file: File, may_retry: Option<MayRetry>, tree: &mut Tree) -> Outcome<Item> {
    match (file.name.open(FILE_FLAGS), may_retry) {
        (Err(e), Some(may)) if out_of_fds(e) => {
            let File { name, path, wanted } = file;
            Outcome::PutOff(Item::File(File { name: name.detach(), path, wanted }), may)
        }
        (opened, _) => {
            add_file(tree, file.path, file.wanted, opened);
            Outcome::Done(Vec::new())
        }
    }
}

/// Record a file in `tree`, or why it couldn't be opened.
fn add_file(tree: &mut Tree, path: RawPath, wanted: tree::Wanted, opened: rustix::io::Result<OwnedFd>) {
    match opened {
        // A zip on disk can be read in place, without loading it whole.
        Ok(file) if wanted == tree::Wanted::Archive(ArchiveKind::Zip) => tree.add_zip_file(path, fs::File::from(file)),
        Ok(file) => tree.add_file(path, wanted, fs::File::from(file), None),
        Err(e) => {
            tree.files_seen += 1;
            tree.unreadable.push((path, io::Error::from(e).into()));
        }
    }
}

/// Filesystem types not walked unless asked for: the kernel's views of itself, memory,
/// and network filesystems.
pub const SKIPPED_FS_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "debugfs",
    "tracefs",
    "securityfs",
    "bpf",
    "pstore",
    "configfs",
    "fusectl",
    "mqueue",
    "hugetlbfs",
    "binfmt_misc",
    "autofs",
    "efivarfs",
    "nsfs",
    "rpc_pipefs",
    "tmpfs",
    "ramfs",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "9p",
    "fuse.sshfs",
];

/// A mount point below the scan root that wasn't walked.
#[derive(Clone, Debug, Serialize)]
pub struct SkippedMount {
    pub path: RawPath,
    pub fs_type: String,
    /// Its path in the tree.
    #[serde(skip)]
    pub tree_path: RawPath,
}

/// The mount points strictly below `root` whose filesystem type is in
/// [`SKIPPED_FS_TYPES`] and not in `include`, from `/proc/self/mountinfo`.
pub fn skipped_mounts(root: &Path, include: &[String]) -> io::Result<Vec<SkippedMount>> {
    Ok(mounts_to_skip(&fs::read("/proc/self/mountinfo")?, root, include))
}

fn mounts_to_skip(table: &[u8], root: &Path, include: &[String]) -> Vec<SkippedMount> {
    parse_mountinfo(table)
        .into_iter()
        .filter(|(_, fs_type)| SKIPPED_FS_TYPES.contains(&fs_type.as_str()) && !include.contains(fs_type))
        .filter_map(|(path, fs_type)| {
            let rel = Path::new(OsStr::from_bytes(&path))
                .strip_prefix(root)
                .ok()
                .filter(|rel| !rel.as_os_str().is_empty())?;
            let tree_path = tree::normalize(rel.as_os_str().as_bytes());
            Some(SkippedMount { path, fs_type, tree_path })
        })
        .collect()
}

/// Mount points and their filesystem types. A line is `ID PARENT MAJ:MIN ROOT MOUNT
/// OPTIONS [OPTIONAL...] - TYPE SOURCE SUPER`; see proc_pid_mountinfo(5).
/// Mount points are bytes, as paths are; filesystem types are the kernel's ASCII names.
fn parse_mountinfo(table: &[u8]) -> Vec<(RawPath, String)> {
    let fields = |s: &[u8]| s.split(|&b| b == b' ').map(<[u8]>::to_vec).collect::<Vec<_>>();
    table
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let dash = line.windows(3).position(|w| w == b" - ")?;
            let (before, after) = (fields(line.get(..dash)?), fields(line.get(dash + 3..)?));
            let mount = before.get(4)?;
            let fs_type = after.first()?;
            Some((RawPath::from(unescape(mount)), String::from_utf8_lossy(fs_type).into_owned()))
        })
        .collect()
}

/// Undo mountinfo's octal escapes for space, tab, newline and backslash: `\040`. The
/// kernel escapes a byte as its three octal digits, the first of them 0 to 3; any other
/// backslash is itself.
fn unescape(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match b.get(i + 1..i + 4) {
            // At most 3 * 64 + 7 * 8 + 7 = 255.
            Some(&[d0 @ b'0'..=b'3', d1 @ b'0'..=b'7', d2 @ b'0'..=b'7']) if c == b'\\' => {
                out.push((d0 - b'0') * 64 + (d1 - b'0') * 8 + (d2 - b'0'));
                i += 4;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    /// Raising only ever moves the soft limit up, so other tests running alongside are
    /// unaffected.
    #[test]
    fn raises_the_open_file_limit_to_the_hard_limit() {
        use rustix::process::{Resource, getrlimit};
        raise_open_file_limit().unwrap();
        let limit = getrlimit(Resource::Nofile);
        assert_eq!(limit.current, limit.maximum);
    }

    #[test]
    fn reads_mountinfo() {
        let table = b"22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw\n\
                     25 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
                     30 25 0:27 / /mnt/my\\040share rw - nfs4 srv:/x rw\n\
                     31 25 0:28 / /mnt/bad\xff rw - tmpfs tmpfs rw\n";
        let mounts: Vec<(Vec<u8>, String)> =
            parse_mountinfo(table).into_iter().map(|(path, fs_type)| (path.into_bytes(), fs_type)).collect();
        let pair = |a: &[u8], b: &str| (a.to_vec(), b.to_string());
        assert_eq!(
            mounts,
            [
                pair(b"/proc", "proc"),
                pair(b"/", "ext4"),
                pair(b"/mnt/my share", "nfs4"),
                pair(b"/mnt/bad\xff", "tmpfs")
            ]
        );
    }

    #[test]
    fn skips_mounts_below_the_root_by_type() {
        let table = b"1 0 8:2 / / rw - ext4 /dev/sda2 rw\n\
                     2 1 0:5 / /proc rw - proc proc rw\n\
                     3 1 0:6 / /tmp rw - tmpfs tmpfs rw\n\
                     4 3 0:7 / /tmp/build rw - tmpfs tmpfs rw\n\
                     5 1 8:3 / /usr rw - ext4 /dev/sda3 rw\n";
        let skipped = |root: &str, include: &[&str]| -> Vec<String> {
            let include: Vec<String> = include.iter().map(|s| s.to_string()).collect();
            mounts_to_skip(table, Path::new(root), &include)
                .into_iter()
                .map(|m| format!("{} at {}", m.path, m.tree_path))
                .collect()
        };
        assert_eq!(skipped("/", &[]), ["/proc at /proc", "/tmp at /tmp", "/tmp/build at /tmp/build"]);
        assert_eq!(skipped("/", &["tmpfs"]), ["/proc at /proc"]);
        // The root itself is walked even when it is a skipped type: only mounts below it go.
        assert_eq!(skipped("/tmp", &[]), ["/tmp/build at /build"]);
        // A path that merely starts with the root's name is not below it.
        assert_eq!(skipped("/tm", &[]), Vec::<String>::new());
    }

    /// Escapes are the kernel's: a byte's three octal digits. Anything else is as it is.
    #[test]
    fn unescapes_only_the_kernels_escapes() {
        assert_eq!(unescape(br"a\040b\011c\012d\134e"), b"a b\tc\nd\\e");
        assert_eq!(unescape(br"\777 \400 \08 \12 \"), br"\777 \400 \08 \12 \");
        assert_eq!(unescape(br"\134040"), br"\040");
    }

    fn skip(paths: &[&str]) -> HashSet<RawPath> {
        paths.iter().map(|&p| p.into()).collect()
    }

    fn walk(root: &Path, skip: &HashSet<RawPath>, jobs: usize) -> Tree {
        super::walk(root, skip, NonZeroUsize::new(jobs).unwrap())
    }

    /// Every file is found, whatever the number of threads.
    #[test]
    fn walks_with_any_number_of_threads() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in 0..20 {
            for f in 0..5 {
                let path = root.join(format!("d{d}/e{}/f{f}", d % 3));
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, b"TZif2 and more").unwrap();
            }
        }
        std::os::unix::fs::symlink("d0/e0/f0", root.join("link")).unwrap();
        fs::write(root.join("skip-me"), b"TZif2").unwrap();
        for jobs in [1, 2, 7, 32] {
            let tree = walk(root, &skip(&["/skip-me"]), jobs);
            assert_eq!(tree.files.len(), 100, "{jobs} threads");
            assert_eq!(tree.files_seen, 101, "{jobs} threads");
            assert_eq!(tree.symlinks.get(&b"/link"[..]).map(RawPath::to_string).as_deref(), Some("d0/e0/f0"));
            assert!(tree.unreadable.is_empty());
        }
    }

    /// What walkdir, an independent walker, finds under `root`: TZif files, symlinks and
    /// their targets, and how many non-directories there are.
    fn walkdir_view(root: &Path) -> (Vec<RawPath>, Vec<(RawPath, RawPath)>, u64) {
        let (mut tzif, mut links, mut seen) = (Vec::new(), Vec::new(), 0);
        for e in walkdir::WalkDir::new(root).follow_links(false) {
            let e = e.unwrap();
            let ty = e.file_type();
            if ty.is_dir() {
                continue;
            }
            let at = RawPath::from([b"/", e.path().strip_prefix(root).unwrap().as_os_str().as_bytes()].concat());
            if ty.is_symlink() {
                seen += 1;
                let target = fs::read_link(e.path()).unwrap();
                links.push((at, RawPath::from(target.as_os_str().as_bytes())));
            } else if ty.is_file() {
                seen += 1;
                if fs::read(e.path()).unwrap().starts_with(b"TZif") {
                    tzif.push(at);
                }
            }
        }
        tzif.sort();
        links.sort();
        (tzif, links, seen)
    }

    /// Names that differ only in bytes that aren't UTF-8 are different files, and so are
    /// the links to them.
    #[test]
    fn keeps_names_apart_by_their_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let names: [&[u8]; 3] = [b"bad\xff", b"bad\xfe", br"bad\xff"];
        for name in names {
            fs::write(root.join(std::ffi::OsStr::from_bytes(name)), b"TZif2").unwrap();
            let link = [b"link-", name].concat();
            std::os::unix::fs::symlink(
                std::ffi::OsStr::from_bytes(name),
                root.join(std::ffi::OsStr::from_bytes(&link)),
            )
            .unwrap();
        }
        let tree = walk(root, &HashSet::new(), 2);
        let mut expected: Vec<RawPath> = names.iter().map(|n| RawPath::from([b"/", *n].concat())).collect();
        expected.sort();
        assert_eq!(tree.files.keys().cloned().collect::<Vec<_>>(), expected);
        assert_eq!(tree.symlinks.len(), 3);
        assert_eq!(tree.files_seen, 6);
        let shown: Vec<String> = tree.files.keys().map(RawPath::to_string).collect();
        assert_eq!(shown, [r"/bad\\xff", r"/bad\xfe", r"/bad\xff"]);
    }

    /// A pseudo-random tree of directories, TZif and other files, and links to files,
    /// directories and nothing, with awkward names, read the same as walkdir reads it.
    #[test]
    fn agrees_with_walkdir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let names: [&[u8]; 6] = [b"a", b"with space", b"new\nline", b"caf\xc3\xa9", b"bad\xff\xfe", b".hidden"];
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut dirs = vec![root.to_path_buf()];
        for i in 0..400 {
            let parent = dirs[next(dirs.len() as u64) as usize].clone();
            let mut name = names[next(names.len() as u64) as usize].to_vec();
            name.extend(format!("{i}").bytes());
            let path = parent.join(std::ffi::OsStr::from_bytes(&name));
            match next(5) {
                0 | 1 => {
                    fs::create_dir(&path).unwrap();
                    dirs.push(path);
                }
                2 => fs::write(&path, b"TZif2...").unwrap(),
                3 => fs::write(&path, b"#!/bin/sh\n").unwrap(),
                _ => {
                    let target = ["..", "a0", "/usr/share/zoneinfo/UTC", "nowhere", "."][next(5) as usize];
                    std::os::unix::fs::symlink(target, &path).unwrap();
                }
            }
        }
        let (tzif, links, seen) = walkdir_view(root);
        assert!(tzif.len() > 50 && links.len() > 50, "the tree should exercise both");
        for jobs in [1, 3, 16] {
            let tree = walk(root, &HashSet::new(), jobs);
            assert_eq!(tree.files.keys().cloned().collect::<Vec<_>>(), tzif, "{jobs} threads");
            assert_eq!(tree.symlinks.clone().into_iter().collect::<Vec<_>>(), links, "{jobs} threads");
            assert_eq!(tree.files_seen, seen, "{jobs} threads");
            assert!(tree.unreadable.is_empty());
        }
    }

    /// A directory nested hundreds deep, and one holding thousands of directories, are
    /// read whole: the walk holds few descriptors open at once.
    #[test]
    fn walks_deep_and_wide() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut deep = root.join("deep");
        for _ in 0..300 {
            deep.push("d");
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("UTC"), b"TZif2").unwrap();
        for i in 0..3000 {
            let wide = root.join(format!("wide/{i}"));
            fs::create_dir_all(&wide).unwrap();
            fs::write(wide.join("UTC"), b"TZif2").unwrap();
        }
        let tree = walk(root, &HashSet::new(), 8);
        assert_eq!(tree.files.len(), 3001);
        assert!(tree.files.keys().any(|k| k.len() > 600 && k.ends_with(b"/d/d/UTC")));
        assert!(tree.unreadable.is_empty(), "{:?}", tree.unreadable);
    }

    /// Links to directories are recorded, not followed: what they lead to is found where
    /// it is, once.
    #[test]
    fn does_not_follow_links_to_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("real")).unwrap();
        fs::write(root.join("real/UTC"), b"TZif2").unwrap();
        std::os::unix::fs::symlink("real", root.join("alias")).unwrap();
        std::os::unix::fs::symlink(".", root.join("loop")).unwrap();
        let tree = walk(root, &HashSet::new(), 4);
        assert_eq!(tree.files.keys().collect::<Vec<_>>(), ["/real/UTC"]);
        assert_eq!(tree.symlinks.keys().collect::<Vec<_>>(), ["/alias", "/loop"]);
    }

    /// Pipes and sockets are passed over, never opened: opening a pipe would wait for a
    /// writer.
    #[test]
    fn passes_over_pipes_and_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        rustix::fs::mknodat(CWD, root.join("pipe"), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(root.join("socket")).unwrap();
        fs::write(root.join("UTC"), b"TZif2").unwrap();
        let (sent, done) = std::sync::mpsc::channel();
        thread::spawn(move || sent.send(walk(&root, &HashSet::new(), 2)).unwrap());
        let tree = done.recv_timeout(std::time::Duration::from_secs(30)).expect("the walk hung");
        assert_eq!(tree.files.keys().collect::<Vec<_>>(), ["/UTC"]);
        assert!(tree.unreadable.is_empty());
    }

    /// A directory that can't be read is listed as unreadable, by path, and the rest of
    /// the walk goes on. (Run as root, the directory can be read, and is.)
    #[test]
    fn lists_unreadable_directories() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("locked/inner")).unwrap();
        fs::write(root.join("locked/inner/UTC"), b"TZif2").unwrap();
        fs::write(root.join("UTC"), b"TZif2").unwrap();
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_dir(root.join("locked")).is_ok();
        let tree = walk(root, &HashSet::new(), 2);
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        if readable {
            assert_eq!(tree.files.len(), 2);
            assert!(tree.unreadable.is_empty());
        } else {
            assert_eq!(tree.files.keys().collect::<Vec<_>>(), ["/UTC"]);
            let unreadable: Vec<String> = tree.unreadable.iter().map(|(p, _)| p.to_string()).collect();
            assert_eq!(unreadable, ["/locked"]);
        }
    }

    /// Skipped paths, whether files or directories, are neither read nor counted.
    #[test]
    fn skips_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for f in ["keep/UTC", "mnt/x/UTC", "keep/skipped"] {
            fs::create_dir_all(root.join(f).parent().unwrap()).unwrap();
            fs::write(root.join(f), b"TZif2").unwrap();
        }
        let tree = walk(root, &skip(&["/mnt", "/keep/skipped"]), 3);
        assert_eq!(tree.files.keys().collect::<Vec<_>>(), ["/keep/UTC"]);
        assert_eq!(tree.files_seen, 1);
    }

    /// The root can be any directory, named by any path.
    #[test]
    fn names_paths_from_the_root() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("sub/UTC"), b"TZif2").unwrap();
        let tree = walk(&dir.path().join("sub/../sub"), &HashSet::new(), 1);
        assert_eq!(tree.files.keys().collect::<Vec<_>>(), ["/UTC"]);
    }
}
