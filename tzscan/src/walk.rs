//! Reading a live directory tree into a [`Tree`], with several threads.
//!
//! The work is mostly waiting on the filesystem, one `stat` or `open` at a time, so
//! threads that each read a directory keep more requests in flight. Workers share a stack
//! of directories still to read; each keeps what it finds in its own [`Tree`], and the
//! trees are merged once every thread has joined.

use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::thread;

use serde::Serialize;
use tzdata_formats::source::ArchiveKind;

use crate::tree::{self, Tree};

/// The default number of threads: the work is mostly waiting, so more than the cores.
pub fn default_jobs() -> usize {
    let cores = thread::available_parallelism().map_or(4, |n| n.get());
    (cores * 2).clamp(4, 32)
}

/// Directories still to read, and how many are queued or being read: the walk is over
/// when none are.
struct Queue {
    stack: Vec<PathBuf>,
    pending: usize,
}

/// Read the tree under `root`, skipping `excludes` (absolute paths on this machine).
pub fn walk(root: &Path, excludes: &[PathBuf], jobs: usize) -> Tree {
    let queue = Mutex::new(Queue { stack: vec![root.to_path_buf()], pending: 1 });
    let ready = Condvar::new();
    let trees: Vec<Tree> = thread::scope(|s| {
        let workers: Vec<_> = (0..jobs.max(1)).map(|_| s.spawn(|| worker(root, excludes, &queue, &ready))).collect();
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

fn worker(root: &Path, excludes: &[PathBuf], queue: &Mutex<Queue>, ready: &Condvar) -> Tree {
    let mut tree = Tree::default();
    loop {
        let mut q = queue.lock().expect("walk queue poisoned");
        // Nothing to take while others still read: wait for them to push or finish.
        while q.stack.is_empty() && q.pending > 0 {
            q = ready.wait(q).expect("walk queue poisoned");
        }
        let Some(dir) = q.stack.pop() else { return tree };
        drop(q);

        let subdirs = read_dir(root, &dir, excludes, &mut tree);

        let mut q = queue.lock().expect("walk queue poisoned");
        q.pending += subdirs.len();
        q.pending -= 1;
        let woken = subdirs.len();
        q.stack.extend(subdirs);
        if q.pending == 0 {
            // The walk is over: let every waiting thread see it and return.
            ready.notify_all();
        } else {
            for _ in 0..woken {
                ready.notify_one();
            }
        }
    }
}

/// The path of `path` within the tree: `/` followed by its components below `root`.
fn tree_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut out = String::new();
    for c in rel.iter() {
        out.push('/');
        out.push_str(&c.to_string_lossy());
    }
    if out.is_empty() { "/".into() } else { out }
}

/// Record the entries of one directory in `tree`, and return its subdirectories.
fn read_dir(root: &Path, dir: &Path, excludes: &[PathBuf], tree: &mut Tree) -> Vec<PathBuf> {
    let mut subdirs = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            tree.unreadable.push((tree_path(root, dir), e.into()));
            return subdirs;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                tree.unreadable.push((tree_path(root, dir), e.into()));
                continue;
            }
        };
        let path = entry.path();
        if excludes.contains(&path) {
            continue;
        }
        let ty = match entry.file_type() {
            Ok(ty) => ty,
            Err(e) => {
                tree.unreadable.push((tree_path(root, &path), e.into()));
                continue;
            }
        };
        if ty.is_dir() {
            subdirs.push(path);
            continue;
        }
        let at = tree_path(root, &path);
        if ty.is_symlink() {
            tree.files_seen += 1;
            match fs::read_link(&path) {
                Ok(target) => {
                    tree.symlinks.insert(at, String::from_utf8_lossy(target.as_os_str().as_bytes()).into_owned());
                }
                Err(e) => tree.unreadable.push((at, e.into())),
            }
            continue;
        }
        if !ty.is_file() {
            // Sockets, pipes and devices.
            continue;
        }
        let len = match entry.metadata() {
            Ok(meta) => meta.len(),
            Err(e) => {
                tree.unreadable.push((at, e.into()));
                continue;
            }
        };
        let wanted = tree::wanted(&at, len);
        if wanted == tree::Wanted::Nothing {
            tree.files_seen += 1;
            continue;
        }
        match File::open(&path) {
            // A zip on disk can be read in place, without loading it whole.
            Ok(file) if wanted == tree::Wanted::Archive(ArchiveKind::Zip) => tree.add_zip_file(at, file),
            Ok(file) => tree.add_file(at, wanted, file),
            Err(e) => {
                tree.files_seen += 1;
                tree.unreadable.push((at, e.into()));
            }
        }
    }
    subdirs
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
    pub path: PathBuf,
    pub fs_type: String,
}

/// The mount points strictly below `root` whose filesystem type is in
/// [`SKIPPED_FS_TYPES`] and not in `include`, from `/proc/self/mountinfo`.
pub fn skipped_mounts(root: &Path, include: &[String]) -> io::Result<Vec<SkippedMount>> {
    Ok(mounts_to_skip(&fs::read_to_string("/proc/self/mountinfo")?, root, include))
}

fn mounts_to_skip(table: &str, root: &Path, include: &[String]) -> Vec<SkippedMount> {
    parse_mountinfo(table)
        .into_iter()
        .filter(|m| m.path != root && m.path.starts_with(root))
        .filter(|m| SKIPPED_FS_TYPES.contains(&m.fs_type.as_str()) && !include.contains(&m.fs_type))
        .collect()
}

/// Mount points and their filesystem types. A line is `ID PARENT MAJ:MIN ROOT MOUNT
/// OPTIONS [OPTIONAL...] - TYPE SOURCE SUPER`; see proc_pid_mountinfo(5).
fn parse_mountinfo(table: &str) -> Vec<SkippedMount> {
    table
        .lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let mount = before.split(' ').nth(4)?;
            let fs_type = after.split(' ').next()?;
            Some(SkippedMount { path: PathBuf::from(unescape(mount)), fs_type: fs_type.to_string() })
        })
        .collect()
}

/// Undo mountinfo's octal escapes for space, tab, newline and backslash: `\040`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = b.get(i + 1..i + 4).filter(|d| b[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match octal {
            Some(d) => {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_mountinfo() {
        let table = "22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw\n\
                     25 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
                     30 25 0:27 / /mnt/my\\040share rw - nfs4 srv:/x rw\n";
        let mounts: Vec<(String, String)> =
            parse_mountinfo(table).into_iter().map(|m| (m.path.display().to_string(), m.fs_type)).collect();
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(mounts, [pair("/proc", "proc"), pair("/", "ext4"), pair("/mnt/my share", "nfs4")]);
    }

    #[test]
    fn skips_mounts_below_the_root_by_type() {
        let table = "1 0 8:2 / / rw - ext4 /dev/sda2 rw\n\
                     2 1 0:5 / /proc rw - proc proc rw\n\
                     3 1 0:6 / /tmp rw - tmpfs tmpfs rw\n\
                     4 3 0:7 / /tmp/build rw - tmpfs tmpfs rw\n\
                     5 1 8:3 / /usr rw - ext4 /dev/sda3 rw\n";
        let skipped = |root: &str, include: &[&str]| -> Vec<String> {
            let include: Vec<String> = include.iter().map(|s| s.to_string()).collect();
            mounts_to_skip(table, Path::new(root), &include).into_iter().map(|m| m.path.display().to_string()).collect()
        };
        assert_eq!(skipped("/", &[]), ["/proc", "/tmp", "/tmp/build"]);
        assert_eq!(skipped("/", &["tmpfs"]), ["/proc"]);
        // The root itself is walked even when it is a skipped type: only mounts below it go.
        assert_eq!(skipped("/tmp", &[]), ["/tmp/build"]);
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
        let excludes = [root.join("skip-me")];
        for jobs in [1, 2, 7, 32] {
            let tree = walk(root, &excludes, jobs);
            assert_eq!(tree.files.len(), 100, "{jobs} threads");
            assert_eq!(tree.files_seen, 101, "{jobs} threads");
            assert_eq!(tree.symlinks.get("/link").map(String::as_str), Some("d0/e0/f0"));
            assert!(tree.unreadable.is_empty());
        }
    }
}
