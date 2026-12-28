//! Reading a tar stream into a [`Tree`] without writing anything to disk: a root
//! filesystem tar (`crane export`), or an image archive of layers (`docker save`,
//! `podman save`), whose layers are merged here.
//!
//! Which of the two a stream is gets decided at its end, with everything seen: an image
//! archive has a top-level `manifest.json` listing its layers, and every layer it lists
//! is in the archive. Until then, entries are read both ways at once: into a filesystem
//! tree, and, for entries named like layers and holding a tar, into one tree per layer.
//! Only the files tzscan wants are kept, so both are small.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use rustix::process::Signal;
use serde::Deserialize;
use thiserror::Error;

use tzdata_formats::compression::{self, DecompressError, Unsupported};
use tzdata_formats::path::RawPath;

use crate::tree::{self, Tree, TreePath, Unreadable};

#[derive(Debug, Error)]
pub enum StreamError {
    #[error("cannot open {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot read the tar stream: {0}")]
    Read(#[source] io::Error),
    #[error("cannot read layer {layer}: {source}")]
    Layer {
        layer: String,
        #[source]
        source: io::Error,
    },
    #[error("the stream holds no tar entries")]
    Empty,
    #[error("the stream is {0}-compressed, which tzscan cannot read; decompress it first")]
    Compressed(Unsupported),
    #[error("layer {layer} is {compression}-compressed, which tzscan cannot read yet")]
    CompressedLayer { layer: String, compression: Unsupported },
    #[error("the image archive's manifest.json is not a docker-archive manifest: {0}")]
    Manifest(#[source] serde_json::Error),
    #[error("the image archive holds {0} images; save exactly one")]
    ImageCount(usize),
    #[error("the image archive's manifest.json lists layer {0}, which the archive lacks where layers go")]
    MissingLayer(String),
    #[error("this looks like an OCI image layout without a manifest.json, which tzscan cannot read yet")]
    OciWithoutManifest,
    #[error("cannot run {tool}: {source}")]
    Spawn {
        tool: Tool,
        #[source]
        source: io::Error,
    },
    #[error("{tool} {reference} failed: {status}")]
    ToolFailed { tool: Tool, reference: String, status: ExitStatus },
}

/// A program that streams an image as a tar.
#[derive(Clone, Copy, Debug)]
pub enum Tool {
    /// `crane export REF -`: an image from a registry, layers merged.
    CraneExport,
    /// `docker save REF`: an image from the local Docker daemon, as layers.
    DockerSave,
    /// `podman save REF`: an image from local podman storage, as layers.
    PodmanSave,
}

impl fmt::Display for Tool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Tool::CraneExport => "crane export",
            Tool::DockerSave => "docker save",
            Tool::PodmanSave => "podman save",
        })
    }
}

impl Tool {
    fn command(self, reference: &str) -> Command {
        let mut c = match self {
            Tool::CraneExport => Command::new("crane"),
            Tool::DockerSave => Command::new("docker"),
            Tool::PodmanSave => Command::new("podman"),
        };
        match self {
            Tool::CraneExport => c.args(["export", "--platform", &host_platform(), reference, "-"]),
            Tool::DockerSave => c.args(["save", reference]),
            Tool::PodmanSave => c.args(["save", "--format", "docker-archive", reference]),
        };
        c
    }
}

/// This machine's platform in an image index's terms, such as `linux/amd64`, so that
/// exporting a multi-platform image takes the variant this machine would run.
fn host_platform() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        "powerpc64" => "ppc64",
        other => other,
    };
    format!("linux/{arch}")
}

/// Run `tool` on `reference` and read the tar it writes.
pub fn from_tool(tool: Tool, reference: &str) -> Result<Tree, StreamError> {
    let mut child = tool
        .command(reference)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|source| StreamError::Spawn { tool, source })?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let read = read_stream(stdout);
    if read.is_err() {
        // Reading stopped early: stop the tool too, rather than wait for it to finish
        // writing to nobody. Killing a tool that has already exited does nothing.
        let _ = child.kill();
    }
    let status = child.wait().map_err(|source| StreamError::Spawn { tool, source })?;
    // A tool that failed on its own explains the failure; one stopped by tzscan, or
    // by the pipe tzscan closed, doesn't.
    let stopped = status.signal().is_some_and(|s| [Signal::KILL, Signal::PIPE].iter().any(|k| k.as_raw() == s));
    match read {
        Err(e) if stopped || status.success() => Err(e),
        _ if !status.success() => Err(StreamError::ToolFailed { tool, reference: reference.to_string(), status }),
        read => read,
    }
}

/// Read a tar file, or standard input for `-`.
pub fn from_path(path: &Path) -> Result<Tree, StreamError> {
    if path == Path::new("-") {
        return read_stream(io::stdin().lock());
    }
    let file = File::open(path).map_err(|source| StreamError::Open { path: path.to_path_buf(), source })?;
    read_stream(file)
}

/// The whole stream, decompressed.
fn decompressed<'a>(reader: impl Read + 'a) -> Result<Box<dyn Read + 'a>, StreamError> {
    compression::decompressed(reader).map_err(|e| match e {
        DecompressError::Unsupported(c) => StreamError::Compressed(c),
        DecompressError::Io(e) => StreamError::Read(e),
    })
}

/// The part of a docker-archive `manifest.json` entry tzscan needs.
#[derive(Deserialize)]
struct ManifestEntry {
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

/// Whether an archive path is where `docker save` or `podman save` put a layer:
/// `blobs/sha256/HEX`, `blobs/sha512/HEX`, `HEX/layer.tar` or `HEX.tar`, where HEX is a
/// SHA-256 digest except under `sha512`.
fn layer_path(path: &[u8]) -> bool {
    let hex = |s: &[u8], len: usize| s.len() == len && s.iter().all(u8::is_ascii_hexdigit);
    match path.split(|&b| b == b'/').collect::<Vec<_>>().as_slice() {
        [b"blobs", b"sha256", h] => hex(h, 64),
        [b"blobs", b"sha512", h] => hex(h, 128),
        [h, b"layer.tar"] => hex(h, 64),
        [name] => name.strip_suffix(b".tar").is_some_and(|h| hex(h, 64)),
        _ => false,
    }
}

/// The bytes at the start of `reader` (up to `n`), and a reader for the whole stream.
fn peek(mut reader: impl Read, n: usize) -> io::Result<(Vec<u8>, impl Read)> {
    let mut head = Vec::with_capacity(n);
    (&mut reader).take(n as u64).read_to_end(&mut head)?;
    Ok((head.clone(), io::Cursor::new(head).chain(reader)))
}

/// Whether a tar starts with `block`: a header, or the zero block that ends an archive,
/// which is all an empty layer holds.
fn is_tar_start(block: &[u8]) -> bool {
    block.get(257..262) == Some(b"ustar") || (block.len() == 512 && block.iter().all(|&b| b == 0))
}

/// Read a tar stream, gzipped or not: a root filesystem, or an image archive of layers.
pub fn read_stream(reader: impl Read) -> Result<Tree, StreamError> {
    let mut archive = tar::Archive::new(decompressed(reader)?);
    // Read past end-of-archive markers to the true end: archives may be concatenated, and
    // a tool writing padding after the marker must finish rather than die of a broken pipe.
    archive.set_ignore_zeros(true);
    let mut rootfs = Tree::default();
    // Layers by archive path, as tree paths: `/blobs/sha256/HEX`.
    let mut layers: BTreeMap<TreePath, Tree> = BTreeMap::new();
    // Layers tzscan can't decompress or read, an error only if the manifest lists them.
    let mut compressed: BTreeMap<TreePath, Unsupported> = BTreeMap::new();
    let mut broken: BTreeMap<TreePath, io::Error> = BTreeMap::new();
    let mut manifest: Option<Vec<u8>> = None;
    let mut oci_layout = false;
    let mut empty = true;
    for entry in archive.entries().map_err(StreamError::Read)? {
        let entry = entry.map_err(StreamError::Read)?;
        empty = false;
        // A tree path, `/etc/localtime`, whether the archive has `./etc/localtime` or
        // `etc/localtime`.
        let path = TreePath::new(&entry.path_bytes());
        let ty = entry.header().entry_type();
        if ty.is_file() && path.relative() == b"manifest.json" {
            manifest = Some(read_all(entry).map_err(StreamError::Read)?);
            continue;
        }
        if path.relative() == b"oci-layout" {
            oci_layout = true;
        }
        if ty.is_file() && layer_path(path.relative()) {
            let (head, rest) = peek(entry, 512).map_err(StreamError::Read)?;
            if compression::is_gzip(&head) || is_tar_start(&head) {
                // A layer that can't be read matters only if it is one; the tar reader
                // skips what is left of it either way.
                match read_layer(rest) {
                    Ok(layer) => {
                        layers.insert(path, layer);
                    }
                    Err(e) => {
                        broken.insert(path, e);
                    }
                }
            } else if let Some(c) = Unsupported::of(&head) {
                compressed.insert(path.clone(), c);
                rootfs.add_file(path.clone(), tree::wanted(&path), rest);
            } else {
                // A config or manifest blob, or a filesystem's oddly named file.
                rootfs.add_file(path.clone(), tree::wanted(&path), rest);
            }
            continue;
        }
        add_entry(&mut rootfs, path, entry, Dirs::Skip).map_err(StreamError::Read)?;
    }

    if empty {
        return Err(StreamError::Empty);
    }
    let Some(manifest) = manifest else {
        if oci_layout && !layers.is_empty() {
            return Err(StreamError::OciWithoutManifest);
        }
        return Ok(rootfs);
    };
    let entries: Vec<ManifestEntry> = match serde_json::from_slice(&manifest) {
        Ok(entries) => entries,
        // A filesystem with a file of its own called manifest.json.
        Err(_) if layers.is_empty() => return Ok(rootfs),
        Err(e) => return Err(StreamError::Manifest(e)),
    };
    let [image] = <[ManifestEntry; 1]>::try_from(entries).map_err(|e| StreamError::ImageCount(e.len()))?;
    // Each layer as listed, and where it is in the archive.
    let listed: Vec<(String, TreePath)> = image
        .layers
        .into_iter()
        .map(|layer| {
            let path = TreePath::new(layer.as_bytes());
            (layer, path)
        })
        .collect();
    let mut merged = Tree::default();
    let mut remaining = listed.as_slice();
    while let [(layer, path), rest @ ..] = remaining {
        if let Some(&compression) = compressed.get(path) {
            return Err(StreamError::CompressedLayer { layer: layer.clone(), compression });
        }
        if let Some(source) = broken.remove(path) {
            return Err(StreamError::Layer { layer: layer.clone(), source });
        }
        // A layer can be listed more than once, as the empty layer often is: it is
        // copied for all but its last use.
        let again = rest.iter().any(|(_, p)| p == path);
        let tree = if again { layers.get(path).cloned() } else { layers.remove(path) };
        merged.apply_layer(tree.ok_or_else(|| StreamError::MissingLayer(layer.clone()))?);
        remaining = rest;
    }
    Ok(merged)
}

fn read_all(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Read one layer, a tar that may be gzipped, noting its whiteouts.
fn read_layer(reader: impl Read) -> io::Result<Tree> {
    let mut archive = tar::Archive::new(compression::gunzipped(BufReader::new(reader))?);
    archive.set_ignore_zeros(true);
    let mut tree = Tree::default();
    for entry in archive.entries()? {
        let entry = entry?;
        let path = TreePath::new(&entry.path_bytes());
        let name = path.file_name();
        if name == b".wh..wh..opq" {
            tree.opaque.insert(path.parent());
        } else if let Some(hidden) = name.strip_prefix(b".wh.") {
            if [&b""[..], b".", b".."].contains(&hidden) {
                tree.unreadable.push((path, Unreadable::Whiteout));
            } else {
                tree.whiteouts.insert(path.parent().child(hidden));
            }
        } else {
            add_entry(&mut tree, path, entry, Dirs::Keep)?;
        }
    }
    Ok(tree)
}

/// Whether to record directories: a layer needs them, to tell when a directory replaces
/// a lower layer's file; a filesystem doesn't.
#[derive(PartialEq, Eq)]
enum Dirs {
    Keep,
    Skip,
}

/// Record one tar entry in `tree`.
fn add_entry<R: Read>(tree: &mut Tree, path: TreePath, entry: tar::Entry<'_, R>, dirs: Dirs) -> io::Result<()> {
    let ty = entry.header().entry_type();
    if path == "/" {
        return Ok(());
    }
    if ty.is_dir() {
        if dirs == Dirs::Keep {
            tree.dirs.insert(path);
        }
    } else if ty.is_symlink() {
        tree.files_seen += 1;
        match entry.link_name_bytes() {
            Some(target) => {
                tree.symlinks.insert(path, RawPath::from(target.into_owned()));
            }
            None => tree.unreadable.push((path, Unreadable::NoTarget)),
        }
    } else if ty.is_hard_link() {
        // A hard link names an earlier entry.
        tree.files_seen += 1;
        match entry.link_name_bytes() {
            Some(target) => tree.add_hard_link(path, TreePath::new(&target)),
            None => tree.unreadable.push((path, Unreadable::NoTarget)),
        }
    } else if ty.is_file() {
        tree.add_file(path.clone(), tree::wanted(&path), entry);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use std::sync::Arc;

    use super::*;
    use crate::tree::File;

    const TZIF: &[u8] = b"TZif2 not really, but it starts like one";

    /// A tar of `(path, contents)` files and `(path, target)` symlinks.
    fn tar(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (path, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            b.append_data(&mut h, path, *data).unwrap();
        }
        for (path, target) in links {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, path, target).unwrap();
        }
        b.into_inner().unwrap()
    }

    /// A tar of `files`, then hard links `(path, target)`.
    fn tar_with_hard_links(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (path, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            b.append_data(&mut h, path, *data).unwrap();
        }
        for (path, target) in links {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Link);
            h.set_size(0);
            b.append_link(&mut h, path, target).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn paths(t: &Tree) -> Vec<String> {
        t.files.keys().chain(t.symlinks.keys()).map(TreePath::to_string).collect()
    }

    const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// An image archive of two layers, in the layout docker save has used since Docker 25
    /// (`blobs/sha256/HEX`) or before it (`HEX/layer.tar`). The upper layer deletes a zone
    /// and replaces a directory's contents.
    fn image_archive(oci_blobs: bool, gzip_layers: bool) -> Vec<u8> {
        let lower = tar(
            &[
                ("usr/share/zoneinfo/Europe/Kyiv", TZIF),
                ("usr/share/zoneinfo/Europe/Kiev", TZIF),
                ("opt/app/zoneinfo/Old", TZIF),
            ],
            &[("etc/localtime", "/usr/share/zoneinfo/Europe/Kyiv")],
        );
        let upper = tar(
            &[
                ("usr/share/zoneinfo/Europe/.wh.Kiev", b""),
                ("opt/app/zoneinfo/.wh..wh..opq", b""),
                ("opt/app/zoneinfo/New", TZIF),
            ],
            &[],
        );
        let (lower, upper) = if gzip_layers { (gzip(&lower), gzip(&upper)) } else { (lower, upper) };
        let name = |hex: &str| if oci_blobs { format!("blobs/sha256/{hex}") } else { format!("{hex}/layer.tar") };
        let (a, b) = (name(HEX_A), name(HEX_B));
        let manifest = format!(r#"[{{"Config":"config.json","RepoTags":["x:1"],"Layers":["{a}","{b}"]}}]"#);
        // The layers come first and the manifest last, as docker save writes them.
        tar(
            &[
                (&name(HEX_B), &upper),
                (&name(HEX_A), &lower),
                ("config.json", b"{}"),
                ("manifest.json", manifest.as_bytes()),
            ],
            &[],
        )
    }

    #[test]
    fn merges_image_layers() {
        for oci_blobs in [false, true] {
            for gzip_layers in [false, true] {
                let t = read_stream(&image_archive(oci_blobs, gzip_layers)[..]).unwrap();
                assert_eq!(
                    paths(&t),
                    ["/opt/app/zoneinfo/New", "/usr/share/zoneinfo/Europe/Kyiv", "/etc/localtime"],
                    "blobs {oci_blobs}, gzip {gzip_layers}"
                );
            }
        }
    }

    /// The empty layer, a tar with nothing but its end marker, listed twice.
    #[test]
    fn reads_repeated_empty_layers() {
        let empty = tar(&[], &[]);
        assert!(empty.iter().all(|&b| b == 0));
        let layer = tar(&[("usr/share/zoneinfo/UTC", TZIF)], &[]);
        let manifest = format!(r#"[{{"Layers":["{HEX_A}.tar","{HEX_B}.tar","{HEX_A}.tar"]}}]"#);
        let bytes = tar(
            &[
                (&format!("{HEX_A}.tar"), &empty),
                (&format!("{HEX_B}.tar"), &layer),
                ("manifest.json", manifest.as_bytes()),
            ],
            &[],
        );
        assert_eq!(paths(&read_stream(&bytes[..]).unwrap()), ["/usr/share/zoneinfo/UTC"]);
    }

    #[test]
    fn reads_a_root_filesystem_gzipped_or_not() {
        let rootfs = tar(
            &[("./usr/share/zoneinfo/UTC", TZIF), ("./etc/motd", b"hello")],
            &[("./etc/localtime", "../usr/share/zoneinfo/UTC")],
        );
        for bytes in [rootfs.clone(), gzip(&rootfs)] {
            let t = read_stream(&bytes[..]).unwrap();
            assert_eq!(paths(&t), ["/usr/share/zoneinfo/UTC", "/etc/localtime"]);
            match &*t.files[&b"/usr/share/zoneinfo/UTC"[..]] {
                File::Tzif(b) if b == TZIF => {}
                other => panic!("{other:?}"),
            }
            assert_eq!(t.files_seen, 3);
        }
    }

    /// What follows the end-of-archive marker is read too: a tool writing a tar must
    /// not be cut off while it pads.
    #[test]
    fn reads_past_the_end_marker() {
        let mut bytes = tar(&[("usr/share/zoneinfo/UTC", TZIF)], &[]);
        bytes.extend([0; 10240]);
        let mut reader = &bytes[..];
        read_stream(&mut reader).unwrap();
        assert!(reader.is_empty(), "{} bytes left unread", reader.len());
    }

    #[test]
    fn reads_concatenated_tars() {
        let a = tar(&[("usr/share/zoneinfo/UTC", TZIF)], &[]);
        let b = tar(&[("etc/localtime", TZIF)], &[]);
        let both = ["/etc/localtime", "/usr/share/zoneinfo/UTC"];
        // `cat a.tar b.tar`, and `cat a.tar.gz b.tar.gz`.
        assert_eq!(paths(&read_stream(&[&a[..], &b].concat()[..]).unwrap()), both);
        assert_eq!(paths(&read_stream(&[gzip(&a), gzip(&b)].concat()[..]).unwrap()), both);
        // A layer can be concatenated, too.
        let layer = [tar(&[("UTC", TZIF)], &[]), tar(&[("Zulu", TZIF)], &[])].concat();
        let manifest = format!(r#"[{{"Layers":["{HEX_A}.tar"]}}]"#);
        let bytes = tar(&[(&format!("{HEX_A}.tar"), &layer), ("manifest.json", manifest.as_bytes())], &[]);
        assert_eq!(paths(&read_stream(&bytes[..]).unwrap()), ["/UTC", "/Zulu"]);
        // Junk after the end marker is an error, not silently ignored.
        let junk = [&a[..], &[b'x'; 512]].concat();
        match read_stream(&junk[..]) {
            Err(StreamError::Read(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn shares_hard_links_or_says_why_not() {
        let t = read_stream(
            &tar_with_hard_links(
                &[("usr/share/zoneinfo/UTC", TZIF), ("srv/data", b"not tzif"), ("srv/a.zip", b"not a zip")],
                &[
                    // TZif or not, it is known whichever path read it.
                    ("etc/localtime", "usr/share/zoneinfo/UTC"),
                    ("usr/share/zoneinfo/Etc/UTC", "./usr/share/zoneinfo/UTC"),
                    ("etc/other/localtime", "srv/data"),
                    // Read for another purpose.
                    ("opt/jdk/lib/tzdb.dat", "srv/data"),
                    // Read for the same purpose, and unreadable for it.
                    ("srv/b.zip", "srv/a.zip"),
                ],
            )[..],
        )
        .unwrap();
        assert_eq!(paths(&t), ["/etc/localtime", "/usr/share/zoneinfo/Etc/UTC", "/usr/share/zoneinfo/UTC"]);
        assert!(Arc::ptr_eq(&t.files["/etc/localtime".as_bytes()], &t.files["/usr/share/zoneinfo/UTC".as_bytes()]));
        let unreadable: Vec<String> = t.unreadable.iter().map(|(p, e)| format!("{p}: {e}")).collect();
        match &unreadable[..] {
            [a, b, c]
                if a.starts_with("/srv/a.zip: zip archive")
                    && b == "/opt/jdk/lib/tzdb.dat: hard link to /srv/data, which was read for another purpose and can't be read again for this one"
                    && c.starts_with("/srv/b.zip: zip archive") => {}
            other => panic!("{other:?}"),
        }
        // /etc/localtime is noted when it isn't TZif, however it was read.
        let t = read_stream(&tar_with_hard_links(&[("srv/data", b"not tzif")], &[("etc/localtime", "srv/data")])[..])
            .unwrap();
        match t.files.get("/etc/localtime".as_bytes()).map(|f| &**f) {
            Some(File::NotTzif) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reads_odd_layer_entries() {
        let layer = tar(&[("UTC", TZIF), ("dir/.wh.", b""), ("dir/.wh..", b"")], &[]);
        // Named as written in the manifest, `./` and all.
        let manifest = format!(r#"[{{"Layers":["./blobs/sha512/{HEX_A}{HEX_A}"]}}]"#);
        let bytes =
            tar(&[(&format!("blobs/sha512/{HEX_A}{HEX_A}"), &layer), ("manifest.json", manifest.as_bytes())], &[]);
        let t = read_stream(&bytes[..]).unwrap();
        assert_eq!(paths(&t), ["/UTC"]);
        let unreadable: Vec<String> = t.unreadable.iter().map(|(p, e)| format!("{p}: {e}")).collect();
        assert_eq!(
            unreadable,
            ["/dir/.wh.: a whiteout that names no file", "/dir/.wh..: a whiteout that names no file"]
        );
        // Links with no target.
        for ty in [tar::EntryType::Symlink, tar::EntryType::Link] {
            // The tar crate won't write an empty link name; a header left blank has one.
            let mut b = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(ty);
            h.set_size(0);
            b.append_data(&mut h, "etc/localtime", &[][..]).unwrap();
            let t = read_stream(&b.into_inner().unwrap()[..]).unwrap();
            let unreadable: Vec<String> = t.unreadable.iter().map(|(p, e)| format!("{p}: {e}")).collect();
            assert_eq!(unreadable, ["/etc/localtime: a link with no target"]);
        }
    }

    #[test]
    fn fails_on_broken_layers_only_if_listed() {
        let broken = [&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3][..], &[0xff; 600]].concat();
        let good = tar(&[("UTC", TZIF)], &[]);
        let (a, b) = (format!("{HEX_A}.tar"), format!("{HEX_B}.tar"));
        let manifest = |layers: &str| format!(r#"[{{"Layers":[{layers}]}}]"#);
        let unlisted = manifest(&format!(r#""{b}""#));
        let bytes = tar(&[(&a, &broken), (&b, &good), ("manifest.json", unlisted.as_bytes())], &[]);
        assert_eq!(paths(&read_stream(&bytes[..]).unwrap()), ["/UTC"]);
        let listed = manifest(&format!(r#""{a}","{b}""#));
        let bytes = tar(&[(&a, &broken), (&b, &good), ("manifest.json", listed.as_bytes())], &[]);
        match read_stream(&bytes[..]) {
            Err(StreamError::Layer { layer, .. }) if layer == a => {}
            other => panic!("{other:?}"),
        }
        // Without a manifest, it's a filesystem's file.
        assert!(read_stream(&tar(&[(&a, &broken)], &[])[..]).is_ok());
    }

    #[test]
    fn knows_layer_paths() {
        let h64 = HEX_A;
        let h128 = format!("{HEX_A}{HEX_B}");
        for (path, layer) in [
            (format!("blobs/sha256/{h64}"), true),
            (format!("blobs/sha512/{h128}"), true),
            (format!("{h64}/layer.tar"), true),
            (format!("{h64}.tar"), true),
            (format!("blobs/sha256/{h128}"), false),
            (format!("blobs/sha512/{h64}"), false),
            (format!("blobs/md5/{h64}"), false),
            (format!("x{h64}.tar"), false),
            ("layer.tar".to_string(), false),
        ] {
            assert_eq!(layer_path(path.as_bytes()), layer, "{path}");
        }
    }

    #[test]
    fn decides_by_the_whole_stream() {
        // A filesystem with its own manifest.json, and a file named like a layer that isn't one.
        let t =
            read_stream(&tar(&[("manifest.json", b"{\"name\": \"app\"}"), (&format!("{HEX_A}.tar"), TZIF)], &[])[..])
                .unwrap();
        assert_eq!(paths(&t), [format!("/{HEX_A}.tar")]);
        // A manifest naming a layer the archive lacks.
        let layer = tar(&[("UTC", TZIF)], &[]);
        let missing = format!(r#"[{{"Layers":["{HEX_A}.tar","{HEX_B}.tar"]}}]"#);
        let bytes = tar(&[(&format!("{HEX_A}.tar"), &layer), ("manifest.json", missing.as_bytes())], &[]);
        match read_stream(&bytes[..]) {
            Err(StreamError::MissingLayer(l)) if l == format!("{HEX_B}.tar") => {}
            other => panic!("{other:?}"),
        }
        // Two images.
        let two = format!(r#"[{{"Layers":["{HEX_A}.tar"]}},{{"Layers":["{HEX_A}.tar"]}}]"#);
        let bytes = tar(&[(&format!("{HEX_A}.tar"), &layer), ("manifest.json", two.as_bytes())], &[]);
        match read_stream(&bytes[..]) {
            Err(StreamError::ImageCount(2)) => {}
            other => panic!("{other:?}"),
        }
        // Layers and a broken manifest.
        let bytes = tar(&[(&format!("{HEX_A}.tar"), &layer), ("manifest.json", b"not json")], &[]);
        match read_stream(&bytes[..]) {
            Err(StreamError::Manifest(_)) => {}
            other => panic!("{other:?}"),
        }
        // An OCI layout without docker's manifest.json.
        let bytes = tar(&[("oci-layout", b"{}"), (&format!("blobs/sha256/{HEX_A}"), &layer)], &[]);
        match read_stream(&bytes[..]) {
            Err(StreamError::OciWithoutManifest) => {}
            other => panic!("{other:?}"),
        }
        // Truncated mid-entry.
        let whole = tar(&[("usr/share/zoneinfo/UTC", &[b'x'; 4096])], &[]);
        match read_stream(&whole[..1024]) {
            Err(StreamError::Read(_)) => {}
            other => panic!("{other:?}"),
        }
        // zstd.
        // Compressions tzscan can't read, of the stream and of a layer.
        for (magic, c) in [
            (&[0x28, 0xb5, 0x2f, 0xfd][..], Unsupported::Zstd),
            (b"\xfd7zXZ\0", Unsupported::Xz),
            (b"BZh9", Unsupported::Bzip2),
        ] {
            let stream = [magic, &[0; 64]].concat();
            match read_stream(&stream[..]) {
                Err(StreamError::Compressed(x)) if x == c => {}
                other => panic!("{other:?}"),
            }
            let blob = format!("blobs/sha256/{HEX_A}");
            let manifest = format!(r#"[{{"Layers":["{blob}"]}}]"#);
            let bytes = tar(&[(&blob, &stream), ("manifest.json", manifest.as_bytes())], &[]);
            match read_stream(&bytes[..]) {
                Err(StreamError::CompressedLayer { layer, compression }) if layer == blob && compression == c => {}
                other => panic!("{other:?}"),
            }
            // Without a manifest listing it, it's a filesystem's file.
            let bytes = tar(&[(&blob, &stream)], &[]);
            assert!(read_stream(&bytes[..]).is_ok());
        }
        // Nothing at all, or nothing but the end of an archive.
        match read_stream(&[][..]) {
            Err(StreamError::Empty) => {}
            other => panic!("{other:?}"),
        }
        match read_stream(&[0; 1024][..]) {
            Err(StreamError::Empty) => {}
            other => panic!("{other:?}"),
        }
    }
}
