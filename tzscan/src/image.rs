//! Getting a container image's filesystem onto disk for scanning.
//!
//! Image pulling is delegated to `crane export`, or to `skopeo` plus `umoci`. A flat
//! root filesystem tar (what `crane export` writes) can also be given directly.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};

use thiserror::Error;
use tzdata_formats::icu;
use tzdata_formats::source::MAX_TZIF_LEN;

#[derive(Debug, Error)]
pub enum ImageError {
    #[error("cannot open {path}: {source}")]
    Open {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot read the image tar: {0}")]
    Tar(#[source] std::io::Error),
    #[error("cannot run {tool}: {source}")]
    Spawn {
        tool: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{command} failed: {status}")]
    ToolFailed { command: String, status: ExitStatus },
    #[error(
        "--image needs crane, or skopeo and umoci, on PATH; or export the image yourself \
         (crane export IMAGE rootfs.tar) and pass --rootfs-tar"
    )]
    NoTool,
}

type Result<T> = std::result::Result<T, ImageError>;

/// Extract the parts of a root filesystem tar that tzscan can use: directories, links,
/// small files (every TZif file and configuration file is small), and the larger files
/// tzscan looks for by name. Device nodes and entries that fail to extract are skipped.
pub fn extract_rootfs(reader: impl Read, dest: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(false);
    for entry in archive.entries().map_err(ImageError::Tar)? {
        let mut entry = entry.map_err(ImageError::Tar)?;
        let ty = entry.header().entry_type();
        let keep = ty.is_dir()
            || ty.is_symlink()
            || ty.is_hard_link()
            || (ty.is_file() && {
                let path = entry.path().map(|p| p.into_owned()).unwrap_or_default();
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                entry.size() <= MAX_TZIF_LEN
                    || name == "tzdb.dat"
                    || name == "zoneinfo64.res"
                    || icu::is_data_file(&name)
                    || name.ends_with(".zip")
                    || name.contains("zoneinfo")
            });
        if keep {
            let _ = entry.unpack_in(dest);
        }
    }
    Ok(())
}

pub fn extract_rootfs_file(tar_path: &Path, dest: &Path) -> Result<()> {
    let open = || File::open(tar_path).map_err(|source| ImageError::Open { path: tar_path.to_path_buf(), source });
    let f = open()?;
    let mut magic = [0u8; 2];
    let gz = (&f).read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b];
    let f = open()?;
    if gz { extract_rootfs(flate2::read::GzDecoder::new(f), dest) } else { extract_rootfs(f, dest) }
}

fn have(cmd: &str) -> bool {
    Command::new(cmd).arg("--help").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

/// Pull `reference` and unpack its flattened filesystem into `dest`.
pub fn export_image(reference: &str, dest: &Path) -> Result<()> {
    if have("crane") {
        let mut child = Command::new("crane")
            .args(["export", reference, "-"])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|source| ImageError::Spawn { tool: "crane", source })?;
        let stdout = child.stdout.take().unwrap();
        let extracted = extract_rootfs(stdout, dest);
        let status = child.wait().map_err(|source| ImageError::Spawn { tool: "crane", source })?;
        if !status.success() {
            return Err(ImageError::ToolFailed { command: format!("crane export {reference}"), status });
        }
        return extracted;
    }
    if have("skopeo") && have("umoci") {
        let src = if reference.contains(':')
            && reference.split(':').next().is_some_and(|t| {
                matches!(
                    t,
                    "docker"
                        | "oci"
                        | "docker-archive"
                        | "oci-archive"
                        | "docker-daemon"
                        | "containers-storage"
                        | "dir"
                )
            }) {
            reference.to_string()
        } else {
            format!("docker://{reference}")
        };
        let layout = dest.with_extension("oci");
        let status = Command::new("skopeo")
            .args(["copy", &src, &format!("oci:{}:tzscan", layout.display())])
            .status()
            .map_err(|source| ImageError::Spawn { tool: "skopeo", source })?;
        if !status.success() {
            return Err(ImageError::ToolFailed { command: format!("skopeo copy {src}"), status });
        }
        let status = Command::new("umoci")
            .args(["raw", "unpack", "--rootless", "--image"])
            .arg(format!("{}:tzscan", layout.display()))
            .arg(dest)
            .status()
            .map_err(|source| ImageError::Spawn { tool: "umoci", source })?;
        if !status.success() {
            return Err(ImageError::ToolFailed { command: "umoci raw unpack".into(), status });
        }
        return Ok(());
    }
    Err(ImageError::NoTool)
}
