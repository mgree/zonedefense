use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn testdata(p: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata").join(p)
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in walkdir::WalkDir::new(from) {
        let entry = entry.unwrap();
        let dest = to.join(entry.path().strip_prefix(from).unwrap());
        if entry.file_type().is_dir() {
            fs::create_dir_all(&dest).unwrap();
        } else {
            fs::copy(entry.path(), &dest).unwrap();
        }
    }
}

/// A root filesystem with the system zoneinfo, /etc/localtime pointing into it, an
/// application bundling an older pytz, a Go zoneinfo.zip, a JDK tzdb.dat and a
/// postgresql.conf naming a zone.
fn make_rootfs(root: &Path) {
    copy_tree(&testdata("debian-2026f"), &root.join("usr/share/zoneinfo"));
    fs::create_dir_all(root.join("etc")).unwrap();
    std::os::unix::fs::symlink("/usr/share/zoneinfo/America/Winnipeg", root.join("etc/localtime")).unwrap();

    let pytz = root.join("opt/app/lib/python3.12/site-packages/pytz");
    copy_tree(&testdata("pytz-2023c"), &pytz.join("zoneinfo"));
    fs::write(pytz.join("__init__.py"), "OLSON_VERSION = '2023c'\n").unwrap();
    // A stray label from a newer release: the copy's labels disagree.
    fs::write(pytz.join("zoneinfo/+VERSION"), "2024a\n").unwrap();

    let go = root.join("usr/local/go/lib/time");
    fs::create_dir_all(&go).unwrap();
    let mut w = zip::ZipWriter::new(fs::File::create(go.join("zoneinfo.zip")).unwrap());
    for z in ["America/New_York", "Europe/Kyiv", "Etc/UTC"] {
        w.start_file(z, zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, &fs::read(testdata("debian-2026f").join(z)).unwrap()).unwrap();
    }
    w.finish().unwrap();
    fs::write(go.join("update.bash"), "CODE=2026f\nDATA=2026f\n").unwrap();

    let jdk = root.join("usr/lib/jvm/jdk-17/lib");
    fs::create_dir_all(&jdk).unwrap();
    let mut b = vec![1, 0, 4];
    b.extend_from_slice(b"TZDB");
    b.extend_from_slice(&[0, 1, 0, 5]);
    b.extend_from_slice(b"2024a");
    b.extend_from_slice(&[0, 0, 0, 0]);
    fs::write(jdk.join("tzdb.dat"), b).unwrap();

    fs::create_dir_all(root.join("etc/postgresql/16/main")).unwrap();
    fs::write(root.join("etc/postgresql/16/main/postgresql.conf"), "timezone = 'Europe/Kiev'\n").unwrap();
}

fn tzscan(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_tzscan"))
        .args(["--now", "2026-12-21", "--format", "json"])
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let report = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    (out.status.code().unwrap(), report)
}

fn check(code: i32, r: &Value) {
    assert_eq!(code, 1, "{r:#}");
    assert_eq!(r["reference"], "/usr/share/zoneinfo");
    assert_eq!(r["reference_version"], "2026f");
    let in_use: Vec<&str> = r["in_use"].as_array().unwrap().iter().map(|u| u["zone"].as_str().unwrap()).collect();
    assert_eq!(in_use, vec!["America/Winnipeg", "Europe/Kiev"]);

    let copies = r["copies"].as_array().unwrap();
    let copy = |loc: &str| copies.iter().find(|c| c["location"] == loc).unwrap_or_else(|| panic!("no {loc}: {r:#}"));
    // /etc/localtime is a default, not a copy of its own.
    assert!(copies.iter().all(|c| c["location"] != "/etc"), "{r:#}");
    let go = copy("/usr/local/go/lib/time/zoneinfo.zip");
    assert_eq!(go["version"], "2026f");
    assert_eq!(go["matches_reference"], false);
    assert_eq!(go["partial"], true);
    let jdk = copy("/usr/lib/jvm/jdk-17/lib/tzdb.dat");
    assert_eq!(jdk["version"], "2024a");
    assert_eq!(jdk["label_differs"], true);
    let pytz = copy("/opt/app/lib/python3.12/site-packages/pytz/zoneinfo");
    assert_eq!(pytz["version"], "2024a");
    assert_eq!(pytz["releases_disagree"], true);
    assert_eq!(pytz["releases"][1], serde_json::json!(["2023c", "../__init__.py OLSON_VERSION"]));
    assert_eq!(copy("/usr/share/zoneinfo")["releases_disagree"], false);

    let findings = r["findings"].as_array().unwrap();
    let reported = |f: &Value| -> Vec<(String, String)> {
        f["reported"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (d["name"].as_str().unwrap().to_string(), d["severity"].as_str().unwrap().to_string()))
            .collect()
    };
    let pairs = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
    let finding = |loc: &str| findings.iter().find(|f| f["copy"] == loc).unwrap_or_else(|| panic!("no {loc}: {r:#}"));
    assert_eq!(findings.len(), 3, "{r:#}");

    let pytz = finding("/opt/app/lib/python3.12/site-packages/pytz/zoneinfo");
    assert_eq!(reported(pytz), pairs(&[("America/Winnipeg", "current"), ("Europe/Kiev", "renamed")]));

    // The Go copy is a byte-for-byte subset: no differences, but its coverage is reported.
    let go = finding("/usr/local/go/lib/time/zoneinfo.zip");
    assert!(reported(go).is_empty());
    assert_eq!(go["partial"]["zones"], 3);
    assert_eq!(go["partial"]["names"], serde_json::json!(["America/New_York", "Etc/UTC", "Europe/Kyiv"]));
    assert_eq!(go["partial"]["lacks_in_use"], serde_json::json!(["America/Winnipeg", "Europe/Kiev"]));

    // postgresql.conf names Europe/Kiev, which the system copy lacks.
    let system = finding("/usr/share/zoneinfo");
    assert_eq!(system["is_reference"], true);
    assert_eq!(reported(system), pairs(&[("Europe/Kiev", "missing")]));
    assert_eq!(
        system["reported"][0]["presence"],
        serde_json::json!({"kind": "neither", "alias": {"side": "left", "name": "Europe/Kyiv"}})
    );
}

#[test]
fn scans_directory() {
    let dir = tempfile::tempdir().unwrap();
    make_rootfs(dir.path());
    let (code, r) = tzscan(&[dir.path().to_str().unwrap()]);
    check(code, &r);
}

#[test]
fn scans_rootfs_tar() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    make_rootfs(&root);
    let tar_path = dir.path().join("rootfs.tar");
    let mut b = tar::Builder::new(fs::File::create(&tar_path).unwrap());
    b.follow_symlinks(false);
    b.append_dir_all(".", &root).unwrap();
    b.finish().unwrap();
    let (code, r) = tzscan(&["--rootfs-tar", tar_path.to_str().unwrap()]);
    check(code, &r);
}

#[test]
fn in_use_filter_and_fail_on() {
    let dir = tempfile::tempdir().unwrap();
    make_rootfs(dir.path());
    fs::remove_file(dir.path().join("etc/localtime")).unwrap();
    fs::remove_dir_all(dir.path().join("etc/postgresql")).unwrap();
    let (code, r) = tzscan(&["--zone", "America/New_York", dir.path().to_str().unwrap()]);
    assert_eq!(code, 0, "{r:#}");
    assert!(r["findings"].as_array().unwrap().iter().all(|f| f["reported"].as_array().unwrap().is_empty()));
    let (code, _) = tzscan(&["--all-zones", dir.path().to_str().unwrap()]);
    assert_eq!(code, 1);
    // Asia/Kolkata is the same everywhere but absent from the partial Go copy.
    let (code, r) = tzscan(&["--zone", "Asia/Kolkata", dir.path().to_str().unwrap()]);
    assert_eq!(code, 0, "{r:#}");
    let (code, _) = tzscan(&["--zone", "Asia/Kolkata", "--strict-partial", dir.path().to_str().unwrap()]);
    assert_eq!(code, 1);
}
