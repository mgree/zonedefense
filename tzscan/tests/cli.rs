mod common;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use itertools::Itertools as _;
use serde_json::Value;

use common::{copy_tree, testdata};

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
    tzscan_with_input(args, &[])
}

/// Run tzscan with `input` on standard input.
fn tzscan_with_input(args: &[&str], input: &[u8]) -> (i32, Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tzscan"))
        .args(["--now", "2026-12-21", "--format", "sarif"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let report = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    common::check_sarif(&report);
    (out.status.code().unwrap(), report)
}

/// The one run of a SARIF log.
fn run(r: &Value) -> &Value {
    assert_eq!(r["version"], "2.1.0");
    let runs = r["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    &runs[0]
}

/// The copies found: their properties, from the run's artifacts.
fn copies(r: &Value) -> Vec<&Value> {
    run(r)["artifacts"].as_array().unwrap().iter().map(|a| &a["properties"]).collect()
}

/// Every result: the copy it is about, its rule, and its zone, if it is about one.
fn results(r: &Value) -> Vec<(String, String, String)> {
    let copies = copies(r);
    let mut out: Vec<(String, String, String)> = run(r)["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            let location = &x["locations"][0];
            let index = location["physicalLocation"]["artifactLocation"]["index"].as_u64().unwrap() as usize;
            let zone = location["logicalLocations"][0]["name"].as_str().unwrap_or("");
            let copy = copies[index]["location"].as_str().unwrap();
            (copy.to_string(), x["ruleId"].as_str().unwrap().to_string(), zone.to_string())
        })
        .collect();
    out.sort();
    out
}

/// The result about `zone` in `copy` under `rule`.
fn result<'a>(r: &'a Value, copy: &str, rule: &str, zone: &str) -> &'a Value {
    let copies = copies(r);
    let found = run(r)["results"].as_array().unwrap().iter().find(|x| {
        let location = &x["locations"][0];
        let index = location["physicalLocation"]["artifactLocation"]["index"].as_u64().unwrap() as usize;
        x["ruleId"] == rule
            && copies[index]["location"] == copy
            && location["logicalLocations"][0]["name"].as_str().unwrap_or("") == zone
    });
    found.unwrap_or_else(|| panic!("no {rule} result for {zone:?} in {copy}: {r:#}"))
}

fn check(code: i32, r: &Value) {
    assert_eq!(code, 1, "{r:#}");
    let props = &run(r)["properties"];
    assert_eq!(props["reference"], "/usr/share/zoneinfo");
    assert_eq!(props["reference_version"], "2026f");
    let in_use: Vec<&str> = props["in_use"].as_array().unwrap().iter().map(|u| u["zone"].as_str().unwrap()).collect();
    assert_eq!(in_use, vec!["America/Winnipeg", "Europe/Kiev"]);

    let copies = copies(r);
    let copy = |loc: &str| *copies.iter().find(|c| c["location"] == loc).unwrap_or_else(|| panic!("no {loc}: {r:#}"));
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
    assert_eq!(pytz["releases"][1], serde_json::json!({"label": "2023c", "source": "../__init__.py OLSON_VERSION"}));
    assert_eq!(copy("/usr/share/zoneinfo")["releases_disagree"], false);

    let (pytz, go, jdk, system) = (
        "/opt/app/lib/python3.12/site-packages/pytz/zoneinfo",
        "/usr/local/go/lib/time/zoneinfo.zip",
        "/usr/lib/jvm/jdk-17/lib/tzdb.dat",
        "/usr/share/zoneinfo",
    );
    let expected: Vec<(String, String, String)> = [
        (pytz, "difference-alias", "Europe/Kiev"),
        (pytz, "difference-current", "America/Winnipeg"),
        (pytz, "release-labels-disagree", ""),
        // The Go copy is a byte-for-byte subset: no differences, but it lacks the zones
        // in use.
        (go, "partial-copy-lacks-zone-in-use", "America/Winnipeg"),
        (go, "partial-copy-lacks-zone-in-use", "Europe/Kiev"),
        (jdk, "release-differs-from-reference", ""),
        // postgresql.conf names Europe/Kiev, which the system copy lacks.
        (system, "difference-missing", "Europe/Kiev"),
    ]
    .iter()
    .map(|(c, rule, z)| (c.to_string(), rule.to_string(), z.to_string()))
    .sorted()
    .collect();
    assert_eq!(results(r), expected, "{r:#}");

    let winnipeg = result(r, pytz, "difference-current", "America/Winnipeg");
    assert_eq!(winnipeg["level"], "error");
    assert_eq!(winnipeg["properties"]["difference"]["severity"], "current");
    let partial = result(r, go, "partial-copy-lacks-zone-in-use", "Europe/Kiev");
    assert_eq!(partial["level"], "warning");
    assert_eq!(partial["properties"]["coverage"]["zones"], 3);
    assert_eq!(
        partial["properties"]["coverage"]["names"],
        serde_json::json!(["America/New_York", "Etc/UTC", "Europe/Kyiv"])
    );
    let missing = result(r, system, "difference-missing", "Europe/Kiev");
    assert_eq!(
        missing["properties"]["difference"]["presence"],
        serde_json::json!({"kind": "neither", "alias": {"side": "copy", "name": "Europe/Kyiv"}})
    );
}

#[test]
fn scans_directory() {
    let dir = tempfile::tempdir().unwrap();
    make_rootfs(dir.path());
    let (code, r) = tzscan(&[dir.path().to_str().unwrap()]);
    check(code, &r);
}

/// Paths and zone names are bytes: names that differ only in bytes that aren't UTF-8 are
/// different zones, reported apart, in a copy whose path isn't UTF-8 either.
#[test]
fn keeps_names_apart_by_their_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    copy_tree(&testdata("debian-2026f"), &root.join("usr/share/zoneinfo"));
    let copy = root.join(OsStr::from_bytes(b"opt/bad\xff/zoneinfo"));
    fs::create_dir_all(copy.join("Etc")).unwrap();
    let utc = fs::read(testdata("debian-2026f/Etc/UTC")).unwrap();
    for name in [&b"Etc/UTC"[..], b"Etc/bad\xff", b"Etc/bad\xfe", br"Etc/bad\xff"] {
        fs::write(copy.join(OsStr::from_bytes(name)), &utc).unwrap();
    }
    let (_, r) = tzscan(&[root.to_str().unwrap(), "--all-zones"]);
    let location = r"/opt/bad\xff/zoneinfo";
    let found = copies(&r).into_iter().find(|c| c["location"] == location).unwrap_or_else(|| panic!("{r:#}"));
    assert_eq!(found["zones"], 4);
    let artifact = run(&r)["artifacts"].as_array().unwrap().iter().find(|a| a["properties"]["location"] == location);
    assert_eq!(artifact.unwrap()["location"]["uri"], "opt/bad%FF/zoneinfo");
    let only_in_copy: Vec<String> =
        results(&r).into_iter().filter(|(c, _, _)| c == location).map(|(_, _, zone)| zone).collect();
    assert_eq!(only_in_copy, [r"Etc/bad\\xff", r"Etc/bad\xfe", r"Etc/bad\xff"]);
}

/// Paths from the command line are shown as their bytes, in errors as everywhere.
#[test]
fn shows_argument_paths_by_their_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join(OsStr::from_bytes(b"bad\xff"));
    let shown = format!(r"{}/bad\xff", dir.path().to_str().unwrap());
    // A reference, beside a root that is quick to scan, and a tar.
    let empty = tempfile::tempdir().unwrap();
    for args in [
        [empty.path().as_os_str(), "--reference".as_ref(), missing.as_os_str()],
        ["--tar".as_ref(), missing.as_os_str(), "--format=sarif".as_ref()],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_tzscan")).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(&shown), "{args:?}: {stderr}");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_tzscan")).arg(&missing).output().unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.starts_with(&format!("tzscan: cannot open the scan root {shown}: ")), "{stderr}");
}

/// A copy's artifact is the file it is or is in, whatever its path holds: `!/` included.
#[test]
fn locates_copies_in_archives_by_the_archive() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    copy_tree(&testdata("debian-2026f"), &root.join("usr/share/zoneinfo"));
    let odd = root.join("opt/x!");
    copy_tree(&testdata("debian-2026f/Europe"), &odd.join("zoneinfo/Europe"));
    let mut b = tar::Builder::new(fs::File::create(odd.join("zoneinfo.tar")).unwrap());
    b.append_path_with_name(testdata("debian-2026f/Etc/UTC"), "share/zoneinfo/Etc/UTC").unwrap();
    b.finish().unwrap();
    drop(b);
    let (_, r) = tzscan(&[root.to_str().unwrap()]);
    let artifacts: Vec<(String, String)> = run(&r)["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["properties"]["location"].as_str().unwrap().into(), a["location"]["uri"].as_str().unwrap().into()))
        .collect();
    assert_eq!(
        artifacts,
        [
            ("/opt/x!/zoneinfo".into(), "opt/x!/zoneinfo".into()),
            ("/opt/x!/zoneinfo.tar!/share/zoneinfo".into(), "opt/x!/zoneinfo.tar".into()),
            ("/usr/share/zoneinfo".into(), "usr/share/zoneinfo".into()),
        ]
    );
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
    let (code, r) = tzscan(&["--tar", tar_path.to_str().unwrap()]);
    check(code, &r);
}

/// A tar of the directory `root`, symlinks kept.
fn tar_of(root: &Path) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    b.follow_symlinks(false);
    b.append_dir_all(".", root).unwrap();
    b.into_inner().unwrap()
}

#[test]
fn scans_gzipped_tar_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    make_rootfs(dir.path());
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar_of(dir.path())).unwrap();
    let (code, r) = tzscan_with_input(&["--tar", "-"], &gz.finish().unwrap());
    check(code, &r);
    assert_eq!(run(&r)["invocations"][0]["properties"]["scanned"], "tar from standard input");
    assert_eq!(
        run(&r)["originalUriBaseIds"]["SCANROOT"],
        serde_json::json!({"description": {"text": "tar from standard input"}})
    );
}

/// A docker save archive of two layers: the root filesystem plus a stray old copy, then a
/// layer that deletes the stray copy. Only the merged filesystem gives `check`'s findings.
#[test]
fn scans_image_archive() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lower");
    make_rootfs(&root);
    let stray = root.join("srv/old/zoneinfo/Europe");
    fs::create_dir_all(&stray).unwrap();
    fs::copy(testdata("pytz-2023c/Europe/Kiev"), stray.join("Kiev")).unwrap();
    let lower = tar_of(&root);

    let mut upper = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(0);
    upper.append_data(&mut h, "srv/.wh.old", &[][..]).unwrap();
    let upper = upper.into_inner().unwrap();

    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let manifest = format!(r#"[{{"Config":"c.json","Layers":["blobs/sha256/{a}","blobs/sha256/{b}"]}}]"#);
    let mut image = tar::Builder::new(Vec::new());
    for (path, data) in [
        (format!("blobs/sha256/{a}"), &lower[..]),
        (format!("blobs/sha256/{b}"), &upper[..]),
        ("manifest.json".to_string(), manifest.as_bytes()),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        image.append_data(&mut h, path, data).unwrap();
    }
    let image_path = dir.path().join("image.tar");
    fs::write(&image_path, image.into_inner().unwrap()).unwrap();
    let (code, r) = tzscan(&["--tar", image_path.to_str().unwrap()]);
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
    assert!(results(&r).iter().all(|(_, rule, _)| !rule.starts_with("difference-")), "{r:#}");
    let (code, _) = tzscan(&["--all-zones", dir.path().to_str().unwrap()]);
    assert_eq!(code, 1);
    // Asia/Kolkata is the same everywhere but absent from the partial Go copy.
    let (code, r) = tzscan(&["--zone", "Asia/Kolkata", dir.path().to_str().unwrap()]);
    assert_eq!(code, 0, "{r:#}");
    let (code, _) = tzscan(&["--zone", "Asia/Kolkata", "--strict-partial", dir.path().to_str().unwrap()]);
    assert_eq!(code, 1);
}

/// A --reference tar that breaks off is compared as far as it goes, with a note.
#[test]
fn notes_a_broken_reference() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    make_rootfs(&root);
    let mut b = tar::Builder::new(Vec::new());
    b.append_path_with_name(testdata("debian-2026f/Etc/UTC"), "Etc/UTC").unwrap();
    b.append_path_with_name(testdata("debian-2026f/America/New_York"), "America/New_York").unwrap();
    let whole = b.into_inner().unwrap();
    let reference = dir.path().join("reference.tar");
    fs::write(&reference, &whole[..1024 + 300]).unwrap();
    let reference = reference.to_str().unwrap();
    let (_, r) = tzscan(&["--reference", reference, root.to_str().unwrap()]);
    let notes: Vec<&str> = run(&r)["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["descriptor"]["id"] == "note")
        .map(|n| n["message"]["text"].as_str().unwrap())
        .collect();
    let want = format!("the reference {reference} is a tar archive that breaks off (cannot read past Etc/UTC: ");
    assert!(notes.iter().any(|n| n.starts_with(&want)), "{notes:?}");
}

/// Run tzscan --docker REF with a fake `docker` on PATH, a shell script; the exit code
/// and what tzscan says on standard error.
fn tzscan_with_fake_docker(script: &str) -> (i32, String) {
    use std::os::unix::fs::PermissionsExt;
    let bin = tempfile::tempdir().unwrap();
    let docker = bin.path().join("docker");
    fs::write(&docker, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tzscan"))
        .args(["--docker", "img:1"])
        .env("PATH", bin.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stderr).unwrap())
}

/// A tool that fails explains the failure; a stream tzscan can't read is explained by
/// tzscan, not by the broken pipe the tool then dies of.
#[test]
fn reports_why_a_tool_failed() {
    let (code, err) = tzscan_with_fake_docker("echo 'no such image' >&2; exit 1");
    assert_eq!((code, err.as_str()), (2, "no such image\ntzscan: docker save img:1 failed: exit status: 1\n"));
    // zstd, then more for as long as anyone reads.
    let (code, err) = tzscan_with_fake_docker(r"printf '\050\265\057\375'; while :; do printf 'xxxxxxxx'; done");
    assert_eq!(code, 2);
    assert!(err.contains("zstd-compressed"), "{err}");
    // Output read to its end, then a failing exit status. (Shell builtins only: PATH
    // holds nothing but the fake.)
    let (code, err) = tzscan_with_fake_docker(r"i=0; while [ $i -lt 1024 ]; do printf '\0'; i=$((i+1)); done; exit 3");
    assert_eq!((code, err.as_str()), (2, "tzscan: docker save img:1 failed: exit status: 3\n"));
}

/// A stream with no entries, like the output of a failed `docker save` piped in, is an
/// error, not a clean scan.
#[test]
fn rejects_an_empty_stream() {
    let out = Command::new(env!("CARGO_BIN_EXE_tzscan")).args(["--tar", "-"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(String::from_utf8(out.stderr).unwrap(), "tzscan: the stream holds no tar entries\n");
}

/// A walk needs a thread at least.
#[test]
fn refuses_no_threads() {
    let out = Command::new(env!("CARGO_BIN_EXE_tzscan")).args(["--jobs", "0", "/"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("invalid value '0' for '--jobs <N>'"), "{stderr}");
}

/// The schema check rejects what isn't SARIF, so the reports it passes are.
#[test]
fn schema_check_rejects_invalid_sarif() {
    let dir = tempfile::tempdir().unwrap();
    make_rootfs(dir.path());
    let (_, report) = tzscan(&[dir.path().to_str().unwrap()]);
    for (pointer, bad) in [
        ("/version", serde_json::json!("2.0.0")),
        ("/runs/0/results/0/level", serde_json::json!("fatal")),
        ("/runs/0/artifacts/0/location/uri", serde_json::json!(7)),
    ] {
        let mut broken = report.clone();
        *broken.pointer_mut(pointer).unwrap() = bad;
        let checked = std::panic::catch_unwind(|| common::check_sarif(&broken));
        assert!(checked.is_err(), "{pointer} accepted");
    }
}

/// A reader that stops early ends the report quietly, with the status of a process
/// SIGPIPE stops.
#[test]
fn stops_quietly_when_the_reader_does() {
    let dir = tempfile::tempdir().unwrap();
    make_rootfs(dir.path());
    for format in ["text", "sarif"] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_tzscan"))
            .args(["--format", format])
            .arg(dir.path())
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(common::broken_pipe_status()), "{format}");
        assert!(out.stderr.is_empty(), "{format}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// With few file descriptors, the walk puts off what it can't open and tries again, so a
/// deep tree read by many threads comes out whole.
#[test]
fn walks_whole_with_few_file_descriptors() {
    let dir = tempfile::tempdir().unwrap();
    let mut level = dir.path().to_path_buf();
    for _ in 0..200 {
        for sibling in ["a", "b", "c"] {
            fs::create_dir(level.join(sibling)).unwrap();
            fs::write(level.join(sibling).join("file"), "not a zone").unwrap();
        }
        level = level.join("a");
    }
    // The shell's own limit, soft and hard, which tzscan can't raise.
    let out = Command::new("/bin/sh")
        .args(["-c", "ulimit -n 8 && exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_tzscan"))
        .args(["--jobs", "32", "--format", "sarif"])
        .arg(dir.path())
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
    common::check_sarif(&report);
    let invocation = &run(&report)["invocations"][0];
    assert_eq!(invocation["toolExecutionNotifications"], serde_json::json!([]), "{invocation:#}");
    assert_eq!(invocation["properties"]["files_seen"], 600);
}

/// Zones not in use are counted through the least severe difference shown, as the zones
/// in use are detailed.
#[test]
fn counts_other_zones_through_the_level_shown() {
    let other_zones = |extra: &[&str]| -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_tzscan"))
            .args(["--reference", testdata("debian-2026f").to_str().unwrap()])
            .arg(testdata("pytz-2023c"))
            .args(extra)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines().find(|l| l.starts_with("  other zones:")).unwrap_or_else(|| panic!("{text}")).to_string()
    };
    assert_eq!(other_zones(&[]), "  other zones: 1 current, 1 alias (use --all-zones)");
    assert_eq!(other_zones(&["--all"]), "  other zones: 1 current, 1 alias, 1 metadata (use --all-zones)");
}

/// Run tzscan for text output: the exit code and the report.
fn tzscan_text(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tzscan")).args(["--now", "2026-12-21"]).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}

/// The text report of `make_rootfs`, whole: each part of it, as people read it.
#[test]
fn shows_text_report() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    make_rootfs(dir.path());
    let (code, text) = tzscan_text(&[root]);
    assert_eq!(code, 1);
    let want = r"tzscan: ROOT (27 files, 0 unreadable)
window 1970-01-01 to 2100-01-01, now 2026-12-21T00:00:00Z
reference: /usr/share/zoneinfo (tzdata 2026f)

Zones in use:
  America/Winnipeg  (/etc/localtime -> /usr/share/zoneinfo/America/Winnipeg)
  Europe/Kiev [not in reference]  (/etc/postgresql/16/main/postgresql.conf timezone)

Copies found: 4 (3 distinct readable contents)
  /opt/app/lib/python3.12/site-packages/pytz/zoneinfo  zoneinfo 2024a      10 zones  833ede6ec89c  differs; release labels disagree: 2024a (+VERSION), 2023c (../__init__.py OLSON_VERSION)
  /usr/lib/jvm/jdk-17/lib/tzdb.dat                     jdk      2024a       0 zones  -             rules not read yet; release differs from reference
  /usr/local/go/lib/time/zoneinfo.zip                  zip      2026f       3 zones  65526ff3fef5  partial; see findings
  /usr/share/zoneinfo                                  zoneinfo 2026f       9 zones  e7686ef05ba6  reference

Findings:

/opt/app/lib/python3.12/site-packages/pytz/zoneinfo vs reference: 1 current, 1 alias, 1 metadata
  zones in use:
  current     America/Winnipeg
      2026-11-01T07:00:00Z to 2027-03-14T08:00:00Z: UTC-05:00 EST vs UTC-06:00 CST
      2027-11-07T07:00:00Z to 2028-03-12T08:00:00Z: UTC-05:00 EST vs UTC-06:00 CST
      2028-11-05T07:00:00Z to 2029-03-11T08:00:00Z: UTC-05:00 EST vs UTC-06:00 CST
      ... 71 more intervals (and 73 metadata; use --all)
  alias       only in this copy; reference has them under other names (1):
      Europe/Kiev

/usr/local/go/lib/time/zoneinfo.zip vs reference: no differences
  partial copy: 3 of the reference's 9 zones (America/New_York, Etc/UTC, Europe/Kyiv)
  lacks zones in use: America/Winnipeg, Europe/Kiev (not failing; see --strict-partial)
  zones in use: no differences

/usr/share/zoneinfo (the reference): 1 missing
  zones in use:
  missing     Europe/Kiev: in neither this copy nor reference (this copy has it as Europe/Kyiv)
";
    assert_eq!(text.replacen(root, "ROOT", 1), want);
}

/// A zone in use shows its first few sources, and says how many more there are.
#[test]
fn shows_a_few_sources_of_each_zone() {
    let dir = tempfile::tempdir().unwrap();
    make_rootfs(dir.path());
    for version in [13, 14, 15] {
        let conf = dir.path().join(format!("etc/postgresql/{version}/main"));
        fs::create_dir_all(&conf).unwrap();
        fs::write(conf.join("postgresql.conf"), "timezone = 'Europe/Kiev'\nlog_timezone = 'Europe/Kiev'\n").unwrap();
    }
    let (_, text) = tzscan_text(&[dir.path().to_str().unwrap()]);
    let kiev = text.lines().find(|l| l.starts_with("  Europe/Kiev")).unwrap_or_else(|| panic!("{text}"));
    assert_eq!(
        kiev,
        "  Europe/Kiev [not in reference]  (/etc/postgresql/13/main/postgresql.conf timezone, log_timezone; \
         /etc/postgresql/14/main/postgresql.conf timezone, log_timezone; \
         /etc/postgresql/15/main/postgresql.conf timezone, log_timezone; and 1 more (see --format sarif))"
    );
}

/// `--exclude` takes a path within the root, absolute or not, and leaves out what is
/// there, from a walk and from a stream alike.
#[test]
fn excludes_paths_within_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    make_rootfs(&root);
    let tar = dir.path().join("rootfs.tar");
    fs::write(&tar, tar_of(&root)).unwrap();
    let pytz = "/opt/app/lib/python3.12/site-packages/pytz/zoneinfo";
    for exclude in ["opt/app", "/opt/app"] {
        for source in [&[root.to_str().unwrap()][..], &["--tar", tar.to_str().unwrap()]] {
            let (_, r) = tzscan(&[source, &["--exclude", exclude]].concat());
            let locations: Vec<&str> = copies(&r).iter().map(|c| c["location"].as_str().unwrap()).collect();
            assert_eq!(
                locations,
                ["/usr/lib/jvm/jdk-17/lib/tzdb.dat", "/usr/local/go/lib/time/zoneinfo.zip", "/usr/share/zoneinfo"],
                "{source:?} --exclude {exclude}"
            );
            assert!(results(&r).iter().all(|(copy, _, _)| copy != pytz), "{r:#}");
        }
    }
}
