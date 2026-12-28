use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tzdata_formats::tzif::{Tzif, Version};
use tzdata_model::Timestamp;

fn testdata(p: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata").join(p)
}

fn tzdiff(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tzdiff")).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}

/// The exit status and the error message.
fn tzdiff_error(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tzdiff")).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stderr).unwrap())
}

fn severity_of(report: &Value, zone: &str) -> String {
    report["result"]["diffs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == zone)
        .unwrap_or_else(|| panic!("{zone} not in diffs"))["severity"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn pytz_2023c_vs_debian_2026f() {
    let (left, right) = (testdata("pytz-2023c"), testdata("debian-2026f"));
    let (code, out) =
        tzdiff(&["--now", "2026-12-21", "--format", "json", left.to_str().unwrap(), right.to_str().unwrap()]);
    assert_eq!(code, 1);
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["right"]["releases"][0]["label"], "2026f");
    assert_eq!(severity_of(&report, "America/Winnipeg"), "current");
    assert_eq!(severity_of(&report, "Europe/Kiev"), "alias");
    assert_eq!(severity_of(&report, "America/Nuuk"), "metadata");
    assert_eq!(report["result"]["identical"], 7);
}

#[test]
fn fail_on_and_zone_filter() {
    let (left, right) = (testdata("pytz-2023c"), testdata("debian-2026f"));
    let (l, r) = (left.to_str().unwrap(), right.to_str().unwrap());
    assert_eq!(tzdiff(&["--now", "2026-12-21", "--fail-on", "never", l, r]).0, 0);
    assert_eq!(tzdiff(&["--now", "2026-12-21", "--zone", "America/New_York", l, r]).0, 0);
    // Before the Winnipeg change, the difference is in the future.
    let (code, out) = tzdiff(&["--now", "2026-01-01", "--zone", "America/Winnipeg", "--fail-on", "current", l, r]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("future      America/Winnipeg"), "{out}");
    // Severities are exact, in a list or repeated; groups name several.
    let fails = |fail_on: &[&str]| {
        let mut args = vec!["--now", "2026-01-01", "--zone", "America/Winnipeg"];
        args.extend(fail_on.iter().flat_map(|f| ["--fail-on", f]));
        tzdiff(&[args, vec![l, r]].concat()).0
    };
    assert_eq!(fails(&["current,limit-2038"]), 0);
    assert_eq!(fails(&["current,future"]), 1);
    assert_eq!(fails(&["current", "future"]), 1);
    assert_eq!(fails(&["actionable"]), 1);
    assert_eq!(fails(&["never"]), 0);
    assert_eq!(fails(&["renamed"]), 2);
}

/// Windows and times before year 0 work, in RFC 9557's form.
#[test]
fn negative_years() {
    let d = testdata("debian-2026f");
    let d = d.to_str().unwrap();
    let (code, out) = tzdiff(&["--from-year", "-100", "--to-year", "100", "--now", "-000001-06-01", d, d]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("window -000100-01-01 to 0100-01-01, now -000001-06-01T00:00:00Z"), "{out}");
    assert_eq!(tzdiff(&["--from-year=-10000", d, d]).0, 2);
    assert_eq!(tzdiff(&["--recent-years", "-1", d, d]).0, 2);
}

#[test]
fn identical_and_errors() {
    let d = testdata("debian-2026f");
    let (code, out) = tzdiff(&[d.to_str().unwrap(), d.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(out.contains("9 zones in both, 9 identical; no differences"), "{out}");
    let d = d.to_str().unwrap();
    for (args, message) in [
        (vec!["/nonexistent", d], "tzdiff: cannot load the left copy: "),
        (vec![d, "/nonexistent"], "tzdiff: cannot load the right copy: "),
        (vec!["--from-year", "2000", "--to-year", "2000", d, d], "--from-year 2000 must be before --to-year 2000"),
        (vec!["--now", "yesterday", d, d], "cannot parse --now \"yesterday\""),
    ] {
        let (code, err) = tzdiff_error(&args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains(message), "{args:?}: {err}");
    }
}

/// An archive's trees that aren't compared are named.
#[test]
fn other_trees_are_named() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zoneinfo.zip");
    let mut w = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    for (name, zone) in [("America/New_York", "America/New_York"), ("UTC", "Etc/UTC"), ("right/UTC", "Etc/UTC")] {
        w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, &std::fs::read(testdata("debian-2026f").join(zone)).unwrap()).unwrap();
    }
    w.finish().unwrap();
    let p = path.to_str().unwrap();
    let (_, out) = tzdiff(&[p, p]);
    assert!(out.contains("warning: left trees not compared: right/\n"), "{out}");
    let (_, out) = tzdiff(&["--format", "json", p, p]);
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["right"]["other_trees"], serde_json::json!(["right"]));
}

/// A tar that breaks off is compared as far as it goes, with a warning.
#[test]
fn broken_tars_warn() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = tar::Builder::new(Vec::new());
    for zone in ["America/New_York", "Etc/UTC"] {
        b.append_path_with_name(testdata("debian-2026f").join(zone), zone).unwrap();
    }
    let whole = b.into_inner().unwrap();
    let (whole_path, broken_path) = (dir.path().join("whole.tar"), dir.path().join("broken.tar"));
    std::fs::write(&whole_path, &whole).unwrap();
    // Within the second entry's header.
    let second =
        512 + std::fs::metadata(testdata("debian-2026f/America/New_York")).unwrap().len().next_multiple_of(512);
    std::fs::write(&broken_path, &whole[..second as usize + 300]).unwrap();
    let (whole_p, broken_p) = (whole_path.to_str().unwrap(), broken_path.to_str().unwrap());
    let (_, out) = tzdiff(&[whole_p, broken_p]);
    assert!(out.contains("warning: right tar archive: cannot read past America/New_York: "), "{out}");
    assert!(out.contains("; only the zones before that were compared\n"), "{out}");
    assert!(out.contains("1 only in left"), "{out}");
    let (_, out) = tzdiff(&["--format", "json", whole_p, broken_p]);
    let report: Value = serde_json::from_str(&out).unwrap();
    assert!(report["left"].get("broken").is_none(), "{report}");
    assert!(report["right"]["broken"].as_str().unwrap().starts_with("cannot read past America/New_York: "));
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A copy whose `+VERSION` and `tzdata.zi` name different releases, as after a partial
/// upgrade, gets a warning.
#[test]
fn release_labels_disagree() {
    let dir = tempfile::tempdir().unwrap();
    let mixed = dir.path().join("zoneinfo");
    copy_dir(&testdata("debian-2026f"), &mixed);
    std::fs::write(mixed.join("+VERSION"), "2024a\n").unwrap();
    let (mixed, clean) = (mixed.to_str().unwrap(), testdata("debian-2026f"));
    let (_, out) = tzdiff(&[mixed, clean.to_str().unwrap()]);
    assert!(out.contains("warning: left release labels disagree: 2024a (+VERSION), 2026f (tzdata.zi)"), "{out}");
    assert!(!out.contains("warning: right"), "{out}");
    let (_, out) = tzdiff(&["--format", "json", mixed, clean.to_str().unwrap()]);
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["left"]["releases"][0]["label"], "2024a");
    assert_eq!(report["left"]["releases_disagree"], true);
    assert_eq!(report["right"]["releases_disagree"], false);
}

/// A 32-bit-only copy of a DST zone diverges from a full one in 2038.
#[test]
fn limit_2038() {
    let dir = tempfile::tempdir().unwrap();
    let full = std::fs::read(testdata("debian-2026f/America/New_York")).unwrap();
    let full_tzif = Tzif::parse(&full).unwrap();
    // Write the fat 32-bit form zic used to emit: explicit transitions through 2037.
    let mut transitions: Vec<(i64, u8)> =
        full_tzif.transitions().iter().copied().filter(|&(t, _)| i32::try_from(t).is_ok()).collect();
    let footer = full_tzif.footer().unwrap();
    let last = full_tzif.transitions().last().unwrap().0;
    for (t, ltt) in footer.transitions(Timestamp::from_unix_secs(last), tzdata_model::Y2038) {
        let idx = full_tzif.types().iter().position(|ty| *ty == ltt).unwrap();
        transitions.push((t.unix_secs(), idx as u8));
    }
    let v1 = Tzif::new(Version::V1, transitions, full_tzif.types().to_vec(), vec![], None).unwrap();
    for (sub, bytes) in [("old", v1.to_bytes()), ("new", full)] {
        std::fs::create_dir_all(dir.path().join(sub).join("America")).unwrap();
        std::fs::write(dir.path().join(sub).join("America/New_York"), bytes).unwrap();
    }
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    let (code, out) = tzdiff(&["--now", "2026-12-21", old.to_str().unwrap(), new.to_str().unwrap()]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("limit-2038  America/New_York"), "{out}");
    assert!(out.contains("2038-03-14T07:00:00Z"), "{out}");
    // The JSON names severities as the text does.
    let (_, out) = tzdiff(&["--now", "2026-12-21", "--format", "json", old.to_str().unwrap(), new.to_str().unwrap()]);
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(severity_of(&report, "America/New_York"), "limit-2038");
}

/// Defaults are compared and shown apart from zones, and don't fail the run.
#[test]
fn defaults_differ() {
    let dir = tempfile::tempdir().unwrap();
    for (sub, zone) in [("old", "America/New_York"), ("new", "America/Nuuk")] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        std::fs::copy(testdata("debian-2026f").join(zone), dir.path().join(sub).join("localtime")).unwrap();
    }
    let (old, new) = (dir.path().join("old"), dir.path().join("new"));
    let (code, out) = tzdiff(&["--now", "2026-12-21", old.to_str().unwrap(), new.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Defaults:\n  current     localtime\n"), "{out}");
}

/// A path that isn't UTF-8 still gets a JSON report.
#[test]
fn non_utf8_path() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let odd = dir.path().join(OsStr::from_bytes(b"zone\xffinfo"));
    std::fs::create_dir(&odd).unwrap();
    std::fs::copy(testdata("debian-2026f/America/New_York"), odd.join("New_York")).unwrap();
    let out =
        Command::new(env!("CARGO_BIN_EXE_tzdiff")).args(["--format", "json"]).arg(&odd).arg(&odd).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["left"]["path"].as_str().unwrap().ends_with("zone\u{fffd}info"), "{report:#}");
}
