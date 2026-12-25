//! The `tzdb.dat` header reader against the JDK itself: the release and zone IDs we read
//! must be the ones the JDK reports. The JDK's answer for `testdata/jdk-25/tzdb.dat` is
//! recorded in `testdata/answers/jdk/`; the live check asks the installed JDKs, and with
//! `UPDATE_ANSWERS=1` records the answer again.

use std::path::{Path, PathBuf};
use std::process::Command;

use tzdata_formats::jdk::read_header;

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// The release, then every zone ID, sorted, one per line.
fn header_answer(tzdb_dat: &Path) -> String {
    let header = read_header(&std::fs::read(tzdb_dat).unwrap()).unwrap();
    let mut ids = header.region_ids.clone();
    ids.sort();
    [header.releases, ids].concat().iter().map(|l| format!("{l}\n")).collect()
}

#[test]
fn header_matches_recorded_jdk() {
    let answer = testdata().join("answers/jdk/jdk-25.txt");
    let recorded = std::fs::read_to_string(&answer).unwrap();
    assert_eq!(header_answer(&testdata().join("jdk-25/tzdb.dat")), recorded);
}

/// Prints the tzdb release, then every zone ID, sorted, one per line.
const PROGRAM: &str = r#"
import java.time.ZoneId;
import java.time.zone.ZoneRulesProvider;
public class Tz {
    public static void main(String[] args) {
        System.out.println(ZoneRulesProvider.getVersions("UTC").lastKey());
        ZoneId.getAvailableZoneIds().stream().sorted().forEach(System.out::println);
    }
}
"#;

#[test]
#[ignore = "live: needs a JDK under /usr/lib/jvm"]
fn live_headers_match_the_jdk() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("Tz.java");
    std::fs::write(&program, PROGRAM).unwrap();
    let committed = std::fs::read(testdata().join("jdk-25/tzdb.dat")).unwrap();
    let updating = std::env::var_os("UPDATE_ANSWERS").is_some();
    let (mut checked, mut recorded) = (0, false);
    for jvm in std::fs::read_dir("/usr/lib/jvm").expect("no JDKs under /usr/lib/jvm") {
        let home = jvm.unwrap().path();
        let (java, tzdb) = (home.join("bin/java"), home.join("lib/tzdb.dat"));
        // Skip aliases (symlinks) so each JDK is checked once.
        if home.is_symlink() || !java.exists() || !tzdb.exists() {
            continue;
        }
        let out = Command::new(&java).arg(&program).output().unwrap();
        assert!(out.status.success(), "{}: {}", java.display(), String::from_utf8_lossy(&out.stderr));
        let theirs = String::from_utf8(out.stdout).unwrap();
        assert_eq!(header_answer(&tzdb), theirs, "{}", tzdb.display());
        if updating && std::fs::read(&tzdb).unwrap() == committed {
            let answer = testdata().join("answers/jdk/jdk-25.txt");
            std::fs::create_dir_all(answer.parent().unwrap()).unwrap();
            std::fs::write(answer, &theirs).unwrap();
            recorded = true;
        }
        checked += 1;
    }
    assert!(checked > 0, "no JDKs under /usr/lib/jvm");
    // The answer describes the committed file, so only a JDK with that file can give it.
    // Fail rather than print: cargo hides a passing test's output.
    assert!(
        !updating || recorded,
        "checked {checked} JDKs, but none has testdata/jdk-25/tzdb.dat, so its recorded answer was left as is"
    );
    eprintln!("checked {checked} JDKs' tzdb.dat headers");
}
