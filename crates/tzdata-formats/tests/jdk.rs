//! The `tzdb.dat` header reader checked against the JDKs installed here: the release and
//! zone IDs we read must be the ones the JDK itself reports. Skipped without JDKs.

use std::process::Command;

use tzdata_formats::jdk::read_header;

/// Prints the tzdb release, then every zone ID, sorted.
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
fn headers_match_the_jdk() {
    let Ok(jvms) = std::fs::read_dir("/usr/lib/jvm") else { return };
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("Tz.java");
    std::fs::write(&program, PROGRAM).unwrap();
    let mut checked = 0;
    for jvm in jvms {
        let home = jvm.unwrap().path();
        let (java, tzdb) = (home.join("bin/java"), home.join("lib/tzdb.dat"));
        // Skip aliases (symlinks) so each JDK is checked once.
        if home.is_symlink() || !java.exists() || !tzdb.exists() {
            continue;
        }
        let out = Command::new(&java).arg(&program).output().unwrap();
        assert!(out.status.success(), "{}: {}", java.display(), String::from_utf8_lossy(&out.stderr));
        let out = String::from_utf8(out.stdout).unwrap();
        let mut lines = out.lines();
        let release = lines.next().unwrap();
        let ids: Vec<&str> = lines.collect();

        let header = read_header(&std::fs::read(&tzdb).unwrap()).unwrap();
        assert_eq!(header.releases, [release], "{}", tzdb.display());
        let mut ours: Vec<&str> = header.region_ids.iter().map(String::as_str).collect();
        ours.sort();
        assert_eq!(ours, ids, "{}", tzdb.display());
        checked += 1;
    }
    eprintln!("checked {checked} JDKs' tzdb.dat headers");
}
