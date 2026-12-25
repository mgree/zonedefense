//! Our reading of TZif files against three independent readers: jiff, glibc and
//! CPython's `zoneinfo`.
//!
//! Real files must read the same everywhere; they are compared transition by transition
//! with jiff and with glibc's `zdump`. `zdump` finds transitions by sampling about every
//! 12 hours, so it can miss a state that lasts less; real data has none in our window.
//!
//! Hand-built files probe cases where readers disagree. There glibc and `zoneinfo` are
//! asked directly, through Python, at every instant where any reading changes. For each
//! case the test states which readers we follow and checks that the others still
//! disagree, so a change in any reader shows up here.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tzdata_formats::tzif::{Tzif, Version, is_tzif, parse_raw};
use tzdata_model::civil::{days_from_civil, parse_time};
use tzdata_model::{LocalTimeType, PosixTz, Timestamp, Window, Zone};

/// UTC offset in seconds, DST flag, abbreviation.
type State = (i32, bool, String);

/// The state at the window's start, then every change inside the window.
#[derive(Debug, PartialEq)]
struct Reading {
    initial: State,
    transitions: Vec<(Timestamp, State)>,
}

impl Reading {
    /// Builds a reading from a reader's raw transitions, keeping only real changes.
    fn new(initial: State, raw: impl IntoIterator<Item = (Timestamp, State)>) -> Reading {
        let mut transitions: Vec<(Timestamp, State)> = Vec::new();
        for (t, s) in raw {
            let current = transitions.last().map_or(&initial, |(_, s)| s);
            if *current != s {
                transitions.push((t, s));
            }
        }
        Reading { initial, transitions }
    }

    fn at(&self, t: Timestamp) -> &State {
        match self.transitions.partition_point(|(at, _)| *at <= t) {
            0 => &self.initial,
            i => &self.transitions[i - 1].1,
        }
    }

    /// The first point where `self` and `other` disagree, if any.
    fn difference(&self, other: &Reading) -> Option<String> {
        if self.initial != other.initial {
            return Some(format!("initial state: {:?} vs {:?}", self.initial, other.initial));
        }
        let i = self.transitions.iter().zip(&other.transitions).position(|(a, b)| a != b);
        let i = i.unwrap_or(self.transitions.len().min(other.transitions.len()));
        (self.transitions.len() != other.transitions.len() || i < self.transitions.len()).then(|| {
            format!(
                "{} transitions vs {}; first difference at index {i}: {:?} vs {:?}",
                self.transitions.len(),
                other.transitions.len(),
                self.transitions.get(i),
                other.transitions.get(i)
            )
        })
    }
}

fn ours(bytes: &[u8], window: Window) -> Reading {
    let zone: Zone = parse_raw(bytes).unwrap().expand(window);
    let state = |l: &tzdata_model::LocalTimeType| (l.utoff, l.is_dst, l.abbr.clone());
    Reading::new(state(zone.initial()), zone.transitions().iter().map(|tr| (tr.at, state(&tr.to))))
}

/// jiff's reading; `Err` if jiff refuses the file.
fn jiff(bytes: &[u8], window: Window) -> Result<Reading, String> {
    let tz = jiff::tz::TimeZone::tzif("test", bytes).map_err(|e| format!("jiff refuses the file: {e}"))?;
    let ts = |t: Timestamp| jiff::Timestamp::from_second(t.unix_secs()).unwrap();
    let info = tz.to_offset_info(ts(window.start));
    let initial = (info.offset().seconds(), info.dst().is_dst(), info.abbreviation().to_string());
    let raw = tz
        .following(ts(window.start))
        .map(|tr| {
            // A transition on a day that doesn't exist (day 365 of a common year) comes a
            // nanosecond before the year ends; at whole seconds, the year's end.
            let t = tr.timestamp();
            let t = Timestamp::from_unix_secs(t.as_second() + i64::from(t.subsec_nanosecond() > 0));
            (t, (tr.offset().seconds(), tr.dst().is_dst(), tr.abbreviation().to_string()))
        })
        .take_while(|(t, _)| *t < window.end);
    Ok(Reading::new(initial, raw))
}

/// glibc's reading, from `zdump -i`; `None` if `zdump` isn't installed.
fn zdump(path: &Path, window: Window) -> Option<Reading> {
    // `-t lo,hi` lists transitions in `[lo, hi)` after the state just before `lo`; ours
    // fold a transition at the window's start into the initial state.
    let range = format!("{},{}", window.start.unix_secs() + 1, window.end.unix_secs());
    let out = Command::new("zdump").args(["-i", "-t", &range]).arg(path).output().ok()?;
    assert!(out.status.success(), "zdump {}: {}", path.display(), String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let mut lines = text.lines().filter(|l| !l.is_empty() && !l.starts_with("TZ="));
    let parse = |line: &str| -> (Option<Timestamp>, State) {
        // Date, local time, offset, abbreviation, and `1` for DST. The abbreviation is
        // left empty, or out, when it's the offset as written, such as `+03` or `-00`.
        let f: Vec<&str> = line.split('\t').collect();
        let utoff = zdump_offset(f[2]);
        let is_dst = f.get(4) == Some(&"1");
        let abbr = f.get(3).filter(|a| !a.is_empty()).unwrap_or(&f[2]);
        let state = (utoff, is_dst, abbr.to_string());
        if f[0] == "-" {
            return (None, state);
        }
        let d: Vec<i64> = f[0].split('-').map(|x| x.parse().unwrap()).collect();
        let hms: Vec<i64> = f[1].split(':').map(|x| x.parse().unwrap()).collect();
        let local = days_from_civil(d[0], d[1] as u32, d[2] as u32) * 86_400
            + hms[0] * 3600
            + hms.get(1).unwrap_or(&0) * 60
            + hms.get(2).unwrap_or(&0);
        (Some(Timestamp::from_unix_secs(local - utoff as i64)), state)
    };
    let (none, initial) = parse(lines.next()?);
    assert!(none.is_none(), "zdump's first line should be the initial state");
    Some(Reading::new(initial, lines.map(parse).map(|(t, s)| (t.unwrap(), s))))
}

/// `-05`, `+0530` or `+055328` in seconds.
fn zdump_offset(s: &str) -> i32 {
    let sign = if s.starts_with('-') { -1 } else { 1 };
    let digits = &s[1..];
    let n = |r: std::ops::Range<usize>| digits.get(r).map_or(0, |d| d.parse::<i32>().unwrap());
    sign * (n(0..2) * 3600 + n(2..4) * 60 + n(4..6))
}

/// glibc's and CPython `zoneinfo`'s readings at the given instants, through Python;
/// `None` if `python3` (3.9+) isn't installed.
fn python_readers(path: &Path, instants: &[Timestamp]) -> Option<(Vec<State>, Vec<State>)> {
    const SCRIPT: &str = "
import datetime as dt, os, sys, time, zoneinfo
z = zoneinfo.ZoneInfo.from_file(open(sys.argv[1], 'rb'))
os.environ['TZ'] = sys.argv[1]
time.tzset()
for line in sys.stdin:
    t = int(line)
    g = time.localtime(t)
    d = dt.datetime.fromtimestamp(t, z)
    print(g.tm_gmtoff, g.tm_isdst, g.tm_zone, int(d.utcoffset().total_seconds()), int(bool(d.dst())), d.tzname(), sep='\\t')
";
    let mut child = Command::new("python3")
        .args(["-I", "-c", SCRIPT])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let input: String = instants.iter().map(|t| format!("{}\n", t.unix_secs())).collect();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "python3 {}: {}", path.display(), String::from_utf8_lossy(&out.stderr));
    let (mut glibc, mut zoneinfo) = (Vec::new(), Vec::new());
    for line in String::from_utf8(out.stdout).unwrap().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        glibc.push((f[0].parse().unwrap(), f[1] == "1", f[2].to_string()));
        zoneinfo.push((f[3].parse().unwrap(), f[4] == "1", f[5].to_string()));
    }
    Some((glibc, zoneinfo))
}

/// Every TZif file under `root`, skipping leap-second (`right/`) files: how other
/// readers treat leap seconds is untested.
fn tzif_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in walkdir::WalkDir::new(root).follow_links(true) {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().is_file()
            && !path.components().any(|c| c.as_os_str() == "right")
            && std::fs::read(path).is_ok_and(|b| is_tzif(&b))
        {
            files.push(path.to_path_buf());
        }
    }
    files
}

/// Compares our reading of every file with `reader`'s, on several threads; returns how
/// many were compared.
fn check_files(
    files: &[PathBuf],
    reader: &str,
    read: impl Fn(&Path, &[u8], Window) -> Option<Reading> + Sync,
) -> usize {
    let window = Window::years(1800, 2100);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let results: Vec<(usize, Vec<String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(files.len().div_ceil(threads).max(1))
            .map(|chunk| {
                let read = &read;
                scope.spawn(move || {
                    let (mut compared, mut failures) = (0, Vec::new());
                    for path in chunk {
                        let bytes = std::fs::read(path).unwrap();
                        let Some(theirs) = read(path, &bytes, window) else { continue };
                        compared += 1;
                        if let Some(d) = ours(&bytes, window).difference(&theirs) {
                            failures.push(format!("{}: ours vs {reader}: {d}", path.display()));
                        }
                    }
                    (compared, failures)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let compared = results.iter().map(|(n, _)| n).sum::<usize>();
    let failures: Vec<String> = results.into_iter().flat_map(|(_, f)| f).collect();
    assert!(failures.is_empty(), "{} of {compared} files disagree:\n{}", failures.len(), failures.join("\n"));
    compared
}

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// The system's zoneinfo, if there is one: hundreds more real files.
fn system_files() -> Vec<PathBuf> {
    let root = Path::new("/usr/share/zoneinfo");
    if root.is_dir() { tzif_files(root) } else { Vec::new() }
}

#[test]
fn real_files_match_jiff() {
    assert_eq!(check_files(&tzif_files(&testdata()), "jiff", |_, b, w| Some(jiff(b, w).unwrap())), 19);
    let n = check_files(&system_files(), "jiff", |_, b, w| Some(jiff(b, w).unwrap()));
    eprintln!("compared {n} system files with jiff");
}

#[test]
fn real_files_match_glibc() {
    let n = check_files(&tzif_files(&testdata()), "zdump", |p, _, w| zdump(p, w));
    let m = check_files(&system_files(), "zdump", |p, _, w| zdump(p, w));
    eprintln!("compared {n} test data files and {m} system files with zdump");
}

/// zic's leap-second ("right") files, built from the system's tz source, expand exactly
/// like its POSIX ones: we undo the leap-second corrections. Skipped without zic or the
/// source files.
#[test]
fn right_files_match_posix_files() {
    let zoneinfo = Path::new("/usr/share/zoneinfo");
    let (source, leapseconds) = (zoneinfo.join("tzdata.zi"), zoneinfo.join("leapseconds"));
    let Some(zic) = ["/usr/sbin/zic", "/usr/bin/zic"].into_iter().map(Path::new).find(|p| p.exists()) else {
        return;
    };
    if !source.exists() || !leapseconds.exists() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (posix, leaps) = (dir.path().join("posix"), dir.path().join("leaps"));
    let zic_ok = |args: &[&Path]| Command::new(zic).args(args).status().unwrap().success();
    assert!(zic_ok(&[Path::new("-d"), &posix, &source]));
    assert!(zic_ok(&[Path::new("-L"), &leapseconds, Path::new("-d"), &leaps, &source]));
    let window = Window::years(1800, 2100);
    let files = tzif_files(&leaps);
    let differ: Vec<_> = files
        .iter()
        .filter(|f| {
            let with_leaps = std::fs::read(f).unwrap();
            let without = std::fs::read(posix.join(f.strip_prefix(&leaps).unwrap())).unwrap();
            assert!(!Tzif::parse(&with_leaps).unwrap().leaps().is_empty(), "{}", f.display());
            parse_raw(&with_leaps).unwrap().expand(window) != parse_raw(&without).unwrap().expand(window)
        })
        .collect();
    assert!(differ.is_empty(), "{} of {} files differ: {differ:?}", differ.len(), files.len());
    eprintln!("compared {} leap-second files with their POSIX counterparts", files.len());
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reader {
    Jiff,
    Glibc,
    Zoneinfo,
}

struct Case {
    name: &'static str,
    tzif: Tzif,
    /// The readers our reading must match; it must differ from the others.
    agree: &'static [Reader],
    window: Window,
}

fn t(s: &str) -> Timestamp {
    parse_time(s).unwrap()
}

const EST: (i32, bool, &str) = (-18000, false, "EST");
const EDT: (i32, bool, &str) = (-14400, true, "EDT");

/// A file with types EST (0) and EDT (1), the given transitions and footer.
fn est_edt(version: Version, transitions: &[(Timestamp, u8)], footer: Option<&str>) -> Tzif {
    let ty = |(utoff, is_dst, abbr): (i32, bool, &str)| LocalTimeType { utoff, is_dst, abbr: abbr.into() };
    Tzif::new(
        version,
        transitions.iter().map(|(t, ty)| (t.unix_secs(), *ty)).collect(),
        vec![ty(EST), ty(EDT)],
        vec![],
        footer.map(|f| PosixTz::parse(f).unwrap()),
    )
    .unwrap()
}

/// US Eastern rule transitions in `[from, to)`, as type indexes.
fn us_rule(from: &str, to: Timestamp) -> Vec<(Timestamp, u8)> {
    let rule = PosixTz::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
    rule.transitions(t(from) - 1, to).into_iter().map(|(at, l)| (at, l.is_dst as u8)).collect()
}

fn cases() -> Vec<Case> {
    use Reader::*;
    let rule = Some("EST5EDT,M3.2.0,M11.1.0");
    vec![
        Case {
            name: "slim: transitions until the rule takes over",
            tzif: est_edt(Version::V2, &us_rule("2005-01-01", t("2008-01-01")), rule),
            agree: &[Jiff, Glibc, Zoneinfo],
            window: Window::years(2000, 2040),
        },
        Case {
            name: "fat: transitions through 2037 as well as the rule",
            tzif: est_edt(Version::V2, &us_rule("2005-01-01", t("2038-01-01")), rule),
            agree: &[Jiff, Glibc, Zoneinfo],
            window: Window::years(2000, 2045),
        },
        Case {
            name: "version 1: no rule after 2037",
            tzif: est_edt(Version::V1, &us_rule("2005-01-01", tzdata_model::Y2038), None),
            agree: &[Jiff, Glibc, Zoneinfo],
            window: Window::years(2000, 2045),
        },
        Case {
            name: "zero-based day numbers",
            tzif: est_edt(Version::V2, &[(t("2000-01-01"), 0)], Some("EST5EDT,59,300")),
            // zoneinfo counts `n` from one: day 59 is February 28, not March 1.
            agree: &[Jiff, Glibc],
            window: Window::years(2000, 2030),
        },
        Case {
            name: "day 365 of a common year: the year's end",
            tzif: est_edt(Version::V2, &[(t("2000-06-01"), 0)], Some("EST5EDT,365,0")),
            // jiff reads the rule as we do, but refuses the file: with its default
            // `tz-fat` feature it adds the rule's transitions in whole seconds, and the
            // one a nanosecond before a common year's end lands a second early and fails
            // its own consistency check. zoneinfo is off by one, as above.
            agree: &[Glibc],
            window: Window::years(2000, 2030),
        },
        Case {
            name: "last transition disagrees with the rule",
            tzif: est_edt(Version::V2, &[(t("2020-06-01"), 0)], rule),
            // glibc follows the rule from the transition's own second; zoneinfo from the
            // next second; jiff only from the rule's next transition.
            agree: &[Glibc],
            window: Window::years(2019, 2023),
        },
        Case {
            name: "rule without transitions",
            tzif: est_edt(Version::V2, &[], rule),
            // glibc ignores the rule and uses the first type throughout.
            agree: &[Jiff, Zoneinfo],
            window: Window::years(2019, 2023),
        },
    ]
}

#[test]
fn edge_cases_match_the_readers_we_follow() {
    let dir = tempfile::tempdir().unwrap();
    let mut report = Vec::new();
    for case in cases() {
        let path = dir.path().join(case.name.replace(|c: char| !c.is_ascii_alphanumeric(), "_"));
        let bytes = case.tzif.to_bytes();
        std::fs::write(&path, &bytes).unwrap();
        let ours = ours(&bytes, case.window);
        let mut check = |reader: Reader, difference: Option<String>| {
            let agrees = case.agree.contains(&reader);
            match (agrees, difference) {
                (true, Some(d)) => report.push(format!("{}: we should match {reader:?}: {d}", case.name)),
                (false, None) => report.push(format!("{}: {reader:?} now agrees with us; update the case", case.name)),
                _ => {}
            }
        };

        let jiff = jiff(&bytes, case.window);
        check(Reader::Jiff, jiff.as_ref().map_or_else(|e| Some(e.clone()), |j| ours.difference(j)));

        // Every instant where any reading changes or the file has a transition, the
        // seconds either side, and midway between.
        let mut changes: Vec<Timestamp> = ours.transitions.iter().map(|(t, _)| *t).collect();
        changes.extend(jiff.iter().flat_map(|j| j.transitions.iter().map(|(t, _)| *t)));
        changes.extend(case.tzif.transitions().iter().map(|&(t, _)| Timestamp::from_unix_secs(t)));
        let mut instants = vec![case.window.start];
        instants.extend(changes.iter().flat_map(|&t| [t - 1, t, t + 1]));
        instants.retain(|i| *i >= case.window.start && *i < case.window.end);
        instants.sort();
        instants.dedup();
        let mids: Vec<Timestamp> = instants.windows(2).map(|w| w[0] + (w[1] - w[0]) / 2).collect();
        instants.extend(mids);
        instants.sort();
        instants.dedup();
        let first_difference = |states: &[State]| {
            instants
                .iter()
                .zip(states)
                .find(|(i, s)| ours.at(**i) != *s)
                .map(|(i, s)| format!("at {i}: ours {:?}, theirs {s:?}", ours.at(*i)))
        };
        match python_readers(&path, &instants) {
            Some((glibc, zoneinfo)) => {
                check(Reader::Glibc, first_difference(&glibc));
                check(Reader::Zoneinfo, first_difference(&zoneinfo));
            }
            None => eprintln!("python3 not found; skipping glibc and zoneinfo"),
        }
    }
    assert!(report.is_empty(), "\n{}", report.join("\n"));
}
