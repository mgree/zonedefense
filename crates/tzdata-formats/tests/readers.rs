//! Our reading of TZif files against three independent readers: jiff, glibc and
//! CPython's `zoneinfo`.
//!
//! Real files must read the same everywhere; they are compared transition by transition
//! with jiff and with glibc's `zdump`. `zdump` finds transitions by sampling about every
//! 12 hours, so it can miss a state that lasts less; real data has none in our window.
//!
//! Hand-built files probe cases where readers disagree. There glibc and `zoneinfo` are
//! asked, through Python, at every instant where any reading changes. For each case the
//! test states which readers we follow and checks that the others still disagree, so a
//! change in any reader shows up here.
//!
//! jiff is a library, so it is always asked directly. glibc's and `zoneinfo`'s answers
//! are recorded in `testdata/answers/`, so the tests need neither installed. The live
//! checks, ignored by default, ask the installed readers and fail if one is missing;
//! with `UPDATE_ANSWERS=1` they record the answers again. See `testdata/README.md`.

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

/// glibc's reading, from `zdump -i`.
fn zdump(path: &Path, window: Window) -> Reading {
    // `-t lo,hi` lists transitions in `[lo, hi)` after the state just before `lo`; ours
    // fold a transition at the window's start into the initial state.
    let range = format!("{},{}", window.start.unix_secs() + 1, window.end.unix_secs());
    let out = Command::new("zdump").args(["-i", "-t", &range]).arg(path).output().expect("zdump is not installed");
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
    let (none, initial) = parse(lines.next().expect("zdump printed nothing"));
    assert!(none.is_none(), "zdump's first line should be the initial state");
    Reading::new(initial, lines.map(parse).map(|(t, s)| (t.unwrap(), s)))
}

/// `-05`, `+0530` or `+055328` in seconds.
fn zdump_offset(s: &str) -> i32 {
    let sign = if s.starts_with('-') { -1 } else { 1 };
    let digits = &s[1..];
    let n = |r: std::ops::Range<usize>| digits.get(r).map_or(0, |d| d.parse::<i32>().unwrap());
    sign * (n(0..2) * 3600 + n(2..4) * 60 + n(4..6))
}

/// glibc's and CPython `zoneinfo`'s states at the given instants, through Python 3.9+.
fn python_readers(path: &Path, instants: &[Timestamp]) -> (Vec<State>, Vec<State>) {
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
        .expect("python3 is not installed");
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
    (glibc, zoneinfo)
}

/// Every TZif file under `root`, skipping leap-second (`right/`) files, which only we
/// and glibc read as leap-second data; see [`right_files_match_posix_files`].
fn tzif_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in walkdir::WalkDir::new(root).follow_links(true).sort_by_file_name() {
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

/// The window real files are compared over.
fn real_files() -> Window {
    Window::years(1800, 2100)
}

/// Compares our reading of every file with `reader`'s, on several threads; returns how
/// many were compared.
fn check_files(files: &[PathBuf], reader: &str, read: impl Fn(&Path, &[u8]) -> Reading + Sync) -> usize {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let failures: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(files.len().div_ceil(threads).max(1))
            .map(|chunk| {
                let read = &read;
                scope.spawn(move || {
                    let mut failures = Vec::new();
                    for path in chunk {
                        let bytes = std::fs::read(path).unwrap();
                        if let Some(d) = ours(&bytes, real_files()).difference(&read(path, &bytes)) {
                            failures.push(format!("{}: ours vs {reader}: {d}", path.display()));
                        }
                    }
                    failures
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    assert!(failures.is_empty(), "{} of {} files disagree:\n{}", failures.len(), files.len(), failures.join("\n"));
    files.len()
}

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// Whether the live checks should record their answers instead of comparing.
fn updating() -> bool {
    std::env::var_os("UPDATE_ANSWERS").is_some()
}

/// One line of a recorded answer: an instant (`-` for a reading's initial state) and a
/// state, tab-separated.
fn answer_line(t: Option<Timestamp>, (utoff, is_dst, abbr): &State) -> String {
    let t = t.map_or("-".to_string(), |t| t.unix_secs().to_string());
    format!("{t}\t{utoff}\t{}\t{abbr}\n", *is_dst as u8)
}

fn parse_answer(text: &str) -> Vec<(Option<Timestamp>, State)> {
    text.lines()
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let t = (f[0] != "-").then(|| Timestamp::from_unix_secs(f[0].parse().unwrap()));
            (t, (f[1].parse().unwrap(), f[2] == "1", f[3].to_string()))
        })
        .collect()
}

fn read_answer(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}; record it with UPDATE_ANSWERS=1 cargo test -- --ignored", path.display()))
}

fn write_answer(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// Where glibc's recorded reading of a test data file is kept.
fn zdump_answer(file: &Path) -> PathBuf {
    let rel = file.strip_prefix(testdata()).unwrap();
    testdata().join("answers/zdump").join(rel).with_extension("txt")
}

fn reading_to_answer(r: &Reading) -> String {
    let mut text = answer_line(None, &r.initial);
    r.transitions.iter().for_each(|(t, s)| text += &answer_line(Some(*t), s));
    text
}

fn reading_from_answer(text: &str) -> Reading {
    let mut lines = parse_answer(text).into_iter();
    let (none, initial) = lines.next().expect("an empty answer");
    assert!(none.is_none(), "an answer starts with the initial state");
    Reading { initial, transitions: lines.map(|(t, s)| (t.unwrap(), s)).collect() }
}

#[test]
fn test_data_matches_jiff() {
    assert_eq!(check_files(&tzif_files(&testdata()), "jiff", |_, b| jiff(b, real_files()).unwrap()), 24);
}

#[test]
fn test_data_matches_recorded_glibc() {
    let n = check_files(&tzif_files(&testdata()), "glibc (recorded)", |p, _| {
        reading_from_answer(&read_answer(&zdump_answer(p)))
    });
    assert_eq!(n, 24);
}

/// zic's leap-second ("right") files expand exactly like its POSIX ones: we undo the
/// leap-second corrections. jiff ignores leap seconds, so only glibc reads them as we do.
fn check_right_files(posix: &Path, right: &Path) -> usize {
    let files = tzif_files(posix);
    let differ: Vec<_> = files
        .iter()
        .filter(|f| {
            let without = std::fs::read(f).unwrap();
            let with_leaps = std::fs::read(right.join(f.strip_prefix(posix).unwrap())).unwrap();
            assert!(!Tzif::parse(&with_leaps).unwrap().leaps().is_empty(), "{}", f.display());
            parse_raw(&with_leaps).unwrap().expand(real_files()) != parse_raw(&without).unwrap().expand(real_files())
        })
        .collect();
    assert!(differ.is_empty(), "{} of {} files differ: {differ:?}", differ.len(), files.len());
    files.len()
}

#[test]
fn right_files_match_posix_files() {
    let zic = testdata().join("zic-2026f");
    assert_eq!(check_right_files(&zic.join("posix"), &zic.join("right")), 5);
}

/// The system's zoneinfo: hundreds more real files.
fn system_files() -> Vec<PathBuf> {
    let files = tzif_files(Path::new("/usr/share/zoneinfo"));
    assert!(!files.is_empty(), "no TZif files in /usr/share/zoneinfo");
    files
}

#[test]
#[ignore = "live: needs /usr/share/zoneinfo"]
fn live_system_files_match_jiff() {
    let n = check_files(&system_files(), "jiff", |_, b| jiff(b, real_files()).unwrap());
    eprintln!("compared {n} system files with jiff");
}

/// Test data and system files against the installed glibc; with `UPDATE_ANSWERS`, also
/// records glibc's answers for the test data. (A recorded answer that passes
/// [`test_data_matches_recorded_glibc`] equals the live one whenever this passes.)
#[test]
#[ignore = "live: needs zdump and /usr/share/zoneinfo"]
fn live_files_match_glibc() {
    if updating() {
        for file in tzif_files(&testdata()) {
            write_answer(&zdump_answer(&file), &reading_to_answer(&zdump(&file, real_files())));
        }
    }
    let n = check_files(&tzif_files(&testdata()), "zdump", |p, _| zdump(p, real_files()));
    let m = check_files(&system_files(), "zdump", |p, _| zdump(p, real_files()));
    eprintln!("compared {n} test data files and {m} system files with zdump");
}

/// Every leap-second file the installed zic builds from the system's tz source.
#[test]
#[ignore = "live: needs zic, /usr/share/zoneinfo/tzdata.zi and leapseconds"]
fn live_zic_right_files_match_posix_files() {
    let zoneinfo = Path::new("/usr/share/zoneinfo");
    let (source, leapseconds) = (zoneinfo.join("tzdata.zi"), zoneinfo.join("leapseconds"));
    let zic = ["/usr/sbin/zic", "/usr/bin/zic"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.exists())
        .expect("zic is not installed");
    let dir = tempfile::tempdir().unwrap();
    let (posix, right) = (dir.path().join("posix"), dir.path().join("right"));
    let zic_ok = |args: &[&Path]| Command::new(zic).args(args).status().unwrap().success();
    assert!(zic_ok(&[Path::new("-d"), &posix, &source]));
    assert!(zic_ok(&[Path::new("-L"), &leapseconds, Path::new("-d"), &right, &source]));
    let n = check_right_files(&posix, &right);
    eprintln!("compared {n} leap-second files with their POSIX counterparts");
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

/// A file name for a case.
fn slug(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    s.split('-').filter(|w| !w.is_empty()).collect::<Vec<_>>().join("-")
}

/// Where a case's recorded answer from `reader` is kept.
fn case_answer(case: &Case, reader: &str) -> PathBuf {
    testdata().join("answers/edge-cases").join(format!("{}.{reader}.txt", slug(case.name)))
}

/// The instants to ask glibc and `zoneinfo` about: the window's start, every instant
/// where our or jiff's reading changes or the file has a transition, the seconds either
/// side, and midway between.
fn instants(case: &Case, ours: &Reading, jiff: &Result<Reading, String>) -> Vec<Timestamp> {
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
    instants
}

/// States at instants.
type Samples = Vec<(Timestamp, State)>;

/// Checks every case against jiff and against the glibc and `zoneinfo` states `ask`
/// gives for the case's file, written to the given path, at the given instants.
fn check_edge_cases(mut ask: impl FnMut(&Case, &Path, &[Timestamp]) -> (Samples, Samples)) {
    let dir = tempfile::tempdir().unwrap();
    let mut report = Vec::new();
    for case in cases() {
        let path = dir.path().join(slug(case.name));
        let bytes = case.tzif.to_bytes();
        std::fs::write(&path, &bytes).unwrap();
        let ours = ours(&bytes, case.window);
        let jiff = jiff(&bytes, case.window);
        let (glibc, zoneinfo) = ask(&case, &path, &instants(&case, &ours, &jiff));
        let first_difference = |samples: &Samples| {
            samples
                .iter()
                .find(|(t, s)| ours.at(*t) != s)
                .map(|(t, s)| format!("at {t}: ours {:?}, theirs {s:?}", ours.at(*t)))
        };
        for (reader, difference) in [
            (Reader::Jiff, jiff.as_ref().map_or_else(|e| Some(e.clone()), |j| ours.difference(j))),
            (Reader::Glibc, first_difference(&glibc)),
            (Reader::Zoneinfo, first_difference(&zoneinfo)),
        ] {
            match (case.agree.contains(&reader), difference) {
                (true, Some(d)) => report.push(format!("{}: we should match {reader:?}: {d}", case.name)),
                (false, None) => report.push(format!("{}: {reader:?} now agrees with us; update the case", case.name)),
                _ => {}
            }
        }
    }
    assert!(report.is_empty(), "\n{}", report.join("\n"));
}

#[test]
fn edge_cases_match_the_readers_we_follow() {
    check_edge_cases(|case, _, _| {
        let recorded = |reader| {
            let answer = parse_answer(&read_answer(&case_answer(case, reader)));
            answer.into_iter().map(|(t, s)| (t.expect("an instant"), s)).collect()
        };
        (recorded("glibc"), recorded("zoneinfo"))
    });
}

/// The edge cases against the installed glibc and `zoneinfo`, through Python; with
/// `UPDATE_ANSWERS`, records their answers.
#[test]
#[ignore = "live: needs python3"]
fn live_edge_cases_match_python() {
    check_edge_cases(|case, path, instants| {
        let (glibc, zoneinfo) = python_readers(path, instants);
        let samples = |states: Vec<State>| -> Samples { instants.iter().copied().zip(states).collect() };
        let (glibc, zoneinfo) = (samples(glibc), samples(zoneinfo));
        if updating() {
            for (reader, samples) in [("glibc", &glibc), ("zoneinfo", &zoneinfo)] {
                let text: String = samples.iter().map(|(t, s)| answer_line(Some(*t), s)).collect();
                write_answer(&case_answer(case, reader), &text);
            }
        }
        (glibc, zoneinfo)
    });
}
