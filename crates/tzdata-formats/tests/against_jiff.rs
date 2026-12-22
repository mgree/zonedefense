//! Real TZif files, read and expanded by us and by jiff, must agree: the state at the
//! window's start and every change after it.

use std::path::{Path, PathBuf};

use tzdata_formats::tzif::{is_tzif, parse_raw};
use tzdata_model::{LocalTimeType, Timestamp, Window};

type State = (i32, bool, String);

fn jiff_ts(t: Timestamp) -> jiff::Timestamp {
    jiff::Timestamp::from_second(t.unix_secs()).unwrap()
}

/// `None` if the file isn't TZif; otherwise the first disagreement, if any.
fn check(path: &Path, window: Window) -> Option<Result<(), String>> {
    let bytes = std::fs::read(path).ok()?;
    if !is_tzif(&bytes) {
        return None;
    }
    let ours = parse_raw(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display())).expand(window);
    let theirs = jiff::tz::TimeZone::tzif(&path.display().to_string(), &bytes)
        .unwrap_or_else(|e| panic!("{}: jiff: {e}", path.display()));

    let state = |t: Timestamp| {
        let info = theirs.to_offset_info(jiff_ts(t));
        (info.offset().seconds(), info.dst().is_dst(), info.abbreviation().to_string())
    };
    let ltt = |l: &LocalTimeType| (l.utoff, l.is_dst, l.abbr.clone());
    if ltt(&ours.initial) != state(window.start) {
        return Some(Err(format!("initial state: ours {}, jiff {:?}", ours.initial, state(window.start))));
    }
    let mut expected: Vec<(Timestamp, State)> = Vec::new();
    let mut current = state(window.start);
    for tr in theirs.following(jiff_ts(window.start)) {
        let t = Timestamp::from_unix_secs(tr.timestamp().as_second());
        if t >= window.end {
            break;
        }
        let next = (tr.offset().seconds(), tr.dst().is_dst(), tr.abbreviation().to_string());
        if next != current {
            expected.push((t, next.clone()));
            current = next;
        }
    }
    let got: Vec<(Timestamp, State)> = ours.transitions.iter().map(|tr| (tr.at, ltt(&tr.to))).collect();
    if got == expected {
        return Some(Ok(()));
    }
    let first = got.iter().zip(&expected).position(|(a, b)| a != b).unwrap_or(got.len().min(expected.len()));
    Some(Err(format!(
        "{} transitions vs jiff's {}; first difference at index {first}: ours {:?}, jiff {:?}",
        got.len(),
        expected.len(),
        got.get(first),
        expected.get(first)
    )))
}

/// Checks every TZif file under `root`, skipping leap-second (`right/`) files: what jiff
/// does with leap seconds is untested. Returns how many files were checked.
fn check_tree(root: &Path) -> usize {
    let window = Window::years(1800, 2100);
    let mut checked = 0;
    let mut failures = Vec::new();
    for entry in walkdir::WalkDir::new(root).follow_links(true) {
        let entry = entry.unwrap();
        let path = entry.path();
        if !entry.file_type().is_file() || path.components().any(|c| c.as_os_str() == "right") {
            continue;
        }
        match check(path, window) {
            None => {}
            Some(Ok(())) => checked += 1,
            Some(Err(e)) => failures.push(format!("{}: {e}", path.display())),
        }
    }
    let total = checked + failures.len();
    assert!(failures.is_empty(), "{} of {total} files disagree:\n{}", failures.len(), failures.join("\n"));
    checked
}

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

#[test]
fn testdata_matches_jiff() {
    assert_eq!(check_tree(&testdata()), 19);
}

#[test]
fn system_zoneinfo_matches_jiff() {
    let root = Path::new("/usr/share/zoneinfo");
    if root.is_dir() {
        let checked = check_tree(root);
        eprintln!("checked {checked} files under {}", root.display());
    }
}
