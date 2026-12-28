# Roadmap

In priority order. Tick items off in the commit that does them.

## 1. Confidence in the code as it is

- [ ] Review in dependency order: `tzdata-model`, `tzdata-formats`, `tzdata-compare`, `tzdiff`, `tzscan`, test data and CI.
- [x] Check expansion against jiff, glibc (`zdump`) and Python's `zoneinfo`, on real files and on hand-built edge cases (`tzdata-formats/tests/readers.rs`).
- [ ] Run the same checks on every copy tzscan finds, not just test data and the system's zoneinfo.
- [ ] Real fixtures for:
  - [ ] slim TZif (`zic -b slim`)
  - [ ] 32-bit-only (version 1) TZif
  - [ ] leap-second (`right/`) TZif
  - [ ] Go `zoneinfo.zip`
  - [ ] dateutil `dateutil-zoneinfo.tar.gz`
  - [ ] JDK `tzdb.dat`
  - [ ] ICU `zoneinfo64.res`
- [x] Edge-case tests: rule string inconsistent with the last explicit transition; several transitions at one instant; zones with no transitions; transitions exactly at the window's ends.
- [x] Build the alias table in `tzdata-compare/src/links.rs` from every tz release's links (`gen-links.sh`), and check it against tzdata.zi.
- [ ] Run the live image tests (`cargo test -p tzscan --test live -- --ignored`) with `crane`, `docker` and `podman`, and pin what each image is found to hold.
- [ ] Fetch a registry image's layers in parallel (`crane blob` per layer) if `crane export` proves slow.
- [ ] Revisit the heuristics:
  - [ ] partial copy = under half the reference's zones
  - [ ] reference = `/usr/share/zoneinfo`, else the largest copy
  - [ ] copies grouped by area directory names (`America`, `Europe`, ...)

## 2. Fuzzing and a much larger corpus

- [ ] `cargo fuzz` targets: TZif parser, POSIX TZ rule parser, `tzdb.dat` header, zip and tar loading.
- [ ] Property tests:
  - [ ] TZif write then parse is the identity
  - [ ] fat and slim files expand identically
  - [ ] expanded zones are sorted, normalized and inside the window
- [ ] Corpus, fetched by a script and kept outside the repo:
  - [ ] every IANA release since 2005, built fat and slim
  - [ ] distribution `tzdata` packages
  - [ ] PyPI releases of `tzdata`, `pytz` and `python-dateutil`
  - [ ] Go releases
  - [ ] JDK builds
  - [ ] common container images
- [ ] Run the corpus against the `zdump` check from priority 1.

## 3. Useful, actionable output

- [ ] Say what to do for each finding: which copy, what probably uses it, what to upgrade.
- [ ] Document tzscan's and tzdiff's SARIF: their rules, and the properties of artifacts and results.
- [ ] Identify each copy durably: its location plus a SHA-256 of its raw bytes (for a directory, of a manifest of sorted relative paths and file SHA-256s). Content hashes only group equivalent copies within a run.
- [x] Report in SARIF, the standard for analysis results (tzscan).
- [x] Report tzdiff's comparisons in SARIF too, the left input as the reference.
- [ ] CycloneDX output: copies as `data` components, for software bills of materials.
- [x] Check tzscan's SARIF against the OASIS schema in the tests.
- [ ] Order release labels (`2024a` < `2026f`) so a JDK or ICU label can be called older or newer, not just different.
- [x] Recognize backward-compatibility names (`US/Eastern`) as aliases and name the current zone.
- [ ] Text report:
  - [ ] cap the width of the path column
  - [ ] group copies with identical contents
  - [ ] clarify partial-copy wording ("zones in use: no differences" right after "lacks zones in use")
  - [x] list unreadable files, not only count them
- [x] Let tzscan's `--fail-on` take a list of severities, as tzdiff's does: the default order doesn't suit everyone (historical analysis cares more about `recent` than `future`).
- [ ] Decide whether a copy whose contents can't be read (such as a stale JDK) should ever fail the run.
- [ ] Report TZif files that readers disagree about: a footer inconsistent with the last transition, a rule with no transitions, zero-based (`n`) or day-365 rule dates. See the cases in `tzdata-formats/tests/readers.rs`.
- [ ] Decide whether differing defaults (`localtime`, `posixrules`) should count toward `--fail-on`, and report them in tzscan too.
- [ ] When `/etc/localtime` is a regular file and its content matches several zones, report all of them.

## 4. More kinds of data

- [ ] A `tzdata-detect` crate between the formats and the tools, replacing tzscan's chain of checks:
  - [ ] Formats stay parsers: bytes in, model out. Detectors decide what a file or byte range is.
  - [ ] A finding records how much is known: readable contents, a release label only, or presence only, with the evidence.
  - [ ] Containers (zip, tar, jar, zips inside binaries) yield files that go back through the detectors.
  - [ ] One pass over each file for every detector's signatures (aho-corasick).
  - [ ] tzdiff uses it too, in place of `load_path`'s guessing.
- [ ] Lossy formats: compare at each format's precision, so whole-minute offsets (moment-timezone, tz-repack) don't flag every LMT.
- [ ] Rules:
  - [ ] JDK `tzdb.dat`
  - [ ] ICU `zoneinfo64` in `icudt*.dat` and `.res` files, plus the ICU tz release label
- [ ] IANA sources (`tzdata.zi`, source tarballs), for a built-in `iana:latest` reference.
- [ ] Copies not found today:
  - [ ] Go `time/tzdata` compiled into binaries
  - [ ] ICU compiled into Node and Electron
  - [ ] PHP timezonedb
  - [ ] moment-timezone
  - [ ] tz-repack JSON (moment-style packed zones, with the release in `version`)
  - [ ] Joda-Time
  - [ ] jiff-tzdb `concatenated-zoneinfo.dat`, split by its `tzname.rs` (names, byte ranges, release); also compiled into binaries. Now reported as skipped.
  - [ ] chrono-tz
  - [ ] MySQL time zone tables
- [ ] Archives: `.jar`, and archives inside archives.
- [ ] Release labels: dateutil tarball metadata.
- [ ] Zones in use:
  - [ ] `/proc/<pid>/environ`
  - [ ] the image's configured environment
  - [ ] systemd and cron settings
  - [ ] JVM `-Duser.timezone`
  - [ ] MySQL `default-time-zone`
- [x] Layered image tarballs (`docker save`, `podman save`).
- [ ] OCI image layouts.
- [ ] zstd-compressed layers and streams, with `ruzstd` (pure Rust); now named in an error.

## 5. Faster scans

- [x] Parallel directory walk.
- [ ] Skip more files by name and size before opening them.
- [x] Stream archives instead of reading them whole. (A zip inside a stream is still held whole while read: its directory is at its end.)
- [ ] Progress output.
- [x] Extract only candidate files from images.

## 6. Robustness

- [ ] macOS and Windows: tz data locations, paths skipped on a live scan, symlinks.
- [x] No size limits: each file is read only as far as its format says.
- [x] Clear reporting of permission errors and partial reads.
- [ ] A hard link in a tar stream to a file read for another purpose by its first name (a `tzdb.dat` hard-linked from elsewhere, say) is reported unreadable. Read a tar file again for the files such links name; a pipe can't be.
