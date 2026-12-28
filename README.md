# zonedefense

Find copies of time zone data that disagree.

- `tzscan`: find every copy of tz data on a system, fingerprint each, report where copies disagree, zones in use first.
- `tzdiff`: compare a copy of tz data with a reference and classify the differences.

## Build

```sh
cargo build --release
cargo test
```

## tzdiff

```sh
tzdiff /usr/share/zoneinfo /usr/local/go/lib/time/zoneinfo.zip    # reference, then copy
tzdiff --zone America/Winnipeg --fail-on current /usr/share/zoneinfo vendored/zoneinfo
tzdiff --format sarif /usr/share/zoneinfo vendored/zoneinfo > tz.sarif
```

- Inputs: zoneinfo directories, zip or tar(.gz) archives of TZif files, single TZif files.
- Output: text, or SARIF 2.1.0 (`--format sarif`): the reference and the copy as artifacts, each difference a result at the copy.
- Exit status: 0 if no difference has a severity in `--fail-on` (default `actionable`), 1 if one does, 2 on error.
- The defaults, `localtime` and `posixrules`, are compared and listed apart from zones; they don't count toward `--fail-on`.

## tzscan

```sh
tzscan                              # running system, from /
tzscan /mnt/image-root              # any directory as a root
tzscan --tar rootfs.tar             # a root filesystem tar, or `docker save` output; - for stdin
tzscan --registry debian:trixie     # streamed with `crane export`
tzscan --docker myapp:latest        # from the Docker daemon, with `docker save`
tzscan --podman myapp:latest        # from podman storage, with `podman save`
tzscan --reference ./iana-2026f/    # compare every copy with a known-good build
tzscan --format sarif > tz.sarif    # everything found, as SARIF 2.1.0
```

- Output: text, or SARIF 2.1.0 (`--format sarif`):
  - copies are artifacts, with their release labels, zones and fingerprints
  - findings are results, at level `error` when they fail the run
  - unreadable paths are notifications
- Tars and images are streamed: nothing is unpacked to disk. Image layers are merged by tzscan; concatenated tars are read whole.
- Each file is read only as far as its format needs: a TZif file as far as its headers say, a text file for the lines tzscan uses.
- Directories are walked by several threads, by file descriptor.
- Directory scans skip mounts of tmpfs, network filesystems and the kernel's (`proc`, `sysfs`, ...), and list them; `--include-fs TYPE` walks one anyway.
- Reference: `--reference`, else the root's `/usr/share/zoneinfo`, else the largest copy.
- Zones in use: `/etc/localtime`, `/etc/timezone`, `/etc/sysconfig/clock`, `TZ` (live scans), `postgresql.conf`, `--zone`.
- Reported in detail: zones in use. Other zones are counted; `--all-zones` shows them.
- An in-use zone missing from a full copy is a finding.
- Partial copy (under half the reference's zones):
  - reports the zones it covers (when few) and the zones in use it lacks
  - doesn't fail the run unless `--strict-partial`
- Exit status: as for `tzdiff`, counting reported differences only.

## Comparison

- Every copy is expanded over a common window (default 1970–2100) and hashed by content.
- Fat, slim and leap-second (`right/`) TZif files expand identically.
- Times after the last explicit transition come from the TZif file's POSIX TZ rule string.
- Version 1 (32-bit) files are marked as limited to 2038.
- Release labels come from `+VERSION`, `tzdata.zi`, pytz `OLSON_VERSION`, Python `tzdata` `IANA_VERSION` and Go `update.bash`. A copy whose labels disagree (a partial upgrade) gets a warning.

Difference severities, most severe first:

| Severity | Meaning |
|---|---|
| `current` | different UTC offsets now |
| `future` | different offsets later: a rule change one copy lacks |
| `limit-2038` | future differences from 32-bit data running out |
| `missing` | zone in only one copy |
| `alias` | zone in only one copy under this name; the other has it under a name tz links to it |
| `recent` | past differences ending within `--recent-years` (default 5) |
| `past` | older differences since 1970 |
| `historical` | differences only before 1970 |
| `metadata` | same offsets; abbreviations or DST flags differ |

`--fail-on` takes severities and the groups `actionable` (everything through `alias`, the default), `any` and `never`, comma-separated or repeated: `--fail-on current,future,limit-2038`.

## Layout

```
crates/tzdata-model/     canonical zones, POSIX TZ rules, content hashing
crates/tzdata-formats/   format parsers; directory, zip and tar loading
crates/tzdata-compare/   diff, classification, text rendering
tzscan/                  binary
tzdiff/                  binary
testdata/                real tz copies from several sources
```

## Status

| Copy | Found | Contents compared |
|---|---|---|
| zoneinfo directories (system, PostgreSQL, Python `tzdata`, `pytz`) | yes | yes |
| Go `zoneinfo.zip`, other zips of TZif | yes | yes |
| dateutil tarball | yes | yes |
| JDK `tzdb.dat` | yes | release label only |
| ICU `icudt*.dat`, `zoneinfo64.res` | by name | no |

Limitations and priorities: [ROADMAP.md](ROADMAP.md).

## License

[MPL-2.0](LICENSE). Test data from the tz database is public domain.
