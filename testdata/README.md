# Test data

Real time zone data from different sources, used by the tests. Data from the tz
database is in the public domain.

| Directory | Source | Release |
|---|---|---|
| `debian-2026f/` | Debian `tzdata` package, `/usr/share/zoneinfo`: a few zones and the full `tzdata.zi` | 2026f |
| `pytz-2023c/` | `pytz` wheel, `pytz/zoneinfo` (fat TZif, includes `Europe/Kiev`) | 2023c |
| `zic-2026f/` | Built by Debian's zic (glibc 2.43) from `debian-2026f/tzdata.zi`: `posix/` plainly, `right/` with `-L leapseconds` | 2026f |
| `jdk-25/` | OpenJDK 25.0.5's `lib/tzdb.dat`; see its `NOTICE.md` | 2026e |
| `answers/` | What other readers report for the data above; see below | |
| `sarif/` | OASIS's JSON schema for SARIF 2.1.0 (errata 01), which tzscan's reports are checked against: <https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json>, SHA-256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` | |

`debian-2026f` and `pytz-2023c` disagree about `America/Winnipeg` from November 2026 on
(a current difference), name Kyiv differently (`Europe/Kiev` exists only in pytz here),
and differ in `America/Nuuk`'s DST flag during 2023 (metadata only).

## Recorded answers

The tests compare our readings with other readers' without needing those readers
installed, using answers recorded from them:

- `answers/zdump/`: glibc's reading of every TZif file here (except `right/`), from
  `zdump -i` over 1800–2100. Each file is the state at the window's start (`-`), then
  every change: Unix time, UTC offset, DST flag, abbreviation, tab-separated.
- `answers/edge-cases/`: glibc's and CPython `zoneinfo`'s state at chosen instants, for
  each hand-built file in `crates/tzdata-formats/tests/readers.rs`.
- `answers/jdk/`: the release and zone IDs OpenJDK reports for `jdk-25/tzdb.dat`.

The live checks ask the installed readers directly. They are ignored by default and fail
when a reader is missing:

    cargo test -- --ignored

Run them with `UPDATE_ANSWERS=1` to record the answers again.
