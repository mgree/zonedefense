# Test data

Real TZif files from different sources, used by the integration tests. Time zone data
from the tz database is in the public domain.

| Directory | Source | Release |
|---|---|---|
| `debian-2026f/` | Debian `tzdata` package, `/usr/share/zoneinfo` | 2026f (`tzdata.zi` holds only the version line) |
| `pytz-2023c/` | `pytz` wheel, `pytz/zoneinfo` (fat TZif, includes `Europe/Kiev`) | 2023c |

The two disagree about `America/Winnipeg` from November 2026 on (a current difference),
name Kyiv differently (`Europe/Kiev` exists only in pytz here), and differ in
`America/Nuuk`'s DST flag during 2023 (metadata only).

Planned additions, as the parsers arrive: JDK `tzdb.dat`, ICU `zoneinfo64.res`, Go
`zoneinfo.zip`, dateutil's tarball, and slim (`zic -b slim`) and 32-bit-only TZif files.
