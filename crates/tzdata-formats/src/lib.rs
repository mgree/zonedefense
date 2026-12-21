//! Parsers for time zone data formats, producing [`tzdata_model`] zones.
//!
//! - [`tzif`]: TZif files (RFC 8536), versions 1 to 4, including leap-second ("right") data.
//! - [`source`]: zoneinfo trees in directories, zip files (Go's `zoneinfo.zip`) and tar
//!   archives (dateutil's `dateutil-zoneinfo.tar.gz`), with release-label detection.
//! - [`jdk`]: the header of the JDK's `lib/tzdb.dat` (release labels and zone IDs).
//! - [`icu`]: recognizing ICU data files.

pub mod icu;
pub mod jdk;
pub mod source;
pub mod tzif;
