//! Parsers for time zone data formats, producing [`tzdata_model`] zones.
//!
//! - [`tzif`]: TZif files (RFC 9636), versions 1 to 4, including leap-second ("right") data.
//! - [`source`]: zoneinfo trees in directories, zip files (Go's `zoneinfo.zip`) and tar
//!   archives (dateutil's `dateutil-zoneinfo.tar.gz`), with release-label detection.
//! - [`compression`]: recognizing a stream's compression, and undoing gzip.
//! - [`path`]: paths as bytes, and the text that shows them.
//! - [`jdk`]: the header of the JDK's `lib/tzdb.dat` (release labels and zone IDs).

pub mod compression;
pub mod jdk;
pub mod path;
pub mod source;
pub mod tzif;
