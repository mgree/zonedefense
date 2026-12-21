//! Recognizing ICU data that carries time zone rules.
//!
//! ICU keeps zone rules in the `zoneinfo64` resource, either inside a common data file
//! (`icudt74l.dat`) or as a standalone `zoneinfo64.res` used to update tz data without
//! rebuilding ICU. Reading the resource bundle comes later; for now tzscan reports these
//! copies as present, with the ICU version from the file name when it has one.

/// Whether a file name is an ICU common data file: `icudt74l.dat` (major version 74,
/// little-endian) or Chromium's unversioned `icudtl.dat`.
pub fn is_data_file(file_name: &str) -> bool {
    file_name
        .strip_prefix("icudt")
        .and_then(|r| r.strip_suffix(".dat"))
        .is_some_and(|r| r.ends_with(['l', 'b', 'e']) && r[..r.len() - 1].chars().all(|c| c.is_ascii_digit()))
}

/// The ICU major version from a data file name, if it carries one.
pub fn data_file_major_version(file_name: &str) -> Option<u32> {
    if !is_data_file(file_name) {
        return None;
    }
    file_name["icudt".len()..file_name.len() - "l.dat".len()].parse().ok()
}

/// Whether bytes contain a `zoneinfo64` resource name (ICU data files list their
/// contents in a table of contents of ASCII names).
pub fn mentions_zoneinfo64(bytes: &[u8]) -> bool {
    bytes.windows(10).any(|w| w == b"zoneinfo64")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(data_file_major_version("icudt74l.dat"), Some(74));
        assert_eq!(data_file_major_version("icudt60b.dat"), Some(60));
        assert!(is_data_file("icudtl.dat"));
        assert_eq!(data_file_major_version("icudtl.dat"), None);
        assert!(!is_data_file("icudt.dat"));
        assert!(!is_data_file("tzdb.dat"));
    }
}
