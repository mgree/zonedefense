//! Recognizing ICU data that carries time zone rules.
//!
//! ICU keeps zone rules in the `zoneinfo64` resource, either inside a common data file
//! (`icudt74l.dat`) or as a standalone `zoneinfo64.res` used to update tz data without
//! rebuilding ICU. Reading the resource bundle comes later; for now tzscan reports these
//! copies as present, with the ICU version from the file name when it has one.

/// Whether a file name is an ICU common data file: `icudt74l.dat` (major version 74,
/// little-endian) or Chromium's unversioned `icudtl.dat`.
pub fn is_data_file(file_name: &[u8]) -> bool {
    data_file_version(file_name).is_some()
}

/// The digits of a data file's name, empty for an unversioned one; `None` if it isn't
/// one.
fn data_file_version(file_name: &[u8]) -> Option<&[u8]> {
    let rest = file_name.strip_prefix(b"icudt")?.strip_suffix(b".dat")?;
    let (endianness, digits) = rest.split_last()?;
    (b"lbe".contains(endianness) && digits.iter().all(u8::is_ascii_digit)).then_some(digits)
}

/// The ICU major version from a data file name, if it carries one.
pub fn data_file_major_version(file_name: &[u8]) -> Option<u32> {
    std::str::from_utf8(data_file_version(file_name)?).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(data_file_major_version(b"icudt74l.dat"), Some(74));
        assert_eq!(data_file_major_version(b"icudt60b.dat"), Some(60));
        assert!(is_data_file(b"icudtl.dat"));
        assert_eq!(data_file_major_version(b"icudtl.dat"), None);
        assert!(!is_data_file(b"icudt.dat"));
        assert!(!is_data_file(b"tzdb.dat"));
        assert!(!is_data_file(b"icudt7xl.dat"));
    }
}
