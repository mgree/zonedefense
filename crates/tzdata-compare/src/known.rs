//! Zone renames and additions, from the tz database's `backward` file and NEWS.
//!
//! A copy that has only the old name of a renamed zone (or only the new one) is reported
//! as a rename rather than as a missing zone.

/// (old name, current name).
pub const RENAMES: &[(&str, &str)] = &[
    ("America/Buenos_Aires", "America/Argentina/Buenos_Aires"),
    ("America/Godthab", "America/Nuuk"),
    ("America/Indianapolis", "America/Indiana/Indianapolis"),
    ("America/Louisville", "America/Kentucky/Louisville"),
    ("Asia/Ashkhabad", "Asia/Ashgabat"),
    ("Asia/Calcutta", "Asia/Kolkata"),
    ("Asia/Chungking", "Asia/Chongqing"),
    ("Asia/Dacca", "Asia/Dhaka"),
    ("Asia/Katmandu", "Asia/Kathmandu"),
    ("Asia/Macao", "Asia/Macau"),
    ("Asia/Rangoon", "Asia/Yangon"),
    ("Asia/Saigon", "Asia/Ho_Chi_Minh"),
    ("Asia/Tel_Aviv", "Asia/Jerusalem"),
    ("Asia/Thimbu", "Asia/Thimphu"),
    ("Asia/Ujung_Pandang", "Asia/Makassar"),
    ("Asia/Ulan_Bator", "Asia/Ulaanbaatar"),
    ("Atlantic/Faeroe", "Atlantic/Faroe"),
    ("Europe/Kiev", "Europe/Kyiv"),
    ("Europe/Uzhgorod", "Europe/Kyiv"),
    ("Europe/Zaporozhye", "Europe/Kyiv"),
    ("Pacific/Enderbury", "Pacific/Kanton"),
    ("Pacific/Ponape", "Pacific/Pohnpei"),
    ("Pacific/Truk", "Pacific/Chuuk"),
];

/// Zones added as splits of existing zones: (name, release, split from).
pub const ADDED: &[(&str, &str, &str)] = &[("America/Ciudad_Juarez", "2022g", "America/Ojinaga")];

/// Names this zone is known by: itself, any older names, and its current name.
pub fn aliases(name: &str) -> Vec<&'static str> {
    RENAMES
        .iter()
        .filter_map(|&(old, new)| {
            if old == name {
                Some(new)
            } else if new == name {
                Some(old)
            } else {
                None
            }
        })
        .collect()
}

pub fn added(name: &str) -> Option<(&'static str, &'static str)> {
    ADDED.iter().find(|(n, _, _)| *n == name).map(|&(_, release, from)| (release, from))
}
