//! What the tz database says about zone names: which names are links to the same zone,
//! and which zones were added when.
//!
//! A copy that lacks a zone under one name but has it under another is reported as an
//! alias rather than as a missing zone.

use crate::links::LINKS;

/// Zones added since 2012a, from tz's NEWS (earlier releases don't list them): (name,
/// release, the zone it split from, where NEWS names one).
const ADDED: &[(&str, &str, Option<&str>)] = &[
    ("America/Ciudad_Juarez", "2022g", Some("America/Ojinaga")),
    ("America/Coyhaique", "2025b", Some("America/Santiago")),
    ("America/Creston", "2012a", None),
    ("America/Fort_Nelson", "2015g", None),
    ("America/Punta_Arenas", "2017a", Some("America/Santiago")),
    ("Asia/Atyrau", "2016j", None),
    ("Asia/Barnaul", "2016b", None),
    ("Asia/Chita", "2014f", Some("Asia/Yakutsk")),
    ("Asia/Famagusta", "2016i", None),
    ("Asia/Khandyga", "2013a", None),
    ("Asia/Qostanay", "2018h", None),
    ("Asia/Srednekolymsk", "2014f", Some("Asia/Magadan")),
    ("Asia/Tomsk", "2016d", Some("Asia/Novosibirsk")),
    ("Asia/Ust-Nera", "2013a", None),
    ("Europe/Astrakhan", "2016b", None),
    ("Europe/Busingen", "2013a", None),
    ("Europe/Kirov", "2016d", Some("Europe/Volgograd")),
    ("Europe/Saratov", "2016j", Some("Europe/Volgograd")),
    ("Europe/Ulyanovsk", "2016b", None),
];

/// Every other name for `name`'s zone, in some tz release or build: names linked to it,
/// to what it links to, and so on. Names no release made a link come first, so the
/// current name of a renamed zone precedes its other old names; ties go alphabetically.
pub fn aliases(name: &str) -> Vec<&'static str> {
    let mut group: Vec<&'static str> = Vec::new();
    let mut frontier = vec![name];
    while let Some(n) = frontier.pop() {
        for &(target, link) in LINKS {
            let other = if target == n {
                link
            } else if link == n {
                target
            } else {
                continue;
            };
            if other != name && !group.contains(&other) {
                group.push(other);
                frontier.push(other);
            }
        }
    }
    let is_link = |n: &str| LINKS.iter().any(|&(_, link)| link == n);
    group.sort_by_key(|n| (is_link(n), *n));
    group
}

/// For a zone added since 2012a: the release that added it, and the zone it split from
/// where tz's NEWS names one.
pub fn added(name: &str) -> Option<(&'static str, Option<&'static str>)> {
    ADDED.iter().find(|(n, _, _)| *n == name).map(|&(_, release, from)| (release, from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_follow_links_transitively() {
        assert_eq!(aliases("Europe/Kiev")[0], "Europe/Kyiv");
        assert!(aliases("Europe/Uzhgorod").contains(&"Europe/Kiev"));
        assert_eq!(aliases("US/Eastern")[0], "America/New_York");
        assert!(aliases("America/New_York").contains(&"EST5EDT"));
        assert!(!aliases("Europe/Kyiv").contains(&"Europe/Kyiv"));
        assert!(aliases("Mars/Olympus_Mons").is_empty());
    }

    #[test]
    fn tables_are_sorted_and_consistent() {
        assert!(LINKS.windows(2).all(|w| w[0] < w[1]));
        assert!(LINKS.iter().all(|(t, l)| t != l));
        assert!(ADDED.windows(2).all(|w| w[0].0 < w[1].0));
    }

    /// Every link in `tzdata_zi` (`L target name` lines) joins names that [`aliases`]
    /// already groups: the table needs regenerating with gen-links.sh otherwise.
    fn check_links_cover(tzdata_zi: &str) {
        let missing: Vec<&str> = tzdata_zi
            .lines()
            .filter_map(|l| l.strip_prefix("L "))
            .filter(|l| {
                let (target, link) = l.split_once(' ').expect("an L line names a target and a link");
                !aliases(link).contains(&target)
            })
            .collect();
        assert!(missing.is_empty(), "links missing from links.rs (run gen-links.sh): {missing:?}");
    }

    #[test]
    fn links_cover_test_data() {
        let zi = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/debian-2026f/tzdata.zi");
        check_links_cover(&std::fs::read_to_string(zi).unwrap());
    }

    /// Fails when the installed tz data has a link this table lacks: time to regenerate.
    #[test]
    #[ignore = "reads the installed /usr/share/zoneinfo/tzdata.zi"]
    fn live_links_cover_installed_data() {
        let zi = std::fs::read_to_string("/usr/share/zoneinfo/tzdata.zi")
            .expect("no /usr/share/zoneinfo/tzdata.zi; install tzdata");
        check_links_cover(&zi);
    }
}
