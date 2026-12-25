use std::collections::BTreeMap;

use crate::hash::{Canonical, ContentHash, Encoder};
use crate::zone::{RawZone, Window, Zone};

/// One instance of the tz database, as found in one place (a zoneinfo directory, Go's
/// `zoneinfo.zip`, a Python package): every zone it holds, by name, expanded over one
/// window, and its defaults.
#[derive(Clone, Debug)]
pub struct TzdbInstance {
    window: Window,
    zones: BTreeMap<String, Zone>,
    defaults: BTreeMap<String, Zone>,
}

impl TzdbInstance {
    pub fn new(window: Window) -> TzdbInstance {
        TzdbInstance { window, zones: BTreeMap::new(), defaults: BTreeMap::new() }
    }

    /// The window every zone is expanded over.
    pub fn window(&self) -> Window {
        self.window
    }

    /// Zones by name.
    pub fn zones(&self) -> &BTreeMap<String, Zone> {
        &self.zones
    }

    /// Expands `raw` over this instance's window and adds it as `name`, replacing any
    /// zone already of that name.
    pub fn insert(&mut self, name: impl Into<String>, raw: &RawZone) {
        self.zones.insert(name.into(), raw.expand(self.window));
    }

    /// Files that hold zone data but are not zones, by name: `localtime` (the default
    /// zone) and `posixrules` (the rules for a TZ string that gives none).
    pub fn defaults(&self) -> &BTreeMap<String, Zone> {
        &self.defaults
    }

    /// Like [`insert`](Self::insert), for a default.
    pub fn insert_default(&mut self, name: impl Into<String>, raw: &RawZone) {
        self.defaults.insert(name.into(), raw.expand(self.window));
    }

    /// A hash over the window and every zone's and default's name and content hash.
    pub fn fingerprint(&self) -> ContentHash {
        ContentHash::of(self)
    }

    /// Names of the zones whose content hash is `hash`, most conventional first: names of
    /// the form `Area/Location`, then `Etc/` names, then names without an area (`EST5EDT`,
    /// `UTC`), each group in alphabetical order. So `Etc/UTC`, the canonical name, comes
    /// before its alias `UTC`; but `America/New_York` comes before `US/Eastern` only
    /// alphabetically, as both are `Area/Location`.
    pub fn zones_matching(&self, hash: ContentHash) -> Vec<&str> {
        let mut names: Vec<&str> =
            self.zones.iter().filter(|(_, z)| z.content_hash() == hash).map(|(n, _)| n.as_str()).collect();
        names.sort_by_key(|n| (!n.contains('/'), n.starts_with("Etc/"), *n));
        names
    }
}

impl Canonical for TzdbInstance {
    fn encode(&self, e: &mut Encoder) {
        self.window.encode(e);
        for map in [&self.zones, &self.defaults] {
            e.u64(map.len() as u64);
            for (name, zone) in map {
                e.str(name);
                e.hash(&zone.content_hash());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalTimeType;
    use crate::civil::parse_time;

    fn fixed(utoff: i32, abbr: &str) -> RawZone {
        let ltt = LocalTimeType { utoff, is_dst: false, abbr: abbr.into() };
        RawZone { initial: ltt, transitions: vec![], footer: None, limited_2038: false }
    }

    #[test]
    fn insert_expands_over_the_instance_window() {
        let w = Window::years(2000, 2010);
        let mut tzdb = TzdbInstance::new(w);
        let mut raw = fixed(0, "AAA");
        let bbb = LocalTimeType { utoff: 3600, is_dst: false, abbr: "BBB".into() };
        raw.transitions = vec![(parse_time("1990-01-01").unwrap(), bbb.clone())];
        tzdb.insert("X", &raw);
        let z = &tzdb.zones()["X"];
        assert_eq!((z.window(), z.initial(), z.transitions().len()), (w, &bbb, 0));
    }

    #[test]
    fn fingerprint_covers_names_and_contents() {
        let w = Window::years(2000, 2010);
        let tzdb = |zones: &[(&str, RawZone)]| {
            let mut t = TzdbInstance::new(w);
            zones.iter().for_each(|(n, r)| t.insert(*n, r));
            t.fingerprint()
        };
        let base = tzdb(&[("A", fixed(0, "AAA")), ("B", fixed(3600, "BBB"))]);
        assert_eq!(base, tzdb(&[("B", fixed(3600, "BBB")), ("A", fixed(0, "AAA"))]), "insertion order");
        assert_ne!(base, tzdb(&[("A", fixed(0, "AAA")), ("C", fixed(3600, "BBB"))]), "a name");
        assert_ne!(base, tzdb(&[("A", fixed(0, "AAA")), ("B", fixed(7200, "BBB"))]), "a zone's content");
        assert_ne!(base, tzdb(&[("A", fixed(0, "AAA"))]), "a zone dropped");
        let with_default = |name: &str| {
            let mut t = TzdbInstance::new(w);
            t.insert("A", &fixed(0, "AAA"));
            t.insert_default(name, &fixed(0, "AAA"));
            t.fingerprint()
        };
        assert_ne!(with_default("localtime"), tzdb(&[("A", fixed(0, "AAA"))]), "a default");
        assert_ne!(
            with_default("localtime"),
            tzdb(&[("A", fixed(0, "AAA")), ("localtime", fixed(0, "AAA"))]),
            "zone or default"
        );
        assert_ne!(base, TzdbInstance::new(Window::years(2000, 2011)).fingerprint(), "the window");
    }

    #[test]
    fn zones_matching_prefers_area_location_names() {
        let mut tzdb = TzdbInstance::new(Window::years(2000, 2010));
        for name in ["EST5EDT", "Etc/Example", "US/Eastern", "America/New_York", "Zulu", "Etc/Another"] {
            tzdb.insert(name, &fixed(-18000, "EST"));
        }
        tzdb.insert("Europe/London", &fixed(0, "GMT"));
        tzdb.insert_default("localtime", &fixed(-18000, "EST"));
        let hash = tzdb.zones()["EST5EDT"].content_hash();
        let expected = ["America/New_York", "US/Eastern", "Etc/Another", "Etc/Example", "EST5EDT", "Zulu"];
        assert_eq!(tzdb.zones_matching(hash), expected);
    }
}
