use std::collections::BTreeMap;

use crate::hash::{Canonical, ContentHash, Encoder};
use crate::zone::{Window, Zone};

/// One copy of time zone data: named zones expanded over a common window.
#[derive(Clone, Debug)]
pub struct Dataset {
    pub window: Window,
    pub zones: BTreeMap<String, Zone>,
    /// Upstream release label, such as `2024a`, if the source records one.
    pub version: Option<String>,
    /// Where `version` came from, such as `+VERSION` or `tzdata.zi`.
    pub version_source: Option<String>,
    /// Entries that could not be read, with the reason.
    pub problems: Vec<(String, String)>,
}

impl Dataset {
    pub fn new(window: Window) -> Dataset {
        Dataset { window, zones: BTreeMap::new(), version: None, version_source: None, problems: Vec::new() }
    }

    /// A hash over the window and every zone's name and content hash.
    pub fn fingerprint(&self) -> ContentHash {
        ContentHash::of(self)
    }

    /// Zones whose content matches `hash`, sorted with area/location names first.
    pub fn zones_matching(&self, hash: ContentHash) -> Vec<&str> {
        let mut names: Vec<&str> =
            self.zones.iter().filter(|(_, z)| z.content_hash() == hash).map(|(n, _)| n.as_str()).collect();
        names.sort_by_key(|n| (!n.contains('/'), n.starts_with("Etc/"), *n));
        names
    }
}

impl Canonical for Dataset {
    fn encode(&self, e: &mut Encoder) {
        // The version label and load problems describe the source, not the zones' behavior.
        self.window.encode(e);
        e.u64(self.zones.len() as u64);
        for (name, zone) in &self.zones {
            e.str(name);
            e.hash(&zone.content_hash());
        }
    }
}
