use std::collections::BTreeMap;

use crate::hash::ContentHash;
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

    /// A hash over every zone name and zone content hash.
    pub fn fingerprint(&self) -> ContentHash {
        let mut buf = Vec::with_capacity(self.zones.len() * 64);
        buf.extend_from_slice(b"zonedefense-dataset-v1\0");
        for (name, zone) in &self.zones {
            buf.extend_from_slice(name.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&zone.content_hash().0);
        }
        ContentHash::of(&buf)
    }

    /// Zones whose content matches `hash`, sorted with area/location names first.
    pub fn zones_matching(&self, hash: ContentHash) -> Vec<&str> {
        let mut names: Vec<&str> =
            self.zones.iter().filter(|(_, z)| z.content_hash() == hash).map(|(n, _)| n.as_str()).collect();
        names.sort_by_key(|n| (!n.contains('/'), n.starts_with("Etc/"), *n));
        names
    }
}
