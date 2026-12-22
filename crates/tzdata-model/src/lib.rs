//! Canonical time zone model shared by the zonedefense tools.
//!
//! Every source format is converted into a [`RawZone`] (explicit transitions plus an
//! optional POSIX TZ rule for times after the last one) and then expanded over a common
//! [`Window`] into a [`Zone`]. Expanded zones are normalized, so two copies that encode
//! the same behavior differently (fat vs. slim TZif, redundant transitions, leap-second
//! "right" files) expand to identical zones and identical content hashes.

pub mod civil;
mod dataset;
mod hash;
pub mod posix;
mod zone;

pub use civil::Timestamp;
pub use dataset::Dataset;
pub use hash::{ContentHash, ShortHash};
pub use posix::PosixTz;
pub use zone::{LocalTimeType, RawZone, Transition, Window, Y2038, Zone};
