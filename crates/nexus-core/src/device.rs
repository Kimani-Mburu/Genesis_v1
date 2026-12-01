use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv4Addr;

use crate::MacAddr;

/// Stable identifier of a device in the inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub u64);

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "dev-{}", self.0)
    }
}

/// Seconds since the Unix epoch, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnixSeconds(pub u64);

/// A device the collector has seen on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Stable identifier.
    pub id: DeviceId,
    /// Every hardware address seen for this device.
    pub macs: BTreeSet<MacAddr>,
    /// Every IPv4 address seen for this device.
    pub ips: BTreeSet<Ipv4Addr>,
    /// When the device was first seen.
    pub first_seen: UnixSeconds,
    /// When the device was last seen.
    pub last_seen: UnixSeconds,
}
