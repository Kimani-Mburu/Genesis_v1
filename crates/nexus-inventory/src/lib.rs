//! Device inventory: turns observations into a list of known devices.
//!
//! Identity is keyed on hardware address for now. Merging devices that change
//! address (randomised MACs, DHCP renewals) is tracked by FR-I1.

use std::collections::{BTreeMap, BTreeSet};

use nexus_core::{Device, DeviceId, MacAddr, UnixSeconds};
use nexus_parsers::ArpPacket;

/// The set of devices seen so far.
#[derive(Debug, Default)]
pub struct Inventory {
    devices: BTreeMap<DeviceId, Device>,
    by_mac: BTreeMap<MacAddr, DeviceId>,
    next_id: u64,
}

impl Inventory {
    /// Creates an empty inventory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of known devices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    /// True when no device is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    /// Looks up a device by its identifier.
    #[must_use]
    pub fn get(&self, id: DeviceId) -> Option<&Device> {
        self.devices.get(&id)
    }

    /// Looks up a device by any hardware address it has used.
    #[must_use]
    pub fn device_for_mac(&self, mac: MacAddr) -> Option<&Device> {
        self.by_mac.get(&mac).and_then(|id| self.devices.get(id))
    }

    /// Iterates over all devices in identifier order.
    pub fn iter(&self) -> impl Iterator<Item = &Device> {
        self.devices.values()
    }

    /// Records the sender of an ARP packet.
    ///
    /// Returns `None` when the sender address cannot belong to a real device
    /// (all-zero, multicast or broadcast). An unspecified sender IP, as in an
    /// ARP probe, updates the device but records no IP address.
    pub fn observe_arp(&mut self, packet: &ArpPacket, now: UnixSeconds) -> Option<DeviceId> {
        let mac = packet.sender_mac;
        if mac.is_zero() || mac.is_multicast() {
            return None;
        }
        let id = if let Some(id) = self.by_mac.get(&mac) {
            *id
        } else {
            let id = DeviceId(self.next_id);
            self.next_id += 1;
            self.by_mac.insert(mac, id);
            self.devices.insert(
                id,
                Device {
                    id,
                    macs: BTreeSet::from([mac]),
                    ips: BTreeSet::new(),
                    first_seen: now,
                    last_seen: now,
                },
            );
            id
        };
        if let Some(device) = self.devices.get_mut(&id) {
            device.last_seen = now;
            if !packet.sender_ip.is_unspecified() {
                device.ips.insert(packet.sender_ip);
            }
        }
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use nexus_parsers::ArpOperation;

    use super::*;

    fn packet(mac: [u8; 6], ip: [u8; 4]) -> ArpPacket {
        ArpPacket {
            operation: ArpOperation::Request,
            sender_mac: MacAddr::new(mac),
            sender_ip: Ipv4Addr::from(ip),
            target_mac: MacAddr::new([0; 6]),
            target_ip: Ipv4Addr::new(192, 168, 1, 1),
        }
    }

    const CAMERA: [u8; 6] = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
    const PRINTER: [u8; 6] = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5f];

    #[test]
    fn first_sighting_creates_a_device() {
        let mut inv = Inventory::new();
        let id = inv
            .observe_arp(&packet(CAMERA, [192, 168, 1, 10]), UnixSeconds(100))
            .unwrap();
        let device = inv.get(id).unwrap();
        assert_eq!(device.first_seen, UnixSeconds(100));
        assert!(device.ips.contains(&Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(inv.len(), 1);
    }

    #[test]
    fn repeat_sightings_update_the_same_device() {
        let mut inv = Inventory::new();
        let first = inv
            .observe_arp(&packet(CAMERA, [192, 168, 1, 10]), UnixSeconds(100))
            .unwrap();
        let second = inv
            .observe_arp(&packet(CAMERA, [192, 168, 1, 11]), UnixSeconds(200))
            .unwrap();
        assert_eq!(first, second);
        let device = inv.get(first).unwrap();
        assert_eq!(
            (device.first_seen, device.last_seen),
            (UnixSeconds(100), UnixSeconds(200))
        );
        assert_eq!(device.ips.len(), 2);
    }

    #[test]
    fn different_hardware_addresses_get_different_ids() {
        let mut inv = Inventory::new();
        let a = inv
            .observe_arp(&packet(CAMERA, [192, 168, 1, 10]), UnixSeconds(1))
            .unwrap();
        let b = inv
            .observe_arp(&packet(PRINTER, [192, 168, 1, 20]), UnixSeconds(1))
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(inv.iter().count(), 2);
        assert!(inv.device_for_mac(MacAddr::new(PRINTER)).is_some());
    }

    #[test]
    fn ignores_impossible_senders() {
        let mut inv = Inventory::new();
        assert!(
            inv.observe_arp(&packet([0; 6], [192, 168, 1, 10]), UnixSeconds(1))
                .is_none()
        );
        assert!(
            inv.observe_arp(&packet([0xff; 6], [192, 168, 1, 10]), UnixSeconds(1))
                .is_none()
        );
        assert!(inv.is_empty());
    }

    #[test]
    fn arp_probe_records_the_device_but_not_the_zero_address() {
        let mut inv = Inventory::new();
        let id = inv
            .observe_arp(&packet(CAMERA, [0, 0, 0, 0]), UnixSeconds(1))
            .unwrap();
        assert!(inv.get(id).unwrap().ips.is_empty());
    }
}
