use std::net::Ipv4Addr;

use nexus_core::MacAddr;

const ETHERNET_HEADER_LEN: usize = 14;
const ARP_LEN: usize = 28;
const ETHERTYPE_ARP: u16 = 0x0806;
const HARDWARE_ETHERNET: u16 = 1;
const PROTOCOL_IPV4: u16 = 0x0800;

/// The ARP operation code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArpOperation {
    /// Who has this address?
    Request,
    /// This address is at that hardware address.
    Reply,
}

/// A parsed Ethernet and IPv4 ARP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    /// Request or reply.
    pub operation: ArpOperation,
    /// Sender hardware address.
    pub sender_mac: MacAddr,
    /// Sender protocol address.
    pub sender_ip: Ipv4Addr,
    /// Target hardware address.
    pub target_mac: MacAddr,
    /// Target protocol address.
    pub target_ip: Ipv4Addr,
}

/// Why a frame could not be parsed as Ethernet and IPv4 ARP.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The frame ended before a required field.
    #[error("frame too short: needed {needed} bytes, got {got}")]
    TooShort {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        got: usize,
    },
    /// The Ethernet type is not ARP.
    #[error("not an ARP frame (ethertype {0:#06x})")]
    NotArp(u16),
    /// The ARP packet is not for Ethernet hardware and IPv4 addresses.
    #[error("unsupported ARP hardware or protocol type")]
    UnsupportedType,
    /// The ARP operation is neither request nor reply.
    #[error("unsupported ARP operation {0}")]
    UnsupportedOperation(u16),
}

fn take<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N], ParseError> {
    let too_short = || ParseError::TooShort {
        needed: at.saturating_add(N),
        got: buf.len(),
    };
    let end = at.checked_add(N).ok_or_else(too_short)?;
    buf.get(at..end)
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
        .ok_or_else(too_short)
}

/// Parses an Ethernet frame that carries an IPv4 ARP packet.
///
/// # Errors
///
/// Returns [`ParseError`] when the frame is truncated, is not ARP, or uses
/// anything other than Ethernet hardware and IPv4 addresses.
pub fn parse_ethernet_arp(frame: &[u8]) -> Result<ArpPacket, ParseError> {
    let ethertype = u16::from_be_bytes(take(frame, 12)?);
    if ethertype != ETHERTYPE_ARP {
        return Err(ParseError::NotArp(ethertype));
    }
    let arp = ETHERNET_HEADER_LEN;
    if frame.len() < arp + ARP_LEN {
        return Err(ParseError::TooShort {
            needed: arp + ARP_LEN,
            got: frame.len(),
        });
    }
    let hardware = u16::from_be_bytes(take(frame, arp)?);
    let protocol = u16::from_be_bytes(take(frame, arp + 2)?);
    let [hardware_len] = take(frame, arp + 4)?;
    let [protocol_len] = take(frame, arp + 5)?;
    if hardware != HARDWARE_ETHERNET
        || protocol != PROTOCOL_IPV4
        || hardware_len != 6
        || protocol_len != 4
    {
        return Err(ParseError::UnsupportedType);
    }
    let operation = match u16::from_be_bytes(take(frame, arp + 6)?) {
        1 => ArpOperation::Request,
        2 => ArpOperation::Reply,
        other => return Err(ParseError::UnsupportedOperation(other)),
    };
    Ok(ArpPacket {
        operation,
        sender_mac: MacAddr::new(take(frame, arp + 8)?),
        sender_ip: Ipv4Addr::from(take::<4>(frame, arp + 14)?),
        target_mac: MacAddr::new(take(frame, arp + 18)?),
        target_ip: Ipv4Addr::from(take::<4>(frame, arp + 24)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_frame() -> Vec<u8> {
        let mut f = Vec::new();
        f.extend([0xff; 6]); // destination: broadcast
        f.extend([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]); // source
        f.extend(ETHERTYPE_ARP.to_be_bytes());
        f.extend(HARDWARE_ETHERNET.to_be_bytes());
        f.extend(PROTOCOL_IPV4.to_be_bytes());
        f.extend([6, 4]);
        f.extend(1u16.to_be_bytes());
        f.extend([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]); // sender mac
        f.extend([192, 168, 1, 10]); // sender ip
        f.extend([0; 6]); // target mac
        f.extend([192, 168, 1, 1]); // target ip
        f
    }

    #[test]
    fn parses_a_request() {
        let packet = parse_ethernet_arp(&request_frame()).unwrap();
        assert_eq!(packet.operation, ArpOperation::Request);
        assert_eq!(packet.sender_mac.to_string(), "00:1a:2b:3c:4d:5e");
        assert_eq!(packet.sender_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(packet.target_ip, Ipv4Addr::new(192, 168, 1, 1));
    }

    #[test]
    fn every_truncation_fails_without_panicking() {
        let frame = request_frame();
        for len in 0..frame.len() {
            assert!(parse_ethernet_arp(&frame[..len]).is_err(), "len {len}");
        }
    }

    #[test]
    fn rejects_other_ethertypes() {
        let mut frame = request_frame();
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        assert_eq!(parse_ethernet_arp(&frame), Err(ParseError::NotArp(0x0800)));
    }

    #[test]
    fn rejects_unsupported_hardware_and_operation() {
        let mut frame = request_frame();
        frame[15] = 6; // hardware type 6
        assert_eq!(parse_ethernet_arp(&frame), Err(ParseError::UnsupportedType));

        let mut frame = request_frame();
        frame[21] = 9; // operation 9
        assert_eq!(
            parse_ethernet_arp(&frame),
            Err(ParseError::UnsupportedOperation(9))
        );
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x1234_5678_u32;
        for _ in 0..2000 {
            let len = (state % 64) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    state.to_be_bytes()[0]
                })
                .collect();
            let _ = parse_ethernet_arp(&bytes);
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        }
    }
}
