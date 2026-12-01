use std::fmt;
use std::str::FromStr;

/// A 48-bit Ethernet hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr([u8; 6]);

/// Error returned when text is not a valid colon-separated MAC address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MacParseError {
    /// The text did not contain exactly six groups.
    #[error("a MAC address needs exactly six colon-separated groups")]
    WrongLength,
    /// A group was not exactly two hexadecimal digits.
    #[error("invalid MAC address group {0:?}")]
    BadGroup(String),
}

impl MacAddr {
    /// Builds an address from its six octets.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns the six octets.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// True for the all-zero address, which is never a real device.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        matches!(self.0, [0, 0, 0, 0, 0, 0])
    }

    /// True for group addresses, including broadcast.
    #[must_use]
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// True when the locally-administered bit is set (often a randomised address).
    #[must_use]
    pub const fn is_locally_administered(self) -> bool {
        self.0[0] & 0x02 != 0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, octet) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(":")?;
            }
            write!(f, "{octet:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for MacAddr {
    type Err = MacParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut octets = [0u8; 6];
        let mut groups = text.split(':');
        for slot in &mut octets {
            let group = groups.next().ok_or(MacParseError::WrongLength)?;
            let valid = group.len() == 2 && group.bytes().all(|b| b.is_ascii_hexdigit());
            if !valid {
                return Err(MacParseError::BadGroup(group.to_owned()));
            }
            *slot = u8::from_str_radix(group, 16)
                .map_err(|_| MacParseError::BadGroup(group.to_owned()))?;
        }
        if groups.next().is_some() {
            return Err(MacParseError::WrongLength);
        }
        Ok(Self(octets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_text() {
        let mac: MacAddr = "00:1a:2b:3c:4d:5e".parse().unwrap();
        assert_eq!(mac.octets(), [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        assert_eq!(mac.to_string(), "00:1a:2b:3c:4d:5e");
    }

    #[test]
    fn rejects_malformed_text() {
        for bad in [
            "",
            "00:1a:2b:3c:4d",
            "00:1a:2b:3c:4d:5e:6f",
            "0:1a:2b:3c:4d:5e",
            "+f:1a:2b:3c:4d:5e",
            "zz:1a:2b:3c:4d:5e",
        ] {
            assert!(bad.parse::<MacAddr>().is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn classifies_special_addresses() {
        assert!(MacAddr::new([0; 6]).is_zero());
        assert!(MacAddr::new([0xff; 6]).is_multicast());
        assert!(MacAddr::new([0x02, 0, 0, 0, 0, 1]).is_locally_administered());
        assert!(!MacAddr::new([0x00, 0x1a, 0x2b, 0, 0, 1]).is_multicast());
    }
}
