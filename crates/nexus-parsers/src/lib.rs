//! Parsers for untrusted network input.
//!
//! Every parser here is bounds-checked, never panics on malformed data, and
//! must run inside the sandboxed parser process (see SEC-1).

mod arp;

pub use arp::{ArpOperation, ArpPacket, ParseError, parse_ethernet_arp};
