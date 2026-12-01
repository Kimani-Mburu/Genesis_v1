//! Shared domain types for the Nexus_X collector.

mod device;
mod mac;

pub use device::{Device, DeviceId, UnixSeconds};
pub use mac::{MacAddr, MacParseError};
