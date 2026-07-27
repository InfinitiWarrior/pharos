//! `pharos-core`: byte-by-byte IEEE 802.11 Beacon frame construction and
//! mutation, built directly from the 802.11-2020 spec with no Wi-Fi wrapper
//! or frame-construction crates.
//!
//! - [`mac`]: MAC address type.
//! - [`frame`]: Frame Control, MAC header, Beacon fixed fields, and the
//!   overall [`frame::BeaconFrame`] builder.
//! - [`ie`]: Information Element TLV encoding (and a panic-free parser used
//!   for round-trip testing and fuzzing).
//! - [`mutation`]: deliberately spec-violating and adversarial-combination
//!   IE transforms.
//! - [`ssid`]: Tier 1 malicious SSID payload generator.
//! - [`campaign`]: TOML campaign file parsing.

pub mod campaign;
pub mod frame;
pub mod ie;
pub mod mac;
pub mod mutation;
pub mod ssid;

pub use frame::{BeaconFixedFields, BeaconFrame, BeaconFrameBuilder, CapabilityInfo, MacHeader};
pub use ie::InformationElement;
pub use mac::MacAddr;
