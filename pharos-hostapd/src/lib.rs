//! `pharos-hostapd`: Tier 1 SSID fuzzing. No monitor-mode hardware
//! required -- any AP-capable Wi-Fi card can broadcast crafted SSIDs by
//! driving a real hostapd process.

pub mod config;
pub mod process;
pub mod rotation;

pub use config::HostapdConfig;
pub use process::HostapdProcess;
pub use rotation::{rotate_ssids, RotationConfig, RotationOutcome};
