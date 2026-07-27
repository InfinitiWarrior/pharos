//! `pharos-inject`: raw 802.11 beacon frame injection over Linux AF_PACKET
//! sockets, driven by [`pharos_core::campaign`] files.

pub mod interface;
pub mod radiotap;
pub mod socket;

use std::fmt;
use std::thread::sleep;
use std::time::Duration;

use pharos_core::campaign::Campaign;
use pharos_core::frame::{BeaconFixedFields, CapabilityInfo, MacHeader};
use pharos_core::mac::MacAddr;

use socket::InjectSocket;

/// Default BSSID used when a campaign doesn't need to spoof a specific one:
/// a locally-administered address so it's obviously synthetic.
pub const DEFAULT_BSSID: MacAddr = MacAddr::new([0x02, 0x50, 0x41, 0x52, 0x4f, 0x53]); // "PAROS"-ish, locally administered

/// Build a full over-the-air frame: minimal MAC header + Beacon fixed
/// fields + `ie_bytes` (whatever a mutation stage produced) as the entirety
/// of the IE section, wrapped in a radiotap header for injection.
pub fn build_injectable_frame(bssid: MacAddr, ie_bytes: &[u8]) -> Vec<u8> {
    let header = MacHeader::beacon(bssid);
    let fixed = BeaconFixedFields {
        timestamp: 0,
        beacon_interval: 100,
        capability_info: CapabilityInfo::ess_only(),
    };
    let mut frame = Vec::with_capacity(MacHeader::WIRE_LEN + BeaconFixedFields::WIRE_LEN + ie_bytes.len());
    header.serialize_into(&mut frame);
    fixed.serialize_into(&mut frame);
    frame.extend_from_slice(ie_bytes);
    radiotap::wrap(&frame)
}

#[derive(Debug)]
pub enum RunError {
    Interface(interface::InterfaceError),
    Io(std::io::Error),
    Stage(pharos_core::campaign::StageError),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Interface(e) => write!(f, "{e}"),
            RunError::Io(e) => write!(f, "{e}"),
            RunError::Stage(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<interface::InterfaceError> for RunError {
    fn from(e: interface::InterfaceError) -> Self {
        RunError::Interface(e)
    }
}

impl From<std::io::Error> for RunError {
    fn from(e: std::io::Error) -> Self {
        RunError::Io(e)
    }
}

impl From<pharos_core::campaign::StageError> for RunError {
    fn from(e: pharos_core::campaign::StageError) -> Self {
        RunError::Stage(e)
    }
}

/// Run every stage of `campaign` in order, transmitting each mutated buffer
/// it generates at `campaign.interval_ms` spacing, on `campaign.interface`
/// (or `interface_override` if given).
pub fn run_campaign(campaign: &Campaign, interface_override: Option<&str>, bssid: MacAddr) -> Result<usize, RunError> {
    let interface = interface_override.unwrap_or(&campaign.interface);
    interface::validate_monitor_mode(interface)?;
    let sock = InjectSocket::bind(interface)?;

    let mut sent = 0usize;
    for stage in &campaign.stages {
        log::info!("stage: {}", stage.description);
        for buf in stage.generate()? {
            let frame = build_injectable_frame(bssid, &buf);
            sock.send_frame(&frame)?;
            sent += 1;
            sleep(Duration::from_millis(campaign.interval_ms));
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_injectable_frame_prefixes_radiotap_and_includes_ies() {
        let bssid = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        let ie_bytes = vec![0x00, 0x04, b'T', b'e', b's', b't'];
        let frame = build_injectable_frame(bssid, &ie_bytes);

        assert_eq!(&frame[0..8], &radiotap::minimal_header());
        let body = &frame[8..];
        assert_eq!(body.len(), MacHeader::WIRE_LEN + BeaconFixedFields::WIRE_LEN + ie_bytes.len());
        assert_eq!(&body[body.len() - ie_bytes.len()..], &ie_bytes[..]);
    }
}
