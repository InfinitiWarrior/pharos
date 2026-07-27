//! Monitor-mode interface validation.
//!
//! Rather than speaking nl80211 netlink directly, this checks the
//! interface's ARP hardware type via sysfs: drivers expose
//! `ARPHRD_IEEE80211_RADIOTAP` (803) for an interface in monitor mode
//! (frames are wrapped in a radiotap header), versus `ARPHRD_ETHER` (1) for
//! a normal managed-mode Wi-Fi interface. This is the same signal
//! `libpcap`/`tcpdump` rely on to decide whether to expect a radiotap
//! prefix on captured frames.

use std::fmt;
use std::fs;

/// ARP hardware type for monitor-mode 802.11 interfaces (radiotap-wrapped frames).
pub const ARPHRD_IEEE80211_RADIOTAP: u32 = 803;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceError {
    NotFound { interface: String },
    UnreadableType { interface: String, raw: String },
    NotMonitorMode { interface: String, arphrd_type: u32 },
}

impl fmt::Display for InterfaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InterfaceError::NotFound { interface } => {
                write!(f, "interface `{interface}` not found (no /sys/class/net/{interface})")
            }
            InterfaceError::UnreadableType { interface, raw } => {
                write!(f, "interface `{interface}` has an unreadable ARP hardware type: {raw:?}")
            }
            InterfaceError::NotMonitorMode { interface, arphrd_type } => write!(
                f,
                "interface `{interface}` is not in monitor mode (ARPHRD type {arphrd_type}, expected {ARPHRD_IEEE80211_RADIOTAP})"
            ),
        }
    }
}

impl std::error::Error for InterfaceError {}

/// Confirm `interface` exists and reports the monitor-mode ARP hardware type.
pub fn validate_monitor_mode(interface: &str) -> Result<(), InterfaceError> {
    let path = format!("/sys/class/net/{interface}/type");
    let raw = fs::read_to_string(&path).map_err(|_| InterfaceError::NotFound {
        interface: interface.to_string(),
    })?;
    let arphrd_type: u32 = raw.trim().parse().map_err(|_| InterfaceError::UnreadableType {
        interface: interface.to_string(),
        raw: raw.clone(),
    })?;
    if arphrd_type != ARPHRD_IEEE80211_RADIOTAP {
        return Err(InterfaceError::NotMonitorMode {
            interface: interface.to_string(),
            arphrd_type,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_interface_is_reported_as_not_found() {
        let err = validate_monitor_mode("pharos-test-iface-does-not-exist-0").unwrap_err();
        assert_eq!(
            err,
            InterfaceError::NotFound {
                interface: "pharos-test-iface-does-not-exist-0".to_string()
            }
        );
    }

    #[test]
    fn error_messages_mention_the_interface_name() {
        let err = validate_monitor_mode("wlan99mon").unwrap_err();
        assert!(err.to_string().contains("wlan99mon"));
    }
}
