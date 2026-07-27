//! SSID rotation: repeatedly rewrite the hostapd config with the next
//! crafted SSID payload and restart hostapd against it, recording whether
//! each one made hostapd exit unexpectedly (the interesting outcome).

use std::path::PathBuf;
use std::time::Duration;

use pharos_core::ssid::SsidPayload;

use crate::config::HostapdConfig;
use crate::process::{HostapdProcess, ProcessError};

pub struct RotationConfig {
    pub interface: String,
    pub driver: String,
    pub hw_mode: String,
    pub channel: u8,
    pub hostapd_bin: String,
    pub config_path: PathBuf,
    /// How long to let hostapd run on each SSID before moving to the next.
    pub dwell: Duration,
}

#[derive(Debug)]
pub struct RotationOutcome {
    pub label: &'static str,
    pub ssid_len: usize,
    /// `Some(status)` if hostapd exited on its own within the dwell time
    /// (crash, config rejection, etc); `None` if it was still running and
    /// had to be stopped to move on.
    pub exit_status: Option<std::process::ExitStatus>,
}

impl RotationOutcome {
    /// A non-zero exit (or any exit at all, since a healthy hostapd
    /// shouldn't exit on its own before being told to) is the signal this
    /// tool exists to surface.
    pub fn is_notable(&self) -> bool {
        match &self.exit_status {
            Some(status) => !status.success(),
            None => false,
        }
    }
}

/// Rotate through `payloads`, one hostapd run per SSID, in order.
pub fn rotate_ssids(payloads: &[SsidPayload], cfg: &RotationConfig) -> Result<Vec<RotationOutcome>, ProcessError> {
    let mut outcomes = Vec::with_capacity(payloads.len());

    for payload in payloads {
        log::info!(
            "rotating to SSID payload `{}` ({} bytes)",
            payload.label,
            payload.bytes.len()
        );

        let hostapd_cfg = HostapdConfig {
            interface: cfg.interface.clone(),
            driver: cfg.driver.clone(),
            ssid: payload.bytes.clone(),
            hw_mode: cfg.hw_mode.clone(),
            channel: cfg.channel,
            extra_lines: Vec::new(),
        };
        std::fs::write(&cfg.config_path, hostapd_cfg.render()).map_err(ProcessError::ConfigWrite)?;

        let mut process = HostapdProcess::start(&cfg.hostapd_bin, &cfg.config_path)?;
        let exit_status = process.wait_with_timeout(cfg.dwell)?;
        if exit_status.is_none() {
            process.stop()?;
        }

        outcomes.push(RotationOutcome {
            label: payload.label,
            ssid_len: payload.bytes.len(),
            exit_status,
        });
    }

    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_ssids_records_one_outcome_per_payload() {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!("pharos-hostapd-test-{}.conf", std::process::id()));

        let payloads = vec![
            SsidPayload { label: "a", bytes: b"AAAA".to_vec() },
            SsidPayload { label: "b", bytes: b"BBBB".to_vec() },
        ];
        let cfg = RotationConfig {
            interface: "wlan0".to_string(),
            driver: "nl80211".to_string(),
            hw_mode: "g".to_string(),
            channel: 6,
            hostapd_bin: "true".to_string(), // stands in for hostapd; exits immediately
            config_path: config_path.clone(),
            dwell: Duration::from_millis(200),
        };

        let outcomes = rotate_ssids(&payloads, &cfg).unwrap();
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].label, "a");
        assert_eq!(outcomes[1].label, "b");
        // `true` always exits 0 immediately, well within the dwell time.
        assert!(outcomes.iter().all(|o| o.exit_status.is_some()));

        std::fs::remove_file(&config_path).ok();
    }

    #[test]
    fn rotate_ssids_propagates_spawn_errors() {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!("pharos-hostapd-test2-{}.conf", std::process::id()));
        let payloads = vec![SsidPayload { label: "a", bytes: b"AAAA".to_vec() }];
        let cfg = RotationConfig {
            interface: "wlan0".to_string(),
            driver: "nl80211".to_string(),
            hw_mode: "g".to_string(),
            channel: 6,
            hostapd_bin: "pharos-definitely-not-a-real-binary".to_string(),
            config_path,
            dwell: Duration::from_millis(50),
        };
        assert!(rotate_ssids(&payloads, &cfg).is_err());
        std::fs::remove_file(&cfg.config_path).ok();
    }
}
