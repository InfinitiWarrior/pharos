//! hostapd.conf generation for Tier 1 (no monitor-mode hardware required)
//! SSID fuzzing.
//!
//! SSID payloads from [`pharos_core::ssid`] are frequently not valid UTF-8
//! or contain embedded NULs/control characters. hostapd's config format has
//! two SSID directives for exactly this: `ssid=<string>` for a printable
//! string, and `ssid2=<hex>` for an arbitrary byte string encoded as hex.
//! [`HostapdConfig::render`] picks whichever is actually representable.

use pharos_core::ssid::SPEC_MAX_SSID_LEN;

/// Minimal hostapd.conf generator. Only the fields needed to bring up a
/// bare AP with a crafted SSID are modeled; anything else can be appended
/// via `extra_lines`.
#[derive(Debug, Clone)]
pub struct HostapdConfig {
    pub interface: String,
    pub driver: String,
    pub ssid: Vec<u8>,
    pub hw_mode: String,
    pub channel: u8,
    /// Additional raw `key=value` lines appended verbatim, for options this
    /// struct doesn't model directly (e.g. `wpa`, `ieee80211n`).
    pub extra_lines: Vec<String>,
}

impl HostapdConfig {
    pub fn new(interface: impl Into<String>, ssid: Vec<u8>) -> Self {
        HostapdConfig {
            interface: interface.into(),
            driver: "nl80211".to_string(),
            ssid,
            hw_mode: "g".to_string(),
            channel: 6,
            extra_lines: Vec::new(),
        }
    }

    /// True if `ssid` can round-trip through hostapd's plain `ssid=` string
    /// directive: valid UTF-8, no embedded NUL, and within the 32-octet
    /// spec limit (hostapd itself enforces the length limit on `ssid=`).
    fn fits_plain_ssid_directive(&self) -> bool {
        self.ssid.len() <= SPEC_MAX_SSID_LEN
            && !self.ssid.contains(&0x00)
            && std::str::from_utf8(&self.ssid).is_ok()
    }

    /// Render this config as hostapd.conf content.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("interface={}\n", self.interface));
        out.push_str(&format!("driver={}\n", self.driver));
        if self.fits_plain_ssid_directive() {
            // Safe: fits_plain_ssid_directive already confirmed valid UTF-8.
            let ssid_str = std::str::from_utf8(&self.ssid).unwrap();
            out.push_str(&format!("ssid={ssid_str}\n"));
        } else {
            out.push_str(&format!("ssid2={}\n", hex::encode(&self.ssid)));
        }
        out.push_str(&format!("hw_mode={}\n", self.hw_mode));
        out.push_str(&format!("channel={}\n", self.channel));
        for line in &self.extra_lines {
            out.push_str(line);
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_ascii_ssid_uses_ssid_directive() {
        let cfg = HostapdConfig::new("wlan0", b"pharos".to_vec());
        let rendered = cfg.render();
        assert!(rendered.contains("ssid=pharos\n"));
        assert!(!rendered.contains("ssid2="));
    }

    #[test]
    fn oversized_ssid_uses_ssid2_hex_directive() {
        let cfg = HostapdConfig::new("wlan0", vec![b'A'; 40]);
        let rendered = cfg.render();
        assert!(rendered.contains(&format!("ssid2={}\n", "41".repeat(40))));
        assert!(!rendered.contains("ssid=A"));
    }

    #[test]
    fn ssid_with_embedded_nul_uses_ssid2_hex_directive() {
        let ssid = pharos_core::ssid::embedded_nulls();
        let cfg = HostapdConfig::new("wlan0", ssid.clone());
        let rendered = cfg.render();
        assert!(rendered.contains(&format!("ssid2={}\n", hex::encode(&ssid))));
    }

    #[test]
    fn invalid_utf8_ssid_uses_ssid2_hex_directive() {
        let ssid = pharos_core::ssid::invalid_utf8();
        let cfg = HostapdConfig::new("wlan0", ssid.clone());
        let rendered = cfg.render();
        assert!(rendered.contains(&format!("ssid2={}\n", hex::encode(&ssid))));
    }

    #[test]
    fn render_includes_interface_and_channel() {
        let mut cfg = HostapdConfig::new("wlan1", b"Test".to_vec());
        cfg.channel = 11;
        cfg.extra_lines.push("ignore_broadcast_ssid=1".to_string());
        let rendered = cfg.render();
        assert!(rendered.contains("interface=wlan1\n"));
        assert!(rendered.contains("channel=11\n"));
        assert!(rendered.contains("ignore_broadcast_ssid=1\n"));
    }
}
