//! A minimal radiotap header for injected frames.
//!
//! Most monitor-mode drivers expect transmitted frames to be prefixed with
//! a radiotap header, even an empty one, per the (informal) radiotap
//! specification: 1 octet version, 1 octet pad, 2 octets header length
//! (little-endian, includes these 8 bytes), 4 octets present-flags bitmask.
//! No fields are set here (present flags = 0), which is sufficient for the
//! vast majority of `mac80211`-based drivers to accept the frame for
//! transmission as-is.

pub const MINIMAL_RADIOTAP_LEN: usize = 8;

pub fn minimal_header() -> [u8; MINIMAL_RADIOTAP_LEN] {
    let mut header = [0u8; MINIMAL_RADIOTAP_LEN];
    header[0] = 0; // version, always 0
    header[1] = 0; // pad
    header[2..4].copy_from_slice(&(MINIMAL_RADIOTAP_LEN as u16).to_le_bytes());
    header[4..8].copy_from_slice(&0u32.to_le_bytes()); // present flags: none
    header
}

/// Prefix `frame` with the minimal radiotap header, ready to hand to the
/// AF_PACKET injection socket.
pub fn wrap(frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MINIMAL_RADIOTAP_LEN + frame.len());
    out.extend_from_slice(&minimal_header());
    out.extend_from_slice(frame);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_header_is_8_bytes_declaring_itself() {
        let header = minimal_header();
        assert_eq!(header.len(), 8);
        assert_eq!(&header[2..4], &8u16.to_le_bytes());
        assert_eq!(&header[4..8], &[0, 0, 0, 0]);
    }

    #[test]
    fn wrap_prepends_header() {
        let frame = vec![0xAA, 0xBB];
        let wrapped = wrap(&frame);
        assert_eq!(wrapped.len(), 8 + 2);
        assert_eq!(&wrapped[8..], &frame[..]);
    }
}
