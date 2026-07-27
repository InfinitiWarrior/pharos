//! IEEE 802.11 management frame construction, specialized for Beacon frames.
//!
//! Byte layouts follow IEEE Std 802.11-2020:
//!   - 9.2.4   General frame format / Frame Control field
//!   - 9.3.3.2 Beacon frame format (fixed fields + IEs)
//!   - 9.4.1.4 Capability Information field

use crate::ie::InformationElement;
use crate::mac::MacAddr;

/// 802.11 frame type (Frame Control B2-B3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Management = 0b00,
    Control = 0b01,
    Data = 0b10,
    Extension = 0b11,
}

/// Frame Control field (2 octets). All sub-fields are exposed individually
/// so the mutation engine can set nonstandard/adversarial combinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameControl {
    pub protocol_version: u8, // 2 bits, B0-B1
    pub frame_type: u8,       // 2 bits, B2-B3
    pub subtype: u8,          // 4 bits, B4-B7
    pub to_ds: bool,
    pub from_ds: bool,
    pub more_fragments: bool,
    pub retry: bool,
    pub pwr_mgmt: bool,
    pub more_data: bool,
    pub protected: bool,
    pub order: bool,
}

/// Management frame subtype for Beacon, per Table 9-1.
pub const SUBTYPE_BEACON: u8 = 0b1000;

impl FrameControl {
    /// A standards-compliant Beacon frame control field: management type,
    /// beacon subtype, all flag bits clear.
    pub fn beacon() -> Self {
        FrameControl {
            protocol_version: 0,
            frame_type: FrameType::Management as u8,
            subtype: SUBTYPE_BEACON,
            to_ds: false,
            from_ds: false,
            more_fragments: false,
            retry: false,
            pwr_mgmt: false,
            more_data: false,
            protected: false,
            order: false,
        }
    }

    pub fn to_bytes(&self) -> [u8; 2] {
        let octet0 = ((self.subtype & 0x0f) << 4)
            | ((self.frame_type & 0x03) << 2)
            | (self.protocol_version & 0x03);
        let mut octet1 = 0u8;
        if self.to_ds {
            octet1 |= 1 << 0;
        }
        if self.from_ds {
            octet1 |= 1 << 1;
        }
        if self.more_fragments {
            octet1 |= 1 << 2;
        }
        if self.retry {
            octet1 |= 1 << 3;
        }
        if self.pwr_mgmt {
            octet1 |= 1 << 4;
        }
        if self.more_data {
            octet1 |= 1 << 5;
        }
        if self.protected {
            octet1 |= 1 << 6;
        }
        if self.order {
            octet1 |= 1 << 7;
        }
        [octet0, octet1]
    }
}

/// Sequence Control field (2 octets): 4-bit fragment number, 12-bit sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SequenceControl {
    pub fragment_number: u8,  // 4 bits
    pub sequence_number: u16, // 12 bits
}

impl SequenceControl {
    pub fn new(sequence_number: u16, fragment_number: u8) -> Self {
        SequenceControl {
            fragment_number: fragment_number & 0x0f,
            sequence_number: sequence_number & 0x0fff,
        }
    }

    pub fn to_bytes(&self) -> [u8; 2] {
        let value: u16 = (self.sequence_number << 4) | (self.fragment_number as u16 & 0x0f);
        value.to_le_bytes()
    }
}

/// The MAC header shared by non-QoS management frames: Frame Control,
/// Duration/ID, three address fields, and Sequence Control. Beacon frames
/// carry no Address 4 and no QoS Control / HT Control fields.
#[derive(Debug, Clone)]
pub struct MacHeader {
    pub frame_control: FrameControl,
    pub duration_id: u16,
    /// Receiver address. Broadcast for a beacon.
    pub addr1: MacAddr,
    /// Transmitter address (the BSS AP's radio address).
    pub addr2: MacAddr,
    /// BSSID.
    pub addr3: MacAddr,
    pub seq_ctrl: SequenceControl,
}

impl MacHeader {
    pub fn beacon(bssid: MacAddr) -> Self {
        MacHeader {
            frame_control: FrameControl::beacon(),
            duration_id: 0,
            addr1: MacAddr::BROADCAST,
            addr2: bssid,
            addr3: bssid,
            seq_ctrl: SequenceControl::default(),
        }
    }

    pub fn serialize_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.frame_control.to_bytes());
        out.extend_from_slice(&self.duration_id.to_le_bytes());
        out.extend_from_slice(self.addr1.as_bytes());
        out.extend_from_slice(self.addr2.as_bytes());
        out.extend_from_slice(self.addr3.as_bytes());
        out.extend_from_slice(&self.seq_ctrl.to_bytes());
    }

    pub const WIRE_LEN: usize = 2 + 2 + 6 + 6 + 6 + 2; // 24 bytes
}

/// Capability Information field (2 octets, transmitted little-endian),
/// per 9.4.1.4. Bit order matches the field order in the standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilityInfo {
    pub ess: bool,
    pub ibss: bool,
    pub cf_pollable: bool,
    pub cf_poll_request: bool,
    pub privacy: bool,
    pub short_preamble: bool,
    pub pbcc: bool,
    pub channel_agility: bool,
    pub spectrum_mgmt: bool,
    pub qos: bool,
    pub short_slot_time: bool,
    pub apsd: bool,
    pub radio_measurement: bool,
    pub dsss_ofdm: bool,
    pub delayed_block_ack: bool,
    pub immediate_block_ack: bool,
}

impl CapabilityInfo {
    /// A typical infrastructure-BSS AP: ESS set, all else clear.
    pub fn ess_only() -> Self {
        CapabilityInfo {
            ess: true,
            ..Default::default()
        }
    }

    pub fn to_bits(&self) -> u16 {
        let mut v: u16 = 0;
        let mut set = |bit: u32, flag: bool| {
            if flag {
                v |= 1 << bit;
            }
        };
        set(0, self.ess);
        set(1, self.ibss);
        set(2, self.cf_pollable);
        set(3, self.cf_poll_request);
        set(4, self.privacy);
        set(5, self.short_preamble);
        set(6, self.pbcc);
        set(7, self.channel_agility);
        set(8, self.spectrum_mgmt);
        set(9, self.qos);
        set(10, self.short_slot_time);
        set(11, self.apsd);
        set(12, self.radio_measurement);
        set(13, self.dsss_ofdm);
        set(14, self.delayed_block_ack);
        set(15, self.immediate_block_ack);
        v
    }

    pub fn to_bytes(&self) -> [u8; 2] {
        self.to_bits().to_le_bytes()
    }
}

/// The three Beacon-specific fixed fields that precede the IE list, per 9.3.3.2.
#[derive(Debug, Clone)]
pub struct BeaconFixedFields {
    /// TSF timer value, 8 octets, little-endian.
    pub timestamp: u64,
    /// Beacon interval in TU (1 TU = 1024 microseconds), little-endian.
    pub beacon_interval: u16,
    pub capability_info: CapabilityInfo,
}

impl Default for BeaconFixedFields {
    fn default() -> Self {
        BeaconFixedFields {
            timestamp: 0,
            beacon_interval: 100,
            capability_info: CapabilityInfo::ess_only(),
        }
    }
}

impl BeaconFixedFields {
    pub const WIRE_LEN: usize = 8 + 2 + 2; // 12 bytes

    pub fn serialize_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.beacon_interval.to_le_bytes());
        out.extend_from_slice(&self.capability_info.to_bytes());
    }
}

/// A complete, serializable 802.11 Beacon frame: MAC header + fixed fields + IEs.
#[derive(Debug, Clone)]
pub struct BeaconFrame {
    pub header: MacHeader,
    pub fixed: BeaconFixedFields,
    pub elements: Vec<InformationElement>,
}

impl BeaconFrame {
    /// Serialize the full over-the-air frame body (excluding any radiotap /
    /// PHY-layer preamble): MAC header, fixed fields, then IEs in order.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            MacHeader::WIRE_LEN + BeaconFixedFields::WIRE_LEN + self.elements.len() * 8,
        );
        self.header.serialize_into(&mut out);
        self.fixed.serialize_into(&mut out);
        for element in &self.elements {
            element.serialize_into(&mut out);
        }
        out
    }
}

/// Builder for [`BeaconFrame`], defaulting to a minimal-but-valid beacon.
pub struct BeaconFrameBuilder {
    header: MacHeader,
    fixed: BeaconFixedFields,
    elements: Vec<InformationElement>,
}

impl BeaconFrameBuilder {
    pub fn new(bssid: MacAddr) -> Self {
        BeaconFrameBuilder {
            header: MacHeader::beacon(bssid),
            fixed: BeaconFixedFields::default(),
            elements: Vec::new(),
        }
    }

    pub fn header(mut self, header: MacHeader) -> Self {
        self.header = header;
        self
    }

    pub fn destination(mut self, addr: MacAddr) -> Self {
        self.header.addr1 = addr;
        self
    }

    pub fn sequence_number(mut self, seq: u16) -> Self {
        self.header.seq_ctrl = SequenceControl::new(seq, 0);
        self
    }

    pub fn timestamp(mut self, ts: u64) -> Self {
        self.fixed.timestamp = ts;
        self
    }

    pub fn beacon_interval(mut self, interval: u16) -> Self {
        self.fixed.beacon_interval = interval;
        self
    }

    pub fn capability_info(mut self, cap: CapabilityInfo) -> Self {
        self.fixed.capability_info = cap;
        self
    }

    pub fn element(mut self, element: InformationElement) -> Self {
        self.elements.push(element);
        self
    }

    pub fn elements(mut self, elements: impl IntoIterator<Item = InformationElement>) -> Self {
        self.elements.extend(elements);
        self
    }

    pub fn build(self) -> BeaconFrame {
        BeaconFrame {
            header: self.header,
            fixed: self.fixed,
            elements: self.elements,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ie::InformationElement;

    #[test]
    fn frame_control_beacon_bytes() {
        // subtype=1000, type=00, version=00 -> octet0 = 0x80; flags all clear -> octet1 = 0x00
        let fc = FrameControl::beacon();
        assert_eq!(fc.to_bytes(), [0x80, 0x00]);
    }

    #[test]
    fn frame_control_flag_bits() {
        let mut fc = FrameControl::beacon();
        fc.protected = true;
        fc.retry = true;
        // protected -> bit6 (0x40), retry -> bit3 (0x08)
        assert_eq!(fc.to_bytes(), [0x80, 0x48]);
    }

    #[test]
    fn sequence_control_packing() {
        // sequence number 1, fragment 0 -> value = 1<<4 = 0x0010 -> LE bytes [0x10, 0x00]
        let sc = SequenceControl::new(1, 0);
        assert_eq!(sc.to_bytes(), [0x10, 0x00]);
    }

    #[test]
    fn sequence_control_masks_out_of_range_input() {
        let sc = SequenceControl::new(0xFFFF, 0xFF);
        assert_eq!(sc.fragment_number, 0x0f);
        assert_eq!(sc.sequence_number, 0x0fff);
    }

    #[test]
    fn capability_info_ess_only() {
        let cap = CapabilityInfo::ess_only();
        assert_eq!(cap.to_bytes(), [0x01, 0x00]);
    }

    #[test]
    fn capability_info_privacy_bit() {
        let mut cap = CapabilityInfo::ess_only();
        cap.privacy = true;
        // ESS (bit0) + Privacy (bit4) = 0x11
        assert_eq!(cap.to_bytes(), [0x11, 0x00]);
    }

    #[test]
    fn mac_header_serializes_24_bytes() {
        let bssid = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
        let header = MacHeader::beacon(bssid);
        let mut out = Vec::new();
        header.serialize_into(&mut out);
        assert_eq!(out.len(), MacHeader::WIRE_LEN);
        assert_eq!(&out[0..2], &[0x80, 0x00]); // frame control
        assert_eq!(&out[2..4], &[0x00, 0x00]); // duration
        assert_eq!(&out[4..10], &[0xff; 6]); // addr1 broadcast
        assert_eq!(&out[10..16], bssid.as_bytes()); // addr2
        assert_eq!(&out[16..22], bssid.as_bytes()); // addr3
        assert_eq!(&out[22..24], &[0x00, 0x00]); // seq ctrl
    }

    #[test]
    fn beacon_fixed_fields_wire_len() {
        let fixed = BeaconFixedFields::default();
        let mut out = Vec::new();
        fixed.serialize_into(&mut out);
        assert_eq!(out.len(), BeaconFixedFields::WIRE_LEN);
    }

    #[test]
    fn minimal_beacon_frame_matches_known_good_reference() {
        // Construct a minimal, valid beacon frame and check every byte
        // against a hand-derived reference vector.
        let bssid = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let frame = BeaconFrameBuilder::new(bssid)
            .timestamp(0)
            .beacon_interval(100)
            .capability_info(CapabilityInfo::ess_only())
            .element(InformationElement::Ssid(b"Test".to_vec()))
            .element(InformationElement::SupportedRates(vec![
                0x82, 0x84, 0x8b, 0x96,
            ]))
            .element(InformationElement::DsParameterSet { channel: 6 })
            .build();

        let bytes = frame.serialize();

        #[rustfmt::skip]
        let expected: Vec<u8> = vec![
            // --- MAC header (24 bytes) ---
            0x80, 0x00, // frame control: management/beacon, no flags
            0x00, 0x00, // duration/ID
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // addr1: broadcast
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // addr2: BSSID
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // addr3: BSSID
            0x00, 0x00, // sequence control
            // --- Beacon fixed fields (12 bytes) ---
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // timestamp
            0x64, 0x00, // beacon interval = 100
            0x01, 0x00, // capability info: ESS
            // --- IEs ---
            0x00, 0x04, b'T', b'e', b's', b't', // SSID
            0x01, 0x04, 0x82, 0x84, 0x8b, 0x96, // Supported Rates
            0x03, 0x01, 0x06, // DS Parameter Set: channel 6
        ];

        assert_eq!(bytes, expected);
        assert_eq!(bytes.len(), 24 + 12 + 6 + 6 + 3);
    }
}
