//! Information Element (IE) TLV encoding, per IEEE 802.11-2020 9.4.2.1.
//!
//! Every IE is encoded as `Element ID (1 octet) | Length (1 octet) | Information (0-255 octets)`.
//! Element ID values below are from Table 9-92 ("Element IDs").

use std::fmt;

pub const ID_SSID: u8 = 0;
pub const ID_SUPPORTED_RATES: u8 = 1;
pub const ID_DS_PARAMETER_SET: u8 = 3;
pub const ID_TIM: u8 = 5;
pub const ID_COUNTRY: u8 = 7;
pub const ID_HT_CAPABILITIES: u8 = 45;
pub const ID_RSN: u8 = 48;
pub const ID_EXTENDED_SUPPORTED_RATES: u8 = 50;
pub const ID_EXTENDED_CAPABILITIES: u8 = 127;
pub const ID_VENDOR_SPECIFIC: u8 = 221;

/// A single (first_channel, num_channels, max_tx_power) subband triplet
/// within a Country element, per 9.4.2.9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountryTriplet {
    pub first_channel_number: u8,
    pub num_channels: u8,
    pub max_tx_power_dbm: i8,
}

impl CountryTriplet {
    pub fn to_bytes(self) -> [u8; 3] {
        [
            self.first_channel_number,
            self.num_channels,
            self.max_tx_power_dbm as u8,
        ]
    }
}

/// HT Capabilities element body (26 octets, id 45), per 9.4.2.56.
/// Modeled loosely: callers needing exact bit-level control over the
/// sub-fields can instead use [`InformationElement::Raw`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HtCapabilities {
    pub ht_capabilities_info: u16,
    pub ampdu_parameters: u8,
    pub supported_mcs_set: [u8; 16],
    pub ht_extended_capabilities: u16,
    pub tx_beamforming_capabilities: u32,
    pub asel_capabilities: u8,
}

impl HtCapabilities {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(26);
        out.extend_from_slice(&self.ht_capabilities_info.to_le_bytes());
        out.push(self.ampdu_parameters);
        out.extend_from_slice(&self.supported_mcs_set);
        out.extend_from_slice(&self.ht_extended_capabilities.to_le_bytes());
        out.extend_from_slice(&self.tx_beamforming_capabilities.to_le_bytes());
        out.push(self.asel_capabilities);
        out
    }
}

/// Traffic Indication Map element body (id 5), per 9.4.2.6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tim {
    pub dtim_count: u8,
    pub dtim_period: u8,
    pub bitmap_control: u8,
    pub partial_virtual_bitmap: Vec<u8>,
}

impl Tim {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.partial_virtual_bitmap.len());
        out.push(self.dtim_count);
        out.push(self.dtim_period);
        out.push(self.bitmap_control);
        out.extend_from_slice(&self.partial_virtual_bitmap);
        out
    }
}

/// Vendor-Specific element body (id 221), per 9.4.2.26: a 3-octet OUI, a
/// 1-octet vendor type, then vendor-defined content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorSpecific {
    pub oui: [u8; 3],
    pub vendor_type: u8,
    pub data: Vec<u8>,
}

impl VendorSpecific {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.extend_from_slice(&self.oui);
        out.push(self.vendor_type);
        out.extend_from_slice(&self.data);
        out
    }
}

/// A single Information Element. Standard variants encode spec-shaped
/// payloads; [`InformationElement::Raw`] carries an arbitrary element ID and
/// byte payload for unknown IE types or for hand-built malformed content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InformationElement {
    Ssid(Vec<u8>),
    SupportedRates(Vec<u8>),
    DsParameterSet { channel: u8 },
    Tim(Tim),
    Country { country_code: [u8; 3], triplets: Vec<CountryTriplet> },
    Rsn(Vec<u8>),
    ExtendedSupportedRates(Vec<u8>),
    HtCapabilities(HtCapabilities),
    ExtendedCapabilities(Vec<u8>),
    VendorSpecific(VendorSpecific),
    /// Arbitrary element ID + payload: unknown IE types, or intentionally
    /// nonstandard content produced by the mutation engine.
    Raw { id: u8, data: Vec<u8> },
}

impl InformationElement {
    pub fn element_id(&self) -> u8 {
        match self {
            InformationElement::Ssid(_) => ID_SSID,
            InformationElement::SupportedRates(_) => ID_SUPPORTED_RATES,
            InformationElement::DsParameterSet { .. } => ID_DS_PARAMETER_SET,
            InformationElement::Tim(_) => ID_TIM,
            InformationElement::Country { .. } => ID_COUNTRY,
            InformationElement::Rsn(_) => ID_RSN,
            InformationElement::ExtendedSupportedRates(_) => ID_EXTENDED_SUPPORTED_RATES,
            InformationElement::HtCapabilities(_) => ID_HT_CAPABILITIES,
            InformationElement::ExtendedCapabilities(_) => ID_EXTENDED_CAPABILITIES,
            InformationElement::VendorSpecific(_) => ID_VENDOR_SPECIFIC,
            InformationElement::Raw { id, .. } => *id,
        }
    }

    /// The IE's Information field, i.e. everything after Element ID and Length.
    pub fn payload(&self) -> Vec<u8> {
        match self {
            InformationElement::Ssid(bytes) => bytes.clone(),
            InformationElement::SupportedRates(rates) => rates.clone(),
            InformationElement::DsParameterSet { channel } => vec![*channel],
            InformationElement::Tim(tim) => tim.to_bytes(),
            InformationElement::Country {
                country_code,
                triplets,
            } => {
                let mut out = country_code.to_vec();
                for t in triplets {
                    out.extend_from_slice(&t.to_bytes());
                }
                if out.len() % 2 != 0 {
                    // Country element content is padded to an even length (9.4.2.9).
                    out.push(0);
                }
                out
            }
            InformationElement::Rsn(bytes) => bytes.clone(),
            InformationElement::ExtendedSupportedRates(rates) => rates.clone(),
            InformationElement::HtCapabilities(ht) => ht.to_bytes(),
            InformationElement::ExtendedCapabilities(bits) => bits.clone(),
            InformationElement::VendorSpecific(vs) => vs.to_bytes(),
            InformationElement::Raw { data, .. } => data.clone(),
        }
    }

    /// Serialize this element's TLV encoding, appending to `out`.
    ///
    /// The declared Length octet is `payload.len().min(255)`. If the
    /// payload exceeds 255 octets (only reachable via deliberately
    /// adversarial content, e.g. an oversized SSID), the length octet is
    /// truncated to 255 while the *full* payload is still emitted -- this
    /// is an intentional, spec-violating length/content mismatch, useful
    /// as-is for fuzzing IE parsers. Use [`crate::mutation`] for other
    /// deliberate length mismatches.
    pub fn serialize_into(&self, out: &mut Vec<u8>) {
        let payload = self.payload();
        out.push(self.element_id());
        out.push(payload.len().min(0xff) as u8);
        out.extend_from_slice(&payload);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.serialize_into(&mut out);
        out
    }
}

impl fmt::Display for InformationElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IE(id={}, len={})",
            self.element_id(),
            self.payload().len()
        )
    }
}

/// Errors produced while parsing a byte stream as a sequence of IEs.
/// The parser never panics on malformed input; it reports it here instead,
/// which makes it suitable as a fuzz target for round-trip testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IeParseError {
    /// An element header claimed more payload bytes than remained in the buffer.
    TruncatedPayload { id: u8, declared_len: u8, available: usize },
    /// The buffer ended mid element-header (a single dangling ID byte).
    TruncatedHeader,
}

impl fmt::Display for IeParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IeParseError::TruncatedPayload {
                id,
                declared_len,
                available,
            } => write!(
                f,
                "IE id={id} declared length {declared_len} but only {available} bytes remained"
            ),
            IeParseError::TruncatedHeader => write!(f, "buffer ended mid IE header"),
        }
    }
}

impl std::error::Error for IeParseError {}

/// A parsed (id, payload) pair. Deliberately not decoded into
/// [`InformationElement`] variants: parsing untrusted/malformed input
/// should not have to guess at semantic structure, only recover the TLV
/// framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawIe<'a> {
    pub id: u8,
    pub payload: &'a [u8],
}

/// Parse a byte slice as a sequence of back-to-back IEs (i.e. the tail of a
/// beacon frame body). Bounds-checked and panic-free by construction, so it
/// is safe to call directly from a libFuzzer harness on arbitrary bytes.
pub fn parse_information_elements(mut buf: &[u8]) -> Result<Vec<RawIe<'_>>, IeParseError> {
    let mut elements = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 2 {
            return Err(IeParseError::TruncatedHeader);
        }
        let id = buf[0];
        let declared_len = buf[1];
        let available = buf.len() - 2;
        if declared_len as usize > available {
            return Err(IeParseError::TruncatedPayload {
                id,
                declared_len,
                available,
            });
        }
        let (payload, rest) = buf[2..].split_at(declared_len as usize);
        elements.push(RawIe { id, payload });
        buf = rest;
    }
    Ok(elements)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_ie_encoding() {
        let ie = InformationElement::Ssid(b"Test".to_vec());
        assert_eq!(ie.serialize(), vec![0x00, 0x04, b'T', b'e', b's', b't']);
    }

    #[test]
    fn empty_ssid_ie_is_zero_length() {
        let ie = InformationElement::Ssid(Vec::new());
        assert_eq!(ie.serialize(), vec![0x00, 0x00]);
    }

    #[test]
    fn supported_rates_encoding() {
        let ie = InformationElement::SupportedRates(vec![0x82, 0x84, 0x8b, 0x96]);
        assert_eq!(
            ie.serialize(),
            vec![0x01, 0x04, 0x82, 0x84, 0x8b, 0x96]
        );
    }

    #[test]
    fn ds_parameter_set_encoding() {
        let ie = InformationElement::DsParameterSet { channel: 11 };
        assert_eq!(ie.serialize(), vec![0x03, 0x01, 11]);
    }

    #[test]
    fn tim_encoding() {
        let ie = InformationElement::Tim(Tim {
            dtim_count: 0,
            dtim_period: 2,
            bitmap_control: 0,
            partial_virtual_bitmap: vec![0x00],
        });
        assert_eq!(ie.serialize(), vec![0x05, 0x04, 0x00, 0x02, 0x00, 0x00]);
    }

    #[test]
    fn country_encoding_pads_to_even_length() {
        let ie = InformationElement::Country {
            country_code: *b"US ",
            triplets: vec![CountryTriplet {
                first_channel_number: 1,
                num_channels: 11,
                max_tx_power_dbm: 20,
            }],
        };
        let bytes = ie.serialize();
        // country_code(3) + one triplet(3) = 6, already even: no padding needed.
        assert_eq!(bytes[0], ID_COUNTRY);
        assert_eq!(bytes[1], 6);
        assert_eq!(&bytes[2..5], b"US ");
        assert_eq!(&bytes[5..8], &[1, 11, 20]);
        assert_eq!(bytes.len(), 8);
    }

    #[test]
    fn country_encoding_pads_odd_length_payload() {
        // country_code(3) + two triplets(6) = 9, odd: one pad byte appended.
        let ie = InformationElement::Country {
            country_code: *b"US ",
            triplets: vec![
                CountryTriplet { first_channel_number: 1, num_channels: 11, max_tx_power_dbm: 20 },
                CountryTriplet { first_channel_number: 36, num_channels: 4, max_tx_power_dbm: 23 },
            ],
        };
        let bytes = ie.serialize();
        assert_eq!(bytes[1], 10); // 9 padded to 10
        assert_eq!(*bytes.last().unwrap(), 0);
    }

    #[test]
    fn vendor_specific_encoding() {
        let ie = InformationElement::VendorSpecific(VendorSpecific {
            oui: [0x00, 0x50, 0xf2],
            vendor_type: 0x01,
            data: vec![0xde, 0xad],
        });
        assert_eq!(
            ie.serialize(),
            vec![0xdd, 0x06, 0x00, 0x50, 0xf2, 0x01, 0xde, 0xad]
        );
    }

    #[test]
    fn raw_ie_arbitrary_id() {
        let ie = InformationElement::Raw {
            id: 200,
            data: vec![1, 2, 3],
        };
        assert_eq!(ie.serialize(), vec![200, 3, 1, 2, 3]);
    }

    #[test]
    fn oversized_payload_truncates_declared_length_but_keeps_full_data() {
        let payload = vec![0x41u8; 300];
        let ie = InformationElement::Ssid(payload.clone());
        let bytes = ie.serialize();
        assert_eq!(bytes[1], 0xff); // declared length capped at 255
        assert_eq!(bytes.len(), 2 + 300); // but all 300 bytes are still present
        assert_eq!(&bytes[2..], &payload[..]);
    }

    #[test]
    fn parse_round_trip_matches_serialized_ies() {
        let elements = vec![
            InformationElement::Ssid(b"Test".to_vec()),
            InformationElement::SupportedRates(vec![0x82, 0x84]),
            InformationElement::DsParameterSet { channel: 6 },
        ];
        let mut bytes = Vec::new();
        for e in &elements {
            e.serialize_into(&mut bytes);
        }
        let parsed = parse_information_elements(&bytes).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].id, ID_SSID);
        assert_eq!(parsed[0].payload, b"Test");
        assert_eq!(parsed[1].id, ID_SUPPORTED_RATES);
        assert_eq!(parsed[1].payload, &[0x82, 0x84]);
        assert_eq!(parsed[2].id, ID_DS_PARAMETER_SET);
        assert_eq!(parsed[2].payload, &[6]);
    }

    #[test]
    fn parse_reports_truncated_payload_without_panicking() {
        // Declares 10 bytes of payload but supplies none.
        let buf = [0x00u8, 0x0a];
        let err = parse_information_elements(&buf).unwrap_err();
        assert_eq!(
            err,
            IeParseError::TruncatedPayload {
                id: 0,
                declared_len: 10,
                available: 0
            }
        );
    }

    #[test]
    fn parse_reports_truncated_header_without_panicking() {
        let buf = [0x00u8];
        assert_eq!(
            parse_information_elements(&buf).unwrap_err(),
            IeParseError::TruncatedHeader
        );
    }

    #[test]
    fn parse_never_panics_on_arbitrary_bytes() {
        // Fuzz-style sweep: every declared length byte 0..=255 against a
        // buffer that may or may not have enough trailing data.
        for declared in 0u8..=255 {
            for avail in 0usize..4 {
                let mut buf = vec![0xAAu8, declared];
                buf.extend(std::iter::repeat_n(0u8, avail));
                let _ = parse_information_elements(&buf);
            }
        }
    }
}
